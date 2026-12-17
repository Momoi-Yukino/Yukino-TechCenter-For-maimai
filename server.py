#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
舞萌 DX 账号操作台 —— 后端代理服务
职责（严格按需求书「二、架构建议」）：
  1. 保存 token、代发请求（token 绝不下发到浏览器）
  2. 统一加 Authorization 与 Idempotency-Key
  3. 把上游的 502 翻译成人话
运行：
  pip install fastapi uvicorn httpx
  ASTRAL_TOKEN=xxx python server.py
默认监听 127.0.0.1:8089
"""
import os
import asyncio
import re
import uuid
import json
import hmac
import base64
import hashlib
import logging
import datetime
from pathlib import Path
from typing import Any, Dict, Optional

try:
    from fastapi import FastAPI, Request, Response, HTTPException
    from fastapi.responses import JSONResponse, FileResponse
    from fastapi.staticfiles import StaticFiles
    import httpx
    import uvicorn
except ImportError:  # 依赖缺失时给出可读提示，而不是崩溃
    raise SystemExit(
        "缺少依赖，请先执行：pip install fastapi uvicorn httpx\n"
        "（可选：pip install python-dotenv）"
    )

# ---------------------------------------------------------------- 配置
BASE_URL = os.environ.get("ASTRAL_BASE_URL", "https://astral.hungrym0.com").rstrip("/")
TOKEN = os.environ.get("ASTRAL_TOKEN", "").strip()
SECRETS_FILE = os.environ.get("ASTRAL_SECRETS_FILE", "/AstrBot/data/secrets/astral.env")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8089"))

# 访问控制：Basic Auth（用户名:密码），任一为空则不启用（仅建议本机调试）
AUTH_USER = os.environ.get("AUTH_USER", "momoi").strip()
AUTH_PASS = os.environ.get("AUTH_PASS", "").strip()

LOG_FILE = Path(os.environ.get("LOG_FILE", "/data/workspace/astral_tool.log"))
FRONTEND = Path(__file__).resolve().parent / "public" / "index.html"

def load_token() -> str:
    """token 从环境变量或 secrets 文件读取，绝不下发前端。"""
    if TOKEN:
        return TOKEN
    try:
        text = Path(SECRETS_FILE).read_text(encoding="utf-8")
    except OSError:
        return ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip().upper() == "ASTRAL_TOKEN":
            return v.strip().strip('"').strip("'")
    return ""

TOKEN_RUNTIME = load_token()

# ---------------------------------------------------------------- 日志（脱敏）
QR_RE = re.compile(r"(SGWCMAID[A-Za-z0-9_\-]{6,})")

def mask(text: str) -> str:
    """二维码只保留后 6 位；token 一律打码。"""
    if not text:
        return text
    text = QR_RE.sub(lambda m: "SGWCMAID***" + m.group(1)[-6:], text)
    if TOKEN_RUNTIME and TOKEN_RUNTIME in text:
        text = text.replace(TOKEN_RUNTIME, "Bearer ***")
    text = re.sub(r"(Bearer\s+)[A-Za-z0-9_\-\.]{8,}", r"\1***", text)
    return text

logger = logging.getLogger("astral_tool")
logger.setLevel(logging.INFO)
logger.propagate = False
_fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
_stream = logging.StreamHandler()
_stream.setFormatter(_fmt)
logger.addHandler(_stream)
try:
    _file = logging.FileHandler(LOG_FILE, encoding="utf-8")
    _file.setFormatter(_fmt)
    logger.addHandler(_file)
except OSError:
    pass

# ---------------------------------------------------------------- 业务常量
LEVEL_NAMES = {0: "BASIC", 1: "ADVANCED", 2: "EXPERT", 3: "MASTER", 4: "Re:MASTER"}
ALLOWED_CHARGE_IDS = {2, 3, 5}
UNAVAILABLE_TICKETS: set = set()   # 2/3/5 均已放开

ERR_MAP = {
    "invalid_qr": "二维码格式不对",
    "invalid_score": "分数参数不全",
    "idempotency_key_required": "内部错误：后端漏加 Idempotency-Key，请联系管理员",
}

app = FastAPI(title="舞萌 DX 账号操作台", docs_url=None, redoc_url=None, openapi_url=None)

# 幂等键：同一「操作会话」复用，新操作换新的
idem_store: Dict[str, str] = {}


def body_fingerprint(path: str, body: Dict[str, Any]) -> str:
    """同一操作（同一二维码 + 同一参数）重复提交 → 复用同一幂等键。
    指纹只取 hash，不落原文；二维码不进日志、不进存储原文。"""
    canonical = json.dumps(body or {}, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"))
    return hashlib.sha256((path + "|" + canonical).encode("utf-8")).hexdigest()


def get_idem_key(fingerprint: str) -> str:
    if fingerprint not in idem_store:
        idem_store[fingerprint] = str(uuid.uuid4())
    return idem_store[fingerprint]


def bad(error: str, message: str, status: int = 400) -> Dict[str, Any]:
    """统一的业务失败结构（HTTP 200 + body.ok=false），前端只按 body 渲染文案。"""
    return {"ok": False, "status": status, "error": error, "message": message}


def guard(b: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """执行确认与二维码校验：全部收归后端，前端不再弹窗、不再显示校验提示。"""
    if b.get("confirm") is not True:
        return bad("confirm_required", "缺少执行确认，请通过页面发起操作")
    qr = b.get("qr")
    if not isinstance(qr, str) or not qr.startswith("SGWCMAID"):
        return bad("invalid_qr", "二维码格式不对")
    return None


# ---------------------------------------------------------------- 鉴权
def check_auth(request: Request) -> Optional[JSONResponse]:
    if not AUTH_PASS:
        return None
    header = request.headers.get("Authorization", "")
    if header.startswith("Basic "):
        try:
            raw = base64.b64decode(header[6:]).decode("utf-8", "ignore")
            user, _, pwd = raw.partition(":")
            if hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pwd, AUTH_PASS):
                return None
        except Exception:
            pass
    return JSONResponse(
        status_code=401,
        content={"error": "unauthorized", "message": "需要口令"},
        headers={"WWW-Authenticate": 'Basic realm="Momoi Tool"'},
    )


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    # 只有探活接口免鉴权，其余（含首页与静态资源）都要口令
    if path == "/healthz":
        return await call_next(request)
    denied = check_auth(request)
    if denied:
        return denied
    return await call_next(request)


# ---------------------------------------------------------------- 上游调用
async def upstream(
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    idem_key: Optional[str] = None,
    timeout: float = 90.0,
) -> Dict[str, Any]:
    if not TOKEN_RUNTIME:
        return {"ok": False, "status": 500, "error": "token_missing",
                "message": "服务端未配置 ASTRAL_TOKEN（环境变量或 secrets 文件）"}
    headers = {"Authorization": f"Bearer {TOKEN_RUNTIME}"}
    if method.upper() == "POST":
        if not idem_key:
            return {"ok": False, "status": 400, "error": "idempotency_key_required",
                    "message": ERR_MAP["idempotency_key_required"]}
        headers["Idempotency-Key"] = idem_key
    url = BASE_URL + path
    logger.info("→ %s %s body=%s", method, path, mask(json.dumps(body or {}, ensure_ascii=False)))
    # 409 operation_in_progress：同一账号上一个操作还没收尾，等几秒重试一次
    resp = None
    for attempt in range(2):
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.request(method, url, headers=headers, json=body or None)
        except Exception as exc:
            logger.error("上游请求失败：%s: %s", type(exc).__name__, mask(str(exc)))
            kind = type(exc).__name__
            msg = ("上游超时（%ss），请稍后重试；二维码一般还能再用一次" % int(timeout)
                   if "Timeout" in kind else
                   "无法连接上游服务（%s），请稍后重试" % kind)
            return {"ok": False, "status": 502, "error": "upstream_unreachable",
                    "message": msg}
        if resp.status_code == 409 and attempt == 0:
            logger.warning("上游 409 operation_in_progress，5 秒后重试一次")
            await asyncio.sleep(5)
            continue
        break

    text = resp.text or ""
    logger.info("← %s %s | %s", method, path, mask(text[:800]))
    try:
        payload = json.loads(text) if text else {}
    except ValueError:
        payload = {"raw": text[:500]}

    if resp.status_code == 200:
        return {"ok": True, "status": 200, "data": payload}

    return {"ok": False, "status": resp.status_code,
            "error": payload.get("error") if isinstance(payload, dict) else None,
            "message": humanize(resp.status_code, payload),
            "raw": payload}


def humanize(code: int, payload: Any) -> str:
    err = payload.get("error") if isinstance(payload, dict) else None
    if code == 400 and err in ERR_MAP:
        return ERR_MAP[err]
    if code == 400:
        return "参数有误：" + str(err or "invalid_params")
    if code == 401:
        return "token 失效，联系管理员"
    if code == 502:
        return "二维码已失效或上游无数据，请重新扫码"
    if code == 409:
        return "上一次操作还没结束，等 30 秒再来（同一张二维码别连点）"
    if code in (404, 429):
        return f"上游返回 {code}：" + str(err or "请求被拒绝")
    if code >= 500:
        return f"上游服务异常（{code}），请稍后重试"
    return f"请求失败（{code}）" + (f"：{err}" if err else "")


# ---------------------------------------------------------------- 路由

@app.get("/api/qr/check")
async def qr_check(qr: str = ""):
    """只做本地格式校验，不请求上游、不消耗二维码。"""
    v = (qr or "").strip()
    if not v:
        return {"ok": True, "state": "empty", "message": "未输入"}
    if not v.startswith("SGWCMAID"):
        return {"ok": True, "state": "invalid", "message": "不是 SGWCMAID 开头的二维码"}
    body = v[len("SGWCMAID"):]
    if len(body) < 40:
        return {"ok": True, "state": "invalid",
                "message": "长度只有 %d 位，可能没复制完整" % len(body)}
    if not re.fullmatch(r"[0-9A-Za-z+/=_\-]+", body):
        return {"ok": True, "state": "invalid", "message": "含非法字符"}
    return {"ok": True, "state": "valid",
            "length": len(v),
            "message": "格式校验通过；是否已过期由上游判断，本校验不消耗二维码"}


@app.get("/healthz")
async def healthz():
    """token 有效性：只反映本机是否配置，不消耗二维码。"""
    ok = bool(TOKEN_RUNTIME)
    return {"ok": ok, "token": "ok" if ok else "missing", "base": BASE_URL}


@app.get("/api/music")
async def music(q: str = "", limit: int = 30):
    """曲库检索：GET /v1/music，做客户端模糊匹配。"""
    res = await upstream("GET", "/v1/music")
    if not res["ok"]:
        return res
    data = res["data"]
    items = []
    if isinstance(data, dict):
        for key in ("items", "music", "list", "data", "songs"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        if not items:
            for v in data.values():
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    items = v
                    break
    elif isinstance(data, list):
        items = data
    kw = (q or "").strip().lower()
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        title = str(it.get("title") or it.get("name") or it.get("song") or "")
        mid = it.get("musicId", it.get("id", it.get("music_id")))
        if mid is None:
            continue
        if kw and kw not in title.lower() and kw not in str(mid):
            continue
        # Astral 的曲库用 notes[] 描述难度：level + levelDecimal(十分位)，没有 levels 字段
        levels = it.get("levels") or it.get("constants")
        if levels is None:
            notes = it.get("notes") or []
            if isinstance(notes, list) and notes:
                levels = []
                for n in notes:
                    if not isinstance(n, dict):
                        levels.append(None)
                        continue
                    base = n.get("level")
                    dec = n.get("levelDecimal") or 0
                    levels.append(round(base + dec / 10, 1) if isinstance(base, (int, float)) else None)
        out.append({
            "musicId": mid,
            "title": title,
            "artist": it.get("artist") or "",
            "bpm": it.get("bpm"),
            "levels": levels,
        })
        if len(out) >= limit:
            break
    return {"ok": True, "items": out, "total": len(items)}


@app.post("/api/scores")
async def api_scores(request: Request):
    b = await request.json()
    g = guard(b)
    if g:
        return g
    mid, level, ach = b.get("musicId"), b.get("level"), b.get("achievement")
    if (not isinstance(mid, int) or isinstance(mid, bool)
            or not isinstance(level, int) or not (0 <= level <= 4)
            or not isinstance(ach, (int, float)) or isinstance(ach, bool)
            or not (0 <= ach <= 101)):
        return bad("invalid_score", "分数参数不全：需 musicId、难度 0~4、达成率 0~101.0000")
    body = {"qr": b["qr"], "musicId": mid, "level": level,
            "achievement": ach, "dryRun": False}
    idem = get_idem_key(body_fingerprint("/v1/scores", body))
    logger.info("确认执行：scores musicId=%s level=%s", mid, level)
    return await upstream("POST", "/v1/scores", body=body, idem_key=idem)



@app.post("/api/tickets/purchase")
async def api_ticket_buy(request: Request):
    b = await request.json()
    g = guard(b)
    if g:
        return g
    charge_id = b.get("chargeId")
    if charge_id not in ALLOWED_CHARGE_IDS:
        return bad("invalid_charge_id", "票种只能是 2 / 3 / 5")
    if charge_id in UNAVAILABLE_TICKETS:
        return bad("ticket_unavailable", "该票种当前不可用（上游暂未开放）", 503)
    body = {"qr": b["qr"], "chargeId": charge_id, "dryRun": False}
    idem = get_idem_key(body_fingerprint("/v1/tickets/purchase", body))
    logger.info("确认执行：tickets/purchase chargeId=%s", charge_id)
    return await upstream("POST", "/v1/tickets/purchase", body=body, idem_key=idem)


@app.post("/api/tickets/use")
async def api_ticket_use(request: Request):
    b = await request.json()
    g = guard(b)
    if g:
        return g
    body = {"qr": b["qr"], "dryRun": False}
    idem = get_idem_key(body_fingerprint("/v1/tickets/use", body))
    logger.info("确认执行：tickets/use")
    return await upstream("POST", "/v1/tickets/use", body=body, idem_key=idem)



COLLECTION_KINDS = {1, 2, 3, 11}   # 1 姓名框 / 2 称号 / 3 头像 / 11 背景


@app.post("/api/collections/issue")
async def api_collection_issue(request: Request):
    b = await request.json()
    g = guard(b)
    if g:
        return g
    kind = b.get("kind")
    item_id = b.get("itemId")
    quantity = b.get("quantity", 1)
    if kind not in COLLECTION_KINDS:
        return bad("invalid_kind", "分类只能是 1(姓名框) / 2(称号) / 3(头像) / 11(背景)")
    if not isinstance(item_id, int) or isinstance(item_id, bool) or item_id < 1:
        return bad("invalid_item_id", "收藏品 ID 需为正整数")
    if not isinstance(quantity, int) or isinstance(quantity, bool) or not (1 <= quantity <= 1000000000):
        return bad("invalid_quantity", "数量需在 1 ~ 1000000000 之间")
    body = {"qr": b["qr"], "kind": kind, "itemId": item_id,
            "quantity": quantity, "dryRun": False}
    idem = get_idem_key(body_fingerprint("/v1/collections/issue", body))
    logger.info("确认执行：collections/issue kind=%s itemId=%s qty=%s", kind, item_id, quantity)
    return await upstream("POST", "/v1/collections/issue", body=body, idem_key=idem)



@app.get("/")
async def index():
    if FRONTEND.exists():
        return FileResponse(FRONTEND)
    return JSONResponse({"error": "frontend_missing", "hint": "请把前端放到 public/index.html"})


if __name__ == "__main__":
    if not TOKEN_RUNTIME:
        logger.warning("未检测到 ASTRAL_TOKEN，接口将返回 token_missing")
    logger.info("启动 %s:%s（base=%s，鉴权=%s）", HOST, PORT, BASE_URL,
                "开启" if AUTH_PASS else "关闭")
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
