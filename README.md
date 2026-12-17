# Yukino TechCenter for maimai 

桃井咖啡 · 阿雨技术中心 的 maimai 机台操作台页面。

- `index.html`：前端页面（二维码验证 + 功能票）
- `server.py`：FastAPI 后端，转发到上游（token 由环境变量 `ASTRAL_TOKEN` 提供，不随仓库分发）

> 只读参考；接口与上游由部署方自行配置。
