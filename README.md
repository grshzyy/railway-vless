# railway-vless
Node web app, no dependencies.
- `GET /` returns `ok`
- `GET /ws` (WebSocket upgrade) speaks VLESS (TCP)
- `GET /sub` returns base64 subscription with two nodes when NODE_US_HOST and NODE_SG_HOST are set
Env: PORT (default 8080), UUID, NODE_US_HOST, NODE_SG_HOST, WS_PATH (default /ws)
