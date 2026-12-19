# railway-vless-node

Node 网页应用，监听 8080 端口，无第三方依赖。

- `GET /` 返回 `ok`
- `GET /ws`（WebSocket upgrade）VLESS over WebSocket
- `GET /sub` 返回 base64 编码的节点订阅

启动：`npm start`
