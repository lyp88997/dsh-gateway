# 架构

## 进程模型

`server.js` 是容器里唯一的长驻进程（egg 的 MAIN_FILE）。它做三件事：

1. 作为 supervisor 拉起并看管 `node node_modules/@deepseek-ai/dsh/lib/bin.js web --port 3080`，从子进程 stdout 抓 `?token=`，日志轮转到 `dsh.log`；
2. 在 `SERVER_PORT` 上监听，按 Host 决定把请求转给谁；
3. 在转发路径上插入鉴权、cookie 改写、缓存与日志。

dsh 子进程退出时：若是网关主动要求的重启/升级，800ms 后重拉；否则沿用 egg 语义退出，让面板重新拉起容器。

## 请求链路

```
浏览器 → CDN/反代 → server.js(443/HTTP) → 命中 __admin / __boot / __restart / login → 页面
                                     → 命中 /api/* 且 SWR 有策略 → 缓存/回源(dsh) → 回写
                                     → 其余 → 按 Host 查 routes.json → 反代到 target
```

WebSocket 升级（`/api/remote.mux`）走同一条路由判定，`ws:false` 的路由直接拒绝。

## 鉴权模型

- `dsh-gate`：网关自己的 cookie，12 小时，HMAC 签名（`LAUNCH_SECRET`），HttpOnly + SameSite=Lax；只用于网关页面与 `auth:gate` 的后端。
- `dsh-auth-*`：DSH 签发的会话 cookie，绑定 `127.0.0.1:3080`。网关只负责把 `/?token=` 换成它，并删除 `Secure` 标记（回源是 HTTP）。
- 运维通道：`/__boot?key=<LAUNCH_ADMIN_KEY>` 与带 gate cookie 等价；`/__admin` 的读接口允许 gate，写接口要求页面带 `x-admin-action: 1`。
- 失败限流：同一 IP 6 次失败锁 10 分钟；PoW 挑战 5 分钟过期。

## 多域名路由

`routes.json`（热加载）→ `routeFor(host)` → `proxyService(route, req, res)`。约束由 `validateRoutes` 兜：host 小写唯一、target 只能是 `127.0.0.1:PORT` 且不等于 `OUTER`、`auth` 三态、非 3080 不许 `auth:dsh`、`timeoutMs` 0 或 5000–120000。保存时 tmp→rename 并留 `.bak`，每次变更写 `routes-audit.log`。

`allowedHosts()` = `PUBLIC_URL` 的 host + `LAUNCH_REDIRECT_HOSTS` + 路由表里的 host，用来决定 `requestBase()`（拼 token 链接、页面标题、重定向）用哪个域名；未知 Host 退回 `PUBLIC_URL`，防止 Host 头伪造把用户带到攻击者域名。

## SWR 缓存

`SWR_POLICY` 按方法名声明 `{group, fresh, stale, disk}`，键 = `方法名|参数哈希`（GET 用完整 URL 含 query）。命中的三种状态写进响应头 `x-launcher-cache`：`HIT` / `STALE` / `MISS`。

分组决定失效范围：

- `plugin`：插件清单与市场列表，写插件时清；
- `live`：侧栏、计费、设置这类每次挂载都要读的接口，任何写操作都清；
- `route`：`/dsh-market/registry` 这种大文档，插件写不影响，落盘到 `.swr/`。

只缓存成功响应（`result.ok === true`）；失败（含参数错误）永不缓存，免得把一次坏参数钉死 30 秒。

## 升级状态机

`idle → preparing → stopping → installing → verifying → starting → done | failed`

- `stopping`：SIGTERM，10 秒 SIGKILL，20 秒兜底；
- `installing`：`npm install --omit=dev`，900 秒超时；
- `verifying`：`--version` + `--profile web --dump-config`，并确认 `id: mnemon` 与 `remoteAccess: trusted-host` 仍在（这是 profile 覆盖项，升级后最容易丢）；
- `starting`：等新 token，默认 300 秒。

**不回滚**：升级失败保留现场供排查，手动改回 `package.json` 里的版本再装一次即可。
