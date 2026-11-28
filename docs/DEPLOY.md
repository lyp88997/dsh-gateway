# 部署与运维

## 面板（Pterodactyl 类）托管

容器根 = `/home/container`，egg 的 MAIN_FILE 指向 `server.js`。首次部署：

1. 上传 `server.js`、`package.json`、`routes.json`；
2. `npm install --omit=dev`（或交给面板的 install 脚本）；
3. 写 `.env`（参考 `env.example`），确保 `SERVER_PORT` 与分配端口一致；
4. 启动容器，等 `/__boot?key=<ADMIN_KEY>` 返回非 null 的 token。

面板控制台看不到 dsh 的输出，所以网关把子进程日志写进 `dsh.log`（>2MB 轮转），请求明细写进 `req.log`（>4MB 轮转）。

## 日常操作

```bash
# 就绪探针（token 为 null 表示 dsh 还在启动）
curl -sS 'http://127.0.0.1:2472/__boot?key=<ADMIN_KEY>'

# 只重启 dsh（页面同款）：POST 后 202，随后轮询 /__boot
curl -sS -X POST -b 'dsh-gate=...' http://127.0.0.1:2472/__restart
```

改 `routes.json` 不需要重启；改 `.env`、`server.js` 必须重启容器。

## 常见故障

| 现象 | 定位 |
| --- | --- |
| 页面停在加载插件 | 看 `req.log` 里 `/plugins/??` 的字节数与耗时；再确认 CDN 是否把 `Accept-Encoding` 变体分开缓存 |
| 打开页面一直「重新连接中」 | `dsh.log` 里找 RPC 耗时；单线程排队时提高 SWR 覆盖或加缓存 |
| 登录后立刻回登录页 | `dsh-auth-*` 已随 dsh 重启失效，属预期；确认 401→303 生效即可 |
| 升级后起不来 | 控制台「升级」页看阶段与日志；`--dump-config` 校验失败会停在 verifying |
| 容器反复重启 | 看 `/crash.log`（网关自己记未捕获异常）；常见原因是调用了未定义函数 |

## 反向代理/CDN 要点

- 入口页（`/`、`/index.html`）必须不缓存；静态资源按内容哈希长缓存。
- 回源超时要大于 dsh 最慢的一次构建（冷启动时插件清单可能几十秒），否则边缘会先切断连接。
- `X-Forwarded-Host`/`Host` 要原样透传，网关靠它选路由与拼链接；若被改写成回源地址，token 链接会指向错误域名。
