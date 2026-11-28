# dsh-gateway

一个文件（`server.js`）的 Node.js 网关，架在 `dsh web` 前面，负责公网入口的鉴权、多域名分流、控制台与在线升级。

在本项目里，托管 DSH 的面板（Pterodactyl 类）只负责启动 `node server.js`：它监听对外端口，把流量反代到 `127.0.0.1:3080` 的 `dsh web`，并在上层补齐 DSH 自己不做的事。

## 它解决什么

| 能力 | 说明 |
| --- | --- |
| **入口鉴权** | PoW（16 bit）+ TOTP + 访问密码，三次校验换 12 小时 `dsh-gate` cookie；`/?token=` 兑换 DSH 自己的 `dsh-auth-*` cookie。 |
| **会话自愈** | dsh 重启会轮换 token，旧 cookie 立刻失效。文档类请求遇到上游 401 时，网关清掉死 cookie 并 303 回登录页，而不是让浏览器停在一个所有 RPC 都 401 的外壳上。 |
| **多域名分流** | `routes.json` 里一条记录一个域名：后端地址、鉴权级别（dsh / gate / none）、是否转发 WebSocket。改文件即生效，按 mtime 热加载，坏表整份拒绝并保留旧表。 |
| **控制台** | `/__admin`：概览、路由、缓存、升级、日志五个标签页，含进程采样与一键重启 dsh。 |
| **在线升级** | 控制台可把 `@deepseek-ai/dsh` 升到指定版本：停进程、装包、校验 `--version` 与 `--dump-config`、重启、等 token，全程有阶段与日志。 |
| **SWR 慢缓存** | dsh 单线程，页面挂载时几十个只读 RPC 会排队 3–18 秒。网关对只读调用做 stale-while-revalidate（分组失效、落盘、去重刷新），把重复等待收敛成一次上游调用。 |
| **可观测** | `req.log`（每次请求耗时/首字节/字节数/缓存命中）、`dsh.log` 轮转、`routes-audit.log` 变更审计。 |
| **探针托管** | 容器没有 systemd，komari agent 由启动器拉管并退避重启。 |

## 目录

```
server.js.pre-admin   # 可编辑的基底源码（构建前复制成 server.js）
server.js             # 构建产物：基底 + 控制台资产/端点，可直接部署
build-admin.js        # 锚点注入器：把 admin/* 塞进 server.js，锚点漂移会直接报错
admin/                # 控制台真实源码（CSS/JS/升级引擎/端点片段）
  ui.css  ui.js  upgrade.js  page.tpl.js  ep-get.js  ep-post.js
env.example           # .env 模板（真实 .env 不入库）
routes.example.json   # 路由表示例
docs/ARCHITECTURE.md  # 请求链路、鉴权模型、缓存分组、升级状态机
docs/DEPLOY.md        # 部署与日常运维（含面板/容器场景）
```

## 构建

```bash
npm run build      # = cp server.js.pre-admin server.js && node build-admin.js server.js
```

`build-admin.js` 用唯一锚点定位注入位置。基底被改坏（锚点缺失/重复）时它会明确报 `anchor missing: xxx` 并中止，不会写坏文件。**不要直接手改 `server.js` 里的控制台部分**，那部分是生成物。

## 运行

```bash
# 依赖：node >= 20，同目录 node_modules 里有 @deepseek-ai/dsh
node server.js            # 默认监听 SERVER_PORT，缺省 25743
```

启动顺序：读 `.env` → 自举 pnpm（缺则装到 `./.pnpm`）→ 跑一次性 `setup.sh`（存在时）→ 拉起 komari（配了 token 时）→ `startDsh()` → 开始监听。

## 配置

`.env`（与 `server.js` 同目录，只读一次，改完必须重启进程）：

```ini
PUBLIC_URL=https://dsh.example.com     # 兜底域名：未知 Host、拼链接时用它
LAUNCH_PASSWORD=访问密码
LAUNCH_TOTP_SECRET=BASE32（RFC6238，6 位/30 秒）
LAUNCH_ADMIN_KEY=长随机串（/__boot 与 /__admin 的运维钥匙）
LAUNCH_SECRET=长随机串（cookie 签名；缺省自动生成到 .launch-secret）
DEEPSEEK_API_KEY=sk-...
LAUNCH_REDIRECT_HOSTS=alt.example.com,another.example.com   # 额外允许的域名
```

可选环境变量：`SERVER_PORT`、`KOMARI_TOKEN`、`LAUNCH_PAGE_TITLE`（无 Host 时的兜底标题）、`LAUNCH_BUNDLE_TTL_MS`（插件包缓存）、`LAUNCH_SWR=0`（关缓存）、`LAUNCH_SWR_SCALE`、`LAUNCH_SWR_BYTES`。

## 关键端点

| 端点 | 用途 |
| --- | --- |
| `GET /login` / `POST /login` | 人机校验（PoW 由页面脚本算，TOTP 与密码分两个输入框） |
| `GET /?token=...` | 兑换 `dsh-auth-*`，303 到 `./` |
| `GET /__boot?key=<ADMIN_KEY>` | 运维探针：端口、pid、public、token（`token: null` 表示 dsh 还没就绪） |
| `GET/POST /__restart` | 只重启 dsh 子进程（约 40–110 秒出新 token），launcher 不动 |
| `/__admin` | 控制台（概览 / 路由 / 缓存 / 升级 / 日志） |

## 设计约定

- HTML 外壳一律 `no-store`（含 `cdn-cache-control`）：网关曾经把应用外壳发给未登录访客，那次事故之后不再让任何中间层缓存入口页。
- 未知 Host 一律回默认后端（`routes.json` 的 `default`，缺省 `dsh`），不做 404 —— 免得新增域名时整站打不开。
- 写操作只看方法名**最后一段是否以前缀动词开头**（`installBundle`、`saveSettings`），避免 `agentPresets/list` 这种读接口被误判成写而清空自己的缓存。
- 非 3080 的后端不允许 `auth: dsh`：dsh 的 cookie 绑定 `127.0.0.1:3080`，别处无意义。

## 许可

MIT
