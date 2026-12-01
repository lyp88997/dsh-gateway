# Caddy edge (chat.mzlp.eu.org)

The DSH instance is also reachable through a second, independent edge: an Aliyun
Hong Kong host running Caddy, which reverse-proxies straight to the panel allocation.

```
chat.mzlp.eu.org  -->  Caddy (8.218.65.174, :443)  -->  cn1.nodaroo.fun:2472 (launcher)
```

## Host layout

- Alpine 3.20, x86_64, no docker; Caddy 2.7.6 from the community repo (`apk add caddy`).
- Service: OpenRC (`rc-update add caddy default`, `rc-service caddy restart`).
- Config: `/etc/caddy/Caddyfile`. State and certificates: `/var/lib/caddy/.local/share/caddy`.
- Log: `/var/log/caddy/caddy.log`.

## Caddyfile

```
{
	email admin@mzlp.eu.org
}

chat.mzlp.eu.org {
	reverse_proxy http://cn1.nodaroo.fun:2472 {
		header_up Host {host}
		flush_interval -1
	}
}
```

`header_up Host {host}` keeps the public hostname visible to the launcher, so token
links, the page title and the redirect whitelist stay on `chat.mzlp.eu.org` instead of
falling back to `PUBLIC_URL`.

`flush_interval -1` disables response buffering: DSH streams RPC replies and the
WebSocket multiplexer (`/api/remote.mux`) through this hop.

**Do not add `encode gzip`/`zstd`.** dsh negotiates brotli itself; with `encode` in the
chain Caddy strips `br` from `Accept-Encoding`, dsh answers identity and the same asset
grows from 370 KB to 1.09 MB (measured). Leaving compression to dsh keeps the small
payloads.

## Verified

| Check | Result |
| --- | --- |
| `GET /login` | 200, gate page, title `安全验证 · DSH · chat.mzlp.eu.org` |
| `GET /?token=…` | 303 plus `dsh-auth-*` cookie |
| app shell with cookie | 43,393 B, title `DSH · chat.mzlp.eu.org` |
| `GET /api/remote.mux` upgrade | `101 Switching Protocols` |
| certificate | Let’s Encrypt, SAN `chat.mzlp.eu.org`, 2026-12-01 → 2027-03-01 |
| `/assets/index-*.js` | 370,390 B gzip, ttfb 0.51 s |

## Notes

- DNS: `chat.mzlp.eu.org` is an A record to `8.218.65.174` (DNS only, not proxied), so
  ACME HTTP-01 works directly. Proxying it through Cloudflare would still work as long
  as the origin certificate stays valid.
- The launcher must list the host in `routes.json`; otherwise the gateway treats the
  request as an unknown host and brands links with `PUBLIC_URL`.
- `rc-service caddy status` is the first thing to check; a missing certificate usually
  means port 80 is blocked by the cloud security group.
