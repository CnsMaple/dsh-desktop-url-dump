# dsh-desktop-url-dump

Exposes the DSH desktop Web GUI on a fixed local port as a **token-free** endpoint, and posts the address to a Feishu webhook. Host-only DSH plugin; no SSH tunnel and no public host.

Open `http://127.0.0.1:17002/` and you are already logged in — on any client, without a `?token=`.

## What it does

1. Discovers the desktop Web server's current `?token=` URL (from the `webserver/entry-url` event, with `tools/find-dsh-url.ps1` as a fallback).
2. Logs in with that token once and caches the `dsh-auth` cookie.
3. Runs an **auto-login reverse proxy** on a fixed local port (default `17002`) in front of the Web server's current random port, injecting the cookie (and repairing request headers) so the fixed endpoint needs no token.
4. Posts a plain-text Feishu message with the endpoint and token.

The Web server's port and token change on every desktop restart; the proxy port stays fixed and the proxy re-logs-in automatically.

## Why the proxy rewrites request headers

Serving the desktop server behind a different origin only works if the proxy repairs what the server sees. These rewrites in the upstream-header builder are load-bearing — each one prevents a `403 forbidden`:

- `Host` → `127.0.0.1:<random port>` (the real origin).
- `Origin` / `Referer` → `http://127.0.0.1:<random port>`. The server rejects any request whose `Origin` is not its own.
- `Sec-Fetch-Site` → `same-origin`. The server rejects a top-level navigation flagged `cross-site` — exactly what happens when the page is opened from another app (Feishu, a home-screen shortcut) instead of typed.

HTML responses also get `Cache-Control: no-store` so a browser cannot keep a stale shell. WebSocket upgrades reuse the same header rewrite and cookie injection.

## Feishu message

Each successful publish posts one plain-text message:

```text
url: http://127.0.0.1:17002/
ip: 127.0.0.1
port: 17002
token: <token>
localIp: <LOCAL_HOST>
localPort: <LOCAL_PORT>
localUrl: http://<LOCAL_HOST>:<LOCAL_PORT>/?token=<token>
```

`url` / `ip` / `port` are the fixed token-free endpoint. `token` / `localIp` / `localPort` / `localUrl` describe the Web server's real random port before the proxy.

## Configuration

Field meanings; defaults live in code and in `cordis.patch.yml`:

| Field | Meaning |
|---|---|
| `webhook`, `secret` | Feishu custom-bot URL and optional signing secret |
| `forward.enabled` | Run the local auto-login proxy (default `true`) |
| `forward.host` | Listen address (default `127.0.0.1`; keep loopback for safety) |
| `forward.port` | Fixed local listen port (default `17002`) |
| `forward.logFile` | Optional proxy log file |

Set real values only in the profile's plugin box (`~/.dsh/profiles/<profile>/cordis.patch.yml`); this repo's `cordis.patch.yml` keeps placeholders and its profile layer overrides it wholesale.

## Deploy

A bundle loads when the DSH desktop starts. After changing this plugin or its config, restart the desktop and confirm the profile row in **Plugins**; the proxy then binds its fixed port and re-logs-in with the fresh token.

## Security

The proxy injects authentication, so anyone who can reach `forward.port` has full desktop control. Keep `forward.host` at `127.0.0.1`, or put the port only behind your own private tunnel; never bind `0.0.0.0` on an untrusted network.

## Fallbacks

`config.file`, `DSHGO_URL_FILE`, `DSHGO_FEISHU_WEBHOOK`, `DSHGO_FEISHU_SECRET`, and `~/.dsh/dsh-desktop-url-dump/notify.json` are also honored.
