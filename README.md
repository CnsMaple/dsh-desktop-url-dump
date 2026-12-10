# dsh-desktop-url-dump

Host-only DSH plugin. It builds an SSH reverse tunnel from the desktop Web GUI's random local port to the SSH host's fixed landing port (reverse-proxied on the public side), and notifies a Feishu webhook with both the public entry and the desktop's local endpoint. Local URL file writing is disabled by default (`writeFile: false`).

## Feishu message

Each successful publish posts one plain-text message:

```text
url: https://<PUBLIC_HOST>:<PUBLIC_PORT>/?token=<token>
ip: <PUBLIC_HOST>
port: <PUBLIC_PORT>
token: <token>
localIp: <LOCAL_HOST>
localPort: <LOCAL_PORT>
```

`ip` / `port` / `url` describe the public entry (after the reverse proxy). `localIp` / `localPort` describe the desktop Web server before the SSH forward; the local port changes on every restart.

## Configuration

Every machine-specific value is a placeholder in this repository's `cordis.patch.yml`; set the real values only in the local profile's plugin configuration (the plugin box), never commit them:

| Field | Meaning |
|---|---|
| `webhook`, `secret` | Feishu custom-bot URL and optional signing secret |
| `ssh.host`, `ssh.remotePort` | SSH target (alias from `~/.ssh/config`) and reverse-tunnel landing port |
| `ssh.publicHost`, `ssh.publicPort` | Public entry host/port that the reverse proxy forwards to `ssh.remotePort` |

The real values live only in `~/.dsh/profiles/<profile>/cordis.patch.yml`, whose profile layer overrides this bundle patch wholesale. `config.file`, `DSHGO_URL_FILE`, `DSHGO_FEISHU_WEBHOOK`, `DSHGO_FEISHU_SECRET`, and `~/.dsh/dsh-desktop-url-dump/notify.json` are still honored as fallbacks.
