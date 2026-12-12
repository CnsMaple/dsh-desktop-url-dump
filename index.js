import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { promises as fs } from 'node:fs';
import { createHmac } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { connect as netConnect } from 'node:net';

export const name = 'dsh-desktop-url-dump';
export const inject = ['webServer'];

const defaultFile = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'desktop-url.txt');
const notifyFile = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'notify.json');
const scanner = () => join(dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), 'tools', 'find-dsh-url.ps1');
const defaultForwardLog = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'plugin-forward.log');
const DEFAULT_FORWARD_PORT = 17002;

async function atomicWrite(file, value) {
  await fs.mkdir(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  await fs.writeFile(tmp, value.trim() + '\n', { encoding: 'utf8', mode: 0o600 });
  await fs.rename(tmp, file);
}

async function loadNotifyConfig() {
  try {
    return JSON.parse(await fs.readFile(notifyFile(), 'utf8'));
  } catch {
    return {};
  }
}

function hostForDisplay(host) {
  if (!host || host === '0.0.0.0' || host === '::' || host === '::0') return '127.0.0.1';
  return host;
}

// 免密钥入口：固定端口上直接给不带 token 的地址（转发层会自动登录）。
function buildForwardUrl(localUrl, forwardCfg) {
  const host = forwardCfg.displayHost || hostForDisplay(forwardCfg.host);
  const port = Number(forwardCfg.port) || DEFAULT_FORWARD_PORT;
  return `http://${host}:${port}/`;
}

async function sendFeishu(forwardUrl, token, localUrl, webhook, secret) {
  if (!webhook) return;
  const f = new URL(forwardUrl);
  const ip = f.hostname;
  const port = f.port || (f.protocol === 'https:' ? '443' : '80');
  const local = new URL(localUrl);
  const localIp = local.hostname;
  const localPort = local.port || (local.protocol === 'https:' ? '443' : '80');
  const text = [
    'url: ' + forwardUrl,
    'ip: ' + ip,
    'port: ' + port,
    'token: ' + token,
    'localIp: ' + localIp,
    'localPort: ' + localPort,
    'localUrl: ' + localUrl,
  ].join('\n');
  const headers = { 'Content-Type': 'application/json; charset=utf-8' };
  if (secret) {
    const ts = String(Math.floor(Date.now() / 1000));
    headers['X-Sign'] = createHmac('sha256', secret).update(`${ts}\n${secret}`).digest('base64');
    headers['X-Timestamp'] = ts;
  }
  const resp = await fetch(webhook, {
    method: 'POST',
    headers,
    body: JSON.stringify({ msg_type: 'text', content: { text } }),
  });
  if (!resp.ok) throw new Error('HTTP ' + resp.status);
  const data = await resp.json().catch(() => ({}));
  if (data.code && data.code !== 0) throw new Error('code=' + data.code + ' msg=' + data.msg);
}

async function scanUrl() {
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scanner()], { stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.on('error', reject);
    child.on('close', (code) => {
      const url = out.split(/\r?\n/).find((line) => line.trim().startsWith('http'))?.trim();
      if (code === 0 && url) resolve(url);
      else reject(new Error('scanner exit=' + code));
    });
    setTimeout(() => child.kill(), 30000).unref();
  });
}

// 用 token 换取该 origin 的登录 cookie。
async function fetchAuthCookies(targetPort, token) {
  const url = `http://127.0.0.1:${targetPort}/?token=${encodeURIComponent(token)}`;
  const resp = await fetch(url, { redirect: 'manual' });
  const h = resp.headers;
  const raw = (h && typeof h.getSetCookie === 'function') ? h.getSetCookie() : [h.get('set-cookie')].filter(Boolean);
  return raw.map((c) => String(c).split(';')[0]);
}

// 自动登录反代：监听固定本地端口，把每条 HTTP/WebSocket 请求转发到桌面随机端口，
// 并自动注入登录 cookie，使任何客户端直接访问都处于已登录状态（无需 token）。
class AutoAuthForwarder {
  constructor(cfg, logFile) {
    this.cfg = cfg || {};
    this.host = this.cfg.host || '127.0.0.1';
    this.port = Number(this.cfg.port) || DEFAULT_FORWARD_PORT;
    this.logFile = logFile;
    this.server = null;
    this.targetPort = null;
    this.token = '';
    this.authCookies = [];
    this.pending = Promise.resolve();
    this.retry = 0;
    this.retryTimer = null;
    this.stopped = false;
  }

  async log(msg) {
    const line = '[' + new Date().toISOString() + '] ' + msg + '\n';
    try { await fs.mkdir(dirname(this.logFile), { recursive: true, mode: 0o700 }); } catch {}
    try { await fs.appendFile(this.logFile, line, 'utf8'); } catch {}
  }

  ensure(targetPort, token) {
    if (this.stopped || !targetPort) return;
    const nextPort = Number(targetPort);
    if (!Number.isFinite(nextPort) || nextPort <= 0) return;
    const nextToken = token || '';
    const changed = this.targetPort !== nextPort || (nextToken && nextToken !== this.token) || !this.server;
    this.targetPort = nextPort;
    if (nextToken) this.token = nextToken;
    if (changed) void this.prepare();
  }

  prepare() {
    this.pending = this.pending.then(async () => {
      if (this.stopped) return;
      if (this.token) {
        try {
          this.authCookies = await fetchAuthCookies(this.targetPort, this.token);
          await this.log('auth cookie refreshed (' + this.authCookies.length + ') for 127.0.0.1:' + this.targetPort);
        } catch (e) {
          await this.log('login failed: ' + (e && e.message ? e.message : String(e)));
        }
      }
      if (this.stopped) return;
      if (!this.server) this.start();
    }).catch((e) => this.log('prepare error: ' + (e && e.message ? e.message : String(e))));
    return this.pending;
  }

  buildCookie(incoming) {
    const map = new Map();
    if (incoming) {
      for (const part of String(incoming).split(';')) {
        const i = part.indexOf('=');
        if (i > 0) map.set(part.slice(0, i).trim(), part.slice(i + 1));
      }
    }
    for (const c of this.authCookies) {
      const i = c.indexOf('=');
      if (i > 0) map.set(c.slice(0, i).trim(), c.slice(i + 1));
    }
    return Array.from(map, ([k, v]) => k + '=' + v).join('; ');
  }

  upstreamHeaders(req) {
    const headers = Object.assign({}, req.headers);
    const origin = 'http://127.0.0.1:' + this.targetPort;
    headers.host = '127.0.0.1:' + this.targetPort;
    if (headers.origin) headers.origin = origin;
    if (headers.referer) headers.referer = String(headers.referer).replace(/^https?:\/\/[^/]+/, origin);
    if (headers['sec-fetch-site']) headers['sec-fetch-site'] = 'same-origin';
    const cookie = this.buildCookie(req.headers.cookie);
    if (cookie) headers.cookie = cookie; else delete headers.cookie;
    return headers;
  }

  start() {
    const server = createHttpServer((req, res) => this.proxy(req, res, false));
    server.on('upgrade', (req, socket, head) => this.upgrade(req, socket, head));
    server.on('error', (e) => {
      void this.log('server error: ' + (e && e.message ? e.message : String(e)));
      if (e && e.code === 'EADDRINUSE') {
        this.server = null;
        try { server.close(); } catch {}
        this.scheduleRetry();
      }
    });
    server.on('listening', () => {
      this.retry = 0;
      void this.log('listening ' + this.host + ':' + this.port + ' (auto-login) -> 127.0.0.1:' + this.targetPort);
    });
    this.server = server;
    try { server.listen(this.port, this.host); }
    catch (e) { void this.log('listen throw: ' + (e && e.message ? e.message : String(e))); this.server = null; this.scheduleRetry(); }
  }

  proxy(req, res, retried) {
    const headers = this.upstreamHeaders(req);
    const up = httpRequest({ host: '127.0.0.1', port: this.targetPort, method: req.method, path: req.url, headers }, (upRes) => {
      if (upRes.statusCode === 401 && !retried && this.token) {
        upRes.resume();
        this.authCookies = [];
        this.prepare().then(() => this.proxy(req, res, true)).catch(() => { try { res.writeHead(502); } catch {} res.end('auth retry failed'); });
        return;
      }
      try { const rh = Object.assign({}, upRes.headers); if (String(rh['content-type'] || '').includes('text/html')) rh['cache-control'] = 'no-store'; res.writeHead(upRes.statusCode, rh); } catch {}
      upRes.pipe(res);
    });
    up.on('error', (e) => { void this.log('upstream error: ' + (e && e.message ? e.message : String(e))); try { res.writeHead(502); } catch {} res.end('bad gateway'); });
    res.on('close', () => { try { up.destroy(); } catch {} });
    req.pipe(up);
  }

  upgrade(req, socket, head) {
    const headers = this.upstreamHeaders(req);
    const up = netConnect({ host: '127.0.0.1', port: this.targetPort }, () => {
      const lines = [req.method + ' ' + req.url + ' HTTP/1.1'];
      for (const [k, v] of Object.entries(headers)) {
        if (Array.isArray(v)) { for (const x of v) lines.push(k + ': ' + x); }
        else if (v !== undefined) lines.push(k + ': ' + v);
      }
      up.write(lines.join('\r\n') + '\r\n\r\n');
      if (head && head.length) up.write(head);
      socket.pipe(up);
      up.pipe(socket);
    });
    up.on('error', (e) => { void this.log('upgrade upstream error: ' + (e && e.message ? e.message : String(e))); try { socket.destroy(); } catch {} });
    socket.on('error', () => up.destroy());
    socket.on('close', () => up.destroy());
    up.on('close', () => socket.destroy());
  }

  scheduleRetry() {
    if (this.stopped || this.retryTimer) return;
    const delays = [2, 4, 8, 15];
    const delay = delays[Math.min(this.retry, delays.length - 1)];
    this.retry += 1;
    void this.log('retry listen in ' + delay + 's');
    this.retryTimer = setTimeout(() => { this.retryTimer = null; if (!this.server) this.start(); }, delay * 1000);
    if (this.retryTimer.unref) this.retryTimer.unref();
  }

  stop() {
    this.stopped = true;
    if (this.retryTimer) { clearTimeout(this.retryTimer); this.retryTimer = null; }
    if (this.server) { try { this.server.close(); } catch {} this.server = null; }
    void this.log('stopped');
  }
}

export function apply(ctx, config) {
  const writeFile = config?.writeFile === true;
  const file = config?.file || process.env.DSHGO_URL_FILE || defaultFile();
  const forwardCfg = config?.forward || {};
  const forwardEnabled = forwardCfg.enabled !== false;
  const webhookFromCfg = config?.webhook || '';
  const secretFromCfg = config?.secret || '';
  const forwarder = forwardEnabled ? new AutoAuthForwarder(forwardCfg, forwardCfg.logFile || defaultForwardLog()) : null;
  let publishedUrl = null;

  const publish = async (localUrl) => {
    if (!localUrl || localUrl === publishedUrl) return;
    publishedUrl = localUrl;
    let token = '';
    let localPort = 0;
    try {
      const lu = new URL(localUrl);
      token = lu.searchParams.get('token') ?? '';
      localPort = Number(lu.port || (lu.protocol === 'https:' ? 443 : 80));
    } catch (e) {
      console.error('[dsh-desktop-url-dump] bad url: ' + e.message);
      return;
    }
    if (forwarder && token) forwarder.ensure(localPort, token);
    const forwardUrl = buildForwardUrl(localUrl, forwardCfg);
    if (writeFile) { await atomicWrite(file, forwardUrl); console.log('[dsh-desktop-url-dump] wrote ' + file); }
    const saved = await loadNotifyConfig();
    const webhook = webhookFromCfg || process.env.DSHGO_FEISHU_WEBHOOK || saved.webhook || '';
    const secret = secretFromCfg || process.env.DSHGO_FEISHU_SECRET || saved.secret || '';
    try { await sendFeishu(forwardUrl, token, localUrl, webhook, secret); console.log('[dsh-desktop-url-dump] feishu notified'); }
    catch (e) { console.error('[dsh-desktop-url-dump] feishu failed: ' + e.message); }
  };

  ctx.on('webserver/entry-url', (baseUrl, entries) => {
    const entry = entries.find((e) => typeof e.url === 'string' && e.url.includes('token='));
    if (entry) void publish(entry.url);
  });

  const timer = setTimeout(() => {
    scanUrl().then((url) => void publish(url))
      .catch((e) => console.error('[dsh-desktop-url-dump] fallback failed: ' + e.message));
  }, 5000);

  ctx.effect(() => () => {
    clearTimeout(timer);
    if (forwarder) forwarder.stop();
  }, 'dsh-desktop-url-dump: cleanup');
}
