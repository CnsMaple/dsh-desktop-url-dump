import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { promises as fs } from 'node:fs';
import { createHmac } from 'node:crypto';
import { spawn } from 'node:child_process';

export const name = 'dsh-desktop-url-dump';
export const inject = ['webServer'];

const defaultFile = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'desktop-url.txt');
const notifyFile = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'notify.json');
const scanner = () => join(dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), 'tools', 'find-dsh-url.ps1');
const defaultSshLog = () => join(homedir(), '.dsh', 'dsh-desktop-url-dump', 'plugin-tunnel.log');
const SSH_EXE = 'C:\\Windows\\System32\\OpenSSH\\ssh.exe';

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

function toPublicUrl(url, sshCfg) {
  const u = new URL(url);
  if (sshCfg.publicHost) u.hostname = sshCfg.publicHost;
  if (sshCfg.publicPort) u.port = String(sshCfg.publicPort);
  u.protocol = 'https:';
  return u.href;
}

async function sendFeishu(url, webhook, secret, sshCfg) {
  if (!webhook) return;
  const local = new URL(url);
  const localIp = local.hostname;
  const localPort = local.port || (local.protocol === 'https:' ? '443' : '80');
  const publicUrl = toPublicUrl(url, sshCfg || {});
  const pu = new URL(publicUrl);
  const token = pu.searchParams.get('token') ?? '';
  const publicIp = pu.hostname;
  const publicPort = pu.port || (pu.protocol === 'https:' ? '443' : '80');
  const text = [
    'url: ' + publicUrl,
    'ip: ' + publicIp,
    'port: ' + publicPort,
    'token: ' + token,
    'localIp: ' + localIp,
    'localPort: ' + localPort,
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

class TunnelManager {
  constructor(cfg, logFile) {
    this.cfg = cfg;
    this.logFile = logFile;
    this.child = null;
    this.localPort = null;
    this.retry = 0;
    this.stopped = false;
    this.retryTimer = null;
  }

  async log(msg) {
    const line = '[' + new Date().toISOString() + '] ' + msg + '\n';
    try { await fs.mkdir(dirname(this.logFile), { recursive: true, mode: 0o700 }); } catch {}
    try { await fs.appendFile(this.logFile, line, 'utf8'); } catch {}
  }

  argsFor(localPort) {
    const c = this.cfg;
    const args = ['-N'];
    if (c.user) args.push('-l', c.user);
    if (c.identityFile) args.push('-i', c.identityFile);
    const opts = c.options || {};
    for (const [k, v] of Object.entries(opts)) args.push('-o', k + '=' + v);
    args.push('-o', 'BatchMode=yes');
    args.push('-R', '127.0.0.1:' + c.remotePort + ':127.0.0.1:' + localPort);
    args.push(c.host);
    return args;
  }

  ensure(localPort) {
    if (this.stopped || !localPort) return;
    if (this.localPort === localPort && this.child && !this.child.killed) return;
    this.stopChild();
    this.localPort = localPort;
    this.retry = 0;
    this.spawn();
  }

  spawn() {
    const args = this.argsFor(this.localPort);
    void this.log('spawn: ' + SSH_EXE + ' ' + args.join(' '));
    let child;
    try {
      child = spawn(SSH_EXE, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      void this.log('spawn error: ' + e.message);
      this.scheduleRetry();
      return;
    }
    this.child = child;
    child.stdout.on('data', (d) => void this.log('stdout: ' + String(d).trim()));
    child.stderr.on('data', (d) => void this.log('stderr: ' + String(d).trim()));
    child.on('error', (e) => { void this.log('error: ' + e.message); this.scheduleRetry(); });
    child.on('close', (code, signal) => {
      if (this.child === child) this.child = null;
      if (this.stopped) return;
      void this.log('closed code=' + code + ' signal=' + signal);
      this.scheduleRetry();
    });
  }

  scheduleRetry() {
    if (this.stopped || this.retryTimer) return;
    const delays = [2, 4, 8, 15];
    const delay = delays[Math.min(this.retry, delays.length - 1)];
    this.retry += 1;
    void this.log('retry in ' + delay + 's');
    this.retryTimer = setTimeout(() => { this.retryTimer = null; this.spawn(); }, delay * 1000);
  }

  stopChild() {
    if (this.retryTimer) { clearTimeout(this.retryTimer); this.retryTimer = null; }
    const child = this.child;
    this.child = null;
    if (child && !child.killed) {
      try { child.kill(); } catch {}
      try { spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' }); } catch {}
    }
  }

  stop() {
    this.stopped = true;
    this.stopChild();
    void this.log('stopped');
  }
}

export function apply(ctx, config) {
  const writeFile = config?.writeFile === true;
  const file = config?.file || process.env.DSHGO_URL_FILE || defaultFile();
  const sshCfg = config?.ssh || {};
  const webhookFromCfg = config?.webhook || '';
  const secretFromCfg = config?.secret || '';
  const tunnel = sshCfg.enabled ? new TunnelManager(sshCfg, sshCfg.logFile || defaultSshLog()) : null;
  let publishedUrl = null;

  const publish = async (url) => {
    if (!url || url === publishedUrl) return;
    publishedUrl = url;
    if (writeFile) { await atomicWrite(file, url); console.log('[dsh-desktop-url-dump] wrote ' + file); }
    const saved = await loadNotifyConfig();
    const webhook = webhookFromCfg || process.env.DSHGO_FEISHU_WEBHOOK || saved.webhook || '';
    const secret = secretFromCfg || process.env.DSHGO_FEISHU_SECRET || saved.secret || '';
    try { await sendFeishu(url, webhook, secret, sshCfg); console.log('[dsh-desktop-url-dump] feishu notified'); }
    catch (e) { console.error('[dsh-desktop-url-dump] feishu failed: ' + e.message); }
  };

  const syncTunnel = (url) => {
    if (!tunnel || !url) return;
    try {
      const u = new URL(url);
      const port = u.port || (u.protocol === 'https:' ? '443' : '80');
      tunnel.ensure(Number(port));
    } catch (e) { console.error('[dsh-desktop-url-dump] bad url: ' + e.message); }
  };

  ctx.on('webserver/entry-url', (baseUrl, entries) => {
    const entry = entries.find((e) => typeof e.url === 'string' && e.url.includes('token='));
    if (entry) { void publish(entry.url); syncTunnel(entry.url); }
  });

  const timer = setTimeout(() => {
    scanUrl().then((url) => { void publish(url); syncTunnel(url); })
      .catch((e) => console.error('[dsh-desktop-url-dump] fallback failed: ' + e.message));
  }, 5000);

  ctx.effect(() => () => {
    clearTimeout(timer);
    if (tunnel) tunnel.stop();
  }, 'dsh-desktop-url-dump: cleanup');
}
