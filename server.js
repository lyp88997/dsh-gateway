'use strict';
/*
 * DSH launcher + reverse proxy for a Pterodactyl-style Node container.
 * Egg starts: node /home/container/$MAIN_FILE   ->  set MAIN_FILE = boot.js
 *
 * Why a proxy:  "dsh web" refuses --host 0.0.0.0 on purpose (it would expose a
 * tool-capable agent to the network). It only listens on 127.0.0.1:3080, so this
 * process listens on the panel port and forwards to it.
 *
 * Why a gate:  the launch token IS the credential, and /__boot prints it. On a
 * public domain that would hand the instance to anyone who guesses the path, so
 * /__boot and the token page require a password + captcha grant (cookie), or an
 * admin key for automation (ndp).
 */
const http = require('http');
const net = require('net');
const fs = require('fs');
const zlib = require('zlib');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const https = require('https');

const ROOT = __dirname;
const OUTER = Number(process.env.SERVER_PORT || 25743);
const INNER_HOST = '127.0.0.1';
const INNER_PORT = 3080;
const BIN = path.join(ROOT, 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js');
const ENV_FILE = path.join(ROOT, '.env');
const SECRET_FILE = path.join(ROOT, '.launch-secret');
const LAUNCH_FILE = path.join(ROOT, 'launch.log');
const DSH_LOG = path.join(ROOT, 'dsh.log');
// Per-request timing trail: the only way to see where a slow page load spends its
// time, since EdgeOne hides origin latency and dsh logs no access trail at all.
const REQ_LOG = path.join(ROOT, 'req.log');
const REQ_LOG_MAX = 4 * 1024 * 1024;
// Host -> backend table (see the gateway section near the bottom).
const ROUTES_FILE = path.join(ROOT, 'routes.json');
const ROUTES_BAK = path.join(ROOT, 'routes.json.bak');
const AUDIT_LOG = path.join(ROOT, 'routes-audit.log');
const AUDIT_LOG_MAX = 512 * 1024;
function reqLog(line) {
  try {
    let st = null;
    try { st = fs.statSync(REQ_LOG); } catch (e) {}
    if (st && st.size > REQ_LOG_MAX) fs.renameSync(REQ_LOG, REQ_LOG + '.1');
    fs.appendFileSync(REQ_LOG, line + '\n');
  } catch (e) {}
}

const log = (...a) => console.log('[boot]', ...a);

let PUBLIC_URL = 'https://free-dsh.molie.top';
// Shown in the tab title, the iOS home-screen name and the gate page.
const PAGE_TITLE = process.env.LAUNCH_PAGE_TITLE || 'DeepSeek Harness';
let GATE_PASSWORD = '';
let ADMIN_KEY = '';
let SECRET = '';
let TOTP_SECRET = '';
let lastToken = '';
let pnpmVersion = null;

// ---------------------------------------------------------------- env / secret

function readEnvFile() {
  const out = {};
  try {
    const text = fs.readFileSync(ENV_FILE, 'utf8');
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line[0] === '#') continue;
      const i = line.indexOf('=');
      if (i < 1) continue;
      const k = line.slice(0, i).trim();
      let v = line.slice(i + 1).trim();
      if (v.length > 1 && ((v[0] === '"' && v.endsWith('"')) || (v[0] === "'" && v.endsWith("'")))) {
        v = v.slice(1, -1);
      }
      out[k] = v;
    }
  } catch (e) {
    if (e.code !== 'ENOENT') log('read .env failed:', e.message);
  }
  return out;
}

function loadSecret() {
  try {
    const s = fs.readFileSync(SECRET_FILE, 'utf8').trim();
    if (s.length >= 32) return s;
  } catch (e) {
    if (e.code !== 'ENOENT') log('read secret failed:', e.message);
  }
  const s = crypto.randomBytes(32).toString('hex');
  try { fs.writeFileSync(SECRET_FILE, s + '\n', { mode: 0o600 }); } catch (e) { log('write secret failed:', e.message); }
  return s;
}

// ------------------------------------------------------------------- signing

function sign(obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  const mac = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return body + '.' + mac;
}

function unsign(tok) {
  if (!tok || typeof tok !== 'string') return null;
  const i = tok.lastIndexOf('.');
  if (i < 1) return null;
  const body = tok.slice(0, i);
  const mac = tok.slice(i + 1);
  const want = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (mac.length !== want.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(want))) return null;
  let obj = null;
  try { obj = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch (e) { return null; }
  if (!obj || !obj.exp || obj.exp < Date.now()) return null;
  return obj;
}

function safeEq(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

// -------------------------------------------------------------- pow + totp

const GATE_COOKIE = 'dsh-gate';
const POW_BITS = 16;
const POW_TTL = 5 * 60 * 1000;
const challenges = new Map();

// A challenge is a hashcash seed: the browser must find a nonce whose
// sha256("<seed>:<nonce>") begins with POW_BITS zero bits. A second of CPU per
// visit, free to verify — that is what replaces the image captcha.
function newChallenge() {
  const seed = crypto.randomBytes(9).toString('hex');
  const id = crypto.randomBytes(12).toString('hex');
  challenges.set(id, { seed, bits: POW_BITS, exp: Date.now() + POW_TTL });
  if (challenges.size > 2000) {
    const now = Date.now();
    for (const [k, v] of challenges) if (v.exp < now) challenges.delete(k);
  }
  return { id, seed, bits: POW_BITS };
}

function takeChallenge(id) {
  const hit = challenges.get(id);
  if (!hit) return null;
  challenges.delete(id);
  if (hit.exp < Date.now()) return null;
  return hit;
}

function leadingZeroBits(buf) {
  let z = 0;
  for (const b of buf) {
    if (b === 0) { z += 8; continue; }
    return z + Math.clz32(b) - 24;
  }
  return z;
}

function powOk(seed, nonce, bits) {
  if (!/^[0-9a-f]{18}$/.test(String(seed || ''))) return false;
  const n = String(nonce || '');
  if (!/^[0-9]{1,15}$/.test(n)) return false;
  const h = crypto.createHash('sha256').update(seed + ':' + n).digest();
  return leadingZeroBits(h) >= bits;
}

// RFC 6238 TOTP: SHA-1, 6 digits, 30 s — what an otpauth:// QR feeds into Google
// Authenticator and its clones. +-1 step of clock drift is accepted.
function b32decode(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const out = [];
  for (const ch of String(s).replace(/=+$/, '').toUpperCase()) {
    const i = A.indexOf(ch);
    if (i < 0) continue;
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}

function totpAt(key, counter) {
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const h = crypto.createHmac('sha1', key).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  const v = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(v % 1000000).padStart(6, '0');
}

function totpOk(code) {
  if (!TOTP_SECRET) return false;
  const c = String(code || '').replace(/\D/g, '');
  if (c.length !== 6) return false;
  const key = b32decode(TOTP_SECRET);
  const step = Math.floor(Date.now() / 30000);
  for (let d = -1; d <= 1; d++) if (safeEq(c, totpAt(key, step + d))) return true;
  return false;
}

function captchaSvg(code) {
  const W = 190, H = 64;
  const rnd = (n) => Math.floor(Math.random() * n);
  let out = '<svg xmlns="http://www.w3.org/2000/svg" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '" role="img">';
  out += '<rect width="' + W + '" height="' + H + '" fill="#15151c"/>';
  for (let i = 0; i < 6; i++) {
    out += '<line x1="' + rnd(W) + '" y1="' + rnd(H) + '" x2="' + rnd(W) + '" y2="' + rnd(H) +
      '" stroke="rgba(110,150,215,.35)" stroke-width="1"/>';
  }
  for (let i = 0; i < 26; i++) {
    out += '<circle cx="' + rnd(W) + '" cy="' + rnd(H) + '" r="1" fill="rgba(150,180,230,.35)"/>';
  }
  for (let i = 0; i < code.length; i++) {
    const x = 20 + i * 34;
    const y = 44;
    const rot = (Math.random() * 26 - 13).toFixed(1);
    out += '<text x="' + x + '" y="' + y + '" font-family="monospace" font-size="32" font-weight="700"' +
      ' fill="#bcd6ff" transform="rotate(' + rot + ' ' + x + ' ' + y + ')">' + code[i] + '</text>';
  }
  return out + '</svg>';
}

// ------------------------------------------------------------- rate limiting

const attempts = new Map();
const MAX_FAILS = 6;
const LOCK_MS = 10 * 60 * 1000;

function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  if (xf) return String(xf).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function locked(ip) {
  const a = attempts.get(ip);
  return !!(a && a.until && a.until > Date.now());
}

function noteFail(ip) {
  const a = attempts.get(ip) || { fails: 0, until: 0 };
  a.fails += 1;
  if (a.fails >= MAX_FAILS) { a.until = Date.now() + LOCK_MS; a.fails = 0; }
  attempts.set(ip, a);
  if (attempts.size > 5000) attempts.clear();
}

function noteOk(ip) { attempts.delete(ip); }

// ----------------------------------------------------------------- html bits

const CSS = `
*{box-sizing:border-box}
:root{--bg:#f4f5f7;--card:#fff;--fg:#15181d;--muted:#6b7280;--line:#e6e8ec;--field:#f8f9fb;
--accent:#2563eb;--ok:#15803d;--okbg:#eaf7ee;--err:#b91c1c;--errbg:#fdecec}
@media (prefers-color-scheme:dark){:root{--bg:#0a0c0f;--card:#14171c;--fg:#e9ebee;--muted:#98a1ae;
--line:#242a32;--field:#191d23;--accent:#3b82f6;--ok:#4ade80;--okbg:#10241a;--err:#fca5a5;--errbg:#2a1416}}
html,body{min-height:100%}
body{margin:0;display:grid;place-items:center;padding:28px 20px;background:var(--bg);color:var(--fg);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans SC","Noto Sans",sans-serif;
-webkit-font-smoothing:antialiased}
main{width:100%;max-width:404px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:30px 26px;
box-shadow:0 1px 2px rgba(0,0,0,.04),0 18px 40px -20px rgba(0,0,0,.28)}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:20px}
.mark{width:36px;height:36px;border-radius:10px;background:var(--accent);color:#fff;display:grid;
place-items:center;font-weight:700;font-size:14px;letter-spacing:-.02em;flex:0 0 auto}
.brand b{display:block;font-size:15px;font-weight:600;letter-spacing:-.01em}
.brand span{display:block;color:var(--muted);font-size:12px;line-height:1.45}
h1{font-size:20px;margin:0 0 6px;font-weight:600;letter-spacing:-.02em}
p.sub{margin:0 0 20px;color:var(--muted);font-size:13px}
label{display:block;font-size:12.5px;color:var(--muted);margin:16px 0 7px;font-weight:500}
input[type=text],input[type=password]{width:100%;background:var(--field);border:1px solid var(--line);
border-radius:10px;color:var(--fg);font-size:15px;padding:11px 13px;outline:none;
transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.18)}
input::placeholder{color:var(--muted);opacity:.75}
button{width:100%;margin-top:22px;background:var(--accent);color:#fff;border:0;border-radius:10px;
font:inherit;font-weight:600;font-size:15px;padding:12px;cursor:pointer;transition:opacity .15s}
button:hover:not(:disabled){opacity:.92}
button:disabled{opacity:.5;cursor:not-allowed}
.check{display:flex;align-items:center;gap:11px;margin-top:18px;padding:12px 13px;border:1px solid var(--line);
border-radius:10px;background:var(--field);cursor:pointer;user-select:none;font-size:13.5px;
transition:border-color .15s}
.check:hover{border-color:var(--accent)}
.check .box{width:19px;height:19px;border-radius:5px;border:1.5px solid var(--muted);flex:0 0 auto;
display:grid;place-items:center;color:#fff;font-size:12px;line-height:1;transition:all .15s}
.check.busy .box{border-color:var(--accent);border-right-color:transparent;border-radius:50%;
animation:spin .7s linear infinite}
.check.done{cursor:default;border-color:transparent;background:var(--okbg);color:var(--ok)}
.check.done .box{background:var(--ok);border-color:var(--ok)}
@keyframes spin{to{transform:rotate(360deg)}}
.note{margin-top:16px;font-size:12px;color:var(--muted);line-height:1.7}
.err{background:var(--errbg);color:var(--err);border-radius:10px;padding:10px 13px;font-size:13px;margin-bottom:16px}
.ok{background:var(--okbg);color:var(--ok);border-radius:10px;padding:10px 13px;font-size:13px;margin-bottom:16px}
a{color:var(--accent)}
code{background:var(--field);border:1px solid var(--line);padding:1px 6px;border-radius:6px;font-size:12.5px}
ul{padding-left:18px;margin:14px 0 0}li{margin:7px 0;font-size:13.5px;color:var(--muted)}
`;

function shell(title, inner) {
  return '<!doctype html><html lang="zh-CN"><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
    '<meta name="color-scheme" content="light dark">' +
    '<meta name="robots" content="noindex,nofollow">' +
    '<title>' + title + '</title><style>' + CSS + '</style><main>' + inner + '</main></html>';
}

function brand(base) {
  return '<div class="brand"><div class="mark">DSH</div><div>' +
    '<b>DeepSeek Harness</b><span>' + escHtml(publicHost(base)) + '</span></div></div>';
}

function publicHost(base) {
  const b = base || PUBLIC_URL;
  try { return new URL(b).host; } catch (e) { return b; }
}

// Tab title follows the domain the visitor actually used, so a mirror does not
// label itself with the main domain.
function pageTitleFor(base) {
  const host = publicHost(base);
  return host ? 'DSH · ' + host : PAGE_TITLE;
}

// The same instance is reachable through several domains (EdgeOne, a CVM mirror,
// the raw origin). Building token links from one fixed PUBLIC_URL would bounce a
// user who logged in on the mirror over to the main domain — so honour the host
// the request actually arrived on, but only when it is one we trust.
function allowedHosts() {
  const list = [];
  try { list.push(new URL(PUBLIC_URL).host.toLowerCase()); } catch (e) {}
  for (const h of String(process.env.LAUNCH_REDIRECT_HOSTS || '').split(',')) {
    const t = h.trim().toLowerCase();
    if (t) list.push(t);
  }
  // Gateway routes are trusted by definition: when an operator points a domain at
  // this instance, logging in there must not bounce the user to PUBLIC_URL. Read
  // lazily (routesState is declared further down) and never let a bad table throw.
  try {
    for (const r of routesState.list) if (r && r.host) list.push(String(r.host).toLowerCase());
  } catch (e) {}
  return list;
}

function requestBase(req) {
  const raw = String((req && (req.headers['x-forwarded-host'] || req.headers.host)) || '')
    .split(',')[0].trim().toLowerCase();
  const proto = String((req && (req.headers['x-forwarded-proto'] || '')).split(',')[0].trim()) || 'https';
  if (raw && allowedHosts().indexOf(raw) >= 0) return proto + '://' + raw;
  return PUBLIC_URL;
}

function escHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Only same-origin or explicitly-allowed hosts may be a post-login target, so a
// crafted ?redirect_uri= cannot turn the login page into an open redirect.
function safeRedirect(raw) {
  if (!raw) return '/';
  let u = null;
  try { u = new URL(String(raw), PUBLIC_URL); } catch (e) { return '/'; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return '/';
  let self = null;
  try { self = new URL(PUBLIC_URL); } catch (e) { self = null; }
  if (self && u.host === self.host) return u.pathname + u.search + u.hash;
  if (allowedHosts().indexOf(u.host.toLowerCase()) >= 0) return u.toString();
  return '/';
}

function page(title, lines) {
  const body = lines.map((l) => '<li>' + l + '</li>').join('');
  return shell(title, '<h1>' + title + '</h1><ul>' + body + '</ul>');
}

function authPage(cid, seed, err, redirect, base) {
  const e = err ? '<div class="err">' + escHtml(err) + '</div>' : '';
  const target = safeRedirect(redirect);
  const hidden = '<input type="hidden" name="cid" value="' + escHtml(cid) + '">' +
    '<input type="hidden" name="nonce" id="nonce" value="">' +
    (target !== '/' ? '<input type="hidden" name="redirect" value="' + escHtml(target) + '">' : '');
  return shell('安全验证 · DSH · ' + publicHost(base),
    '<div class="card">' + brand(base) +
    '<h1>安全验证</h1><p class="sub">请输入六位数动态密码和访问密码完成登录</p>' +
    e +
    '<form method="post" action="/login" id="f">' + hidden +
    '<label>动态密码</label>' +
    '<input type="text" name="code" id="otp" inputmode="numeric" autocomplete="one-time-code"' +
    ' pattern="[0-9]{6}" maxlength="6" placeholder="123456" autofocus required>' +
    // The password pane stays hidden until the code is complete, so a password manager
    // that stored the TOTP secret has exactly one field to fill and cannot put it in
    // the password box (reported on iOS, 2026-11-24).
    '<div id="pwbox" hidden><label>访问密码</label>' +
    '<input type="password" name="password" id="pw" autocomplete="off" required></div>' +
    '<div class="check busy" id="pow"><div class="box" id="box"></div>' +
    '<span id="powText">正在完成人机验证…</span></div>' +
    '<button type="submit" id="go" disabled>验证并登录</button>' +
    '</form>' +
    '<p class="note">动态密码每 30 秒更新。连续失败 6 次将锁定该 IP 10 分钟。</p>' +
    '</div>' + revealPasswordScript() + powScript(seed));
}

// The password pane is revealed only after a complete six-digit code is typed, so a
// password manager holding the TOTP secret has one obvious field to fill instead of
// dropping it into the password box (iOS report, 2026-11-24).
function revealPasswordScript() {
  return '<script>(function(){' +
    'var c=document.getElementById("otp"),b=document.getElementById("pwbox"),p=document.getElementById("pw");' +
    'if(!c||!b||!p)return;' +
    'function sync(){var v=c.value.replace(/\s/g,"");var ok=/^[0-9]{6}$/.test(v);' +
    'if(ok)c.value=v;b.hidden=!ok;if(ok)p.focus()}' +
    'c.addEventListener("input",sync);c.addEventListener("change",sync);sync()})();</script>';
}

// Inline solver: sha256(seed + ':' + n) must start with N zero bits. Uses
// crypto.subtle so it works on https without any dependency.
function powScript(seed) {
  return '<script>(function(){' +
    'var S=' + JSON.stringify(String(seed || '')) + ',B=' + POW_BITS + ';' +
    'var hex=new Uint8Array(32);' +
    'function hexStr(b){var s="";for(var i=0;i<b.length;i++){s+=(b[i]<16?"0":"")+b[i].toString(16)}return s}' +
    // leading zero BITS of a hex string: 0->4, 1->3, 2-3->2, 4-7->1, 8-15->0
    'function zeros(h){var z=0;for(var i=0;i<h.length;i++){var v=parseInt(h[i],16);if(v===0){z+=4;continue}' +
    'z+=v<2?3:v<4?2:v<8?1:0;break}return z}' +
    'var box=document.getElementById("pow"),el=document.getElementById("powText"),go=document.getElementById("go");' +
    'function mark(){box.className="check done";box.firstChild.textContent="\\u2713";el.textContent="验证通过"}' +
    'if(!S||!window.crypto||!crypto.subtle){box.className="check";el.textContent="浏览器不支持人机验证，请换用新版浏览器。";return}' +
    'var enc=new TextEncoder(),n=0;' +
    'function step(){' +
    'var batch=[];' +
    'for(var i=0;i<400;i++){batch.push(crypto.subtle.digest("SHA-256",enc.encode(S+":"+(n+i))))}' +
    'Promise.all(batch).then(function(rs){' +
    'for(var i=0;i<rs.length;i++){if(zeros(hexStr(new Uint8Array(rs[i])))>=B){' +
    'document.getElementById("nonce").value=String(n+i);' +
    'go.disabled=false;mark();return}}' +
    'n+=rs.length;if(n<20000)el.textContent="正在完成人机验证…";' +
    'if(n>4000000){box.className="check";el.textContent="验证超时，请刷新页面重试。";return}' +
    'setTimeout(step,0)}).catch(function(){box.className="check";el.textContent="验证失败，请刷新页面。"})}' +
    'step();' +
    '})();</script>';
}

function tokenPage(redirect, base) {
  const ready = !!lastToken;
  const root = (base || PUBLIC_URL).replace(/\/+$/, '');
  const url = ready ? root + '/?token=' + lastToken : '';
  const target = safeRedirect(redirect);
  const jump = ready ? root + '/?token=' + lastToken +
    (target !== '/' ? '&next=' + encodeURIComponent(target) : '') : '';
  const body = ready
    ? '<div class="ok">验证通过，正在进入…</div>' +
      '<p class="sub">如果没有自动跳转，点下面的按钮。</p>' +
      '<p><a href="' + escHtml(jump) + '"><button type="button">进入 DeepSeek Harness</button></a></p>' +
      '<p class="note">本机 30 天内免登录。登录链接等同密码，请勿转发。</p>'
    : '<div class="err">实例还在启动，尚未输出登录凭据。</div>' +
      '<p class="sub">通常 3-10 秒内就绪，本页会自动刷新。</p>';
  return shell('正在进入 · DeepSeek Harness',
    '<div class="card">' + brand(root) +
    '<h1>' + (ready ? '验证通过' : '正在启动') + '</h1>' + body + '</div>' +
    (ready
      ? '<script>setTimeout(function(){location.replace(' + JSON.stringify(jump) + ')},600)</script>'
      : '<script>setTimeout(function(){location.reload()},3000)</script>'));
}

// ------------------------------------------------------------------ token grab

function grabToken(chunk) {
  const m = /[?&]token=([A-Za-z0-9._~%+-]{8,})/.exec(chunk);
  if (!m || m[1] === lastToken) return;
  lastToken = m[1];
  try { fs.writeFileSync(LAUNCH_FILE, lastToken + '\n'); } catch (e) { log('write launch.log failed:', e.message); }
  log('login URL -> ' + PUBLIC_URL + '/?token=' + lastToken);
}

const PNPM_ROOT = path.join(ROOT, '.pnpm');
const PNPM_BIN = path.join(PNPM_ROOT, 'node_modules', '.bin', 'pnpm');

function probePnpm() {
  const tries = [PNPM_BIN, 'pnpm'];
  for (const bin of tries) {
    try {
      const r = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 8000 });
      if (r && r.status === 0) {
        pnpmVersion = String(r.stdout || '').trim().split(/\s+/)[0] || 'ok';
        const dir = path.dirname(bin);
        if (bin !== 'pnpm' && process.env.PATH.indexOf(dir) === -1) process.env.PATH = dir + path.delimiter + process.env.PATH;
        return;
      }
    } catch (e) { /* try next */ }
  }
}

function ensurePnpm() {
  probePnpm();
  if (pnpmVersion) return;
  log('pnpm missing; installing pnpm@10 into ' + PNPM_ROOT);
  let out = '';
  try {
    const r = spawnSync('npm', ['install', 'pnpm@10', '--prefix', PNPM_ROOT, '--no-fund', '--no-audit'],
      { cwd: ROOT, env: process.env, encoding: 'utf8', timeout: 240000 });
    out = 'status=' + r.status + '\n' + String(r.stdout || '') + String(r.stderr || '');
  } catch (e) { out = 'error: ' + e.message; }
  try { fs.writeFileSync(path.join(ROOT, 'pnpm-install.log'), out); } catch (e) { /* log optional */ }
  probePnpm();
  log('pnpm version:', pnpmVersion || 'still missing');
}

// One-shot maintenance hook: dsh refuses to expose a shell, so an admin drops
// /home/container/setup.sh via the panel and the next boot runs it once, before
// dsh starts, then renames it to setup.sh.done and keeps the transcript.
function runSetupHook() {
  const hook = path.join(ROOT, 'setup.sh');
  if (!fs.existsSync(hook)) return;
  log('running setup.sh');
  let text = '';
  try {
    const r = spawnSync('bash', [hook], { cwd: ROOT, env: process.env, encoding: 'utf8', timeout: 240000 });
    text = 'status=' + r.status + '\n--- stdout ---\n' + String(r.stdout || '') + '\n--- stderr ---\n' + String(r.stderr || '');
  } catch (e) { text = 'error: ' + e.message; }
  try { fs.writeFileSync(path.join(ROOT, 'setup.log'), text); } catch (e) { /* log optional */ }
  try { fs.renameSync(hook, hook + '.done'); } catch (e) { /* leave it */ }
  log('setup.sh finished');
}

function bootJson(extra) {
  return JSON.stringify(Object.assign({
    ok: true, outer: OUTER, inner: INNER_PORT, pid: process.pid,
    public: PUBLIC_URL, token: lastToken || null, pnpm: pnpmVersion,
  }, extra || {}));
}

function bootAllowed(req, url) {
  const key = url.searchParams.get('key');
  if (ADMIN_KEY && key && safeEq(key, ADMIN_KEY)) return true;
  return !!unsign(parseCookies(req.headers.cookie)[GATE_COOKIE]);
}

// -------------------------------------------------------------------- servers

const INNER_AUTH = INNER_HOST + ':' + INNER_PORT;

function innerHeaders(src, extra) {
  const h = Object.assign({}, src, extra);
  h.host = INNER_AUTH;
  if (h.origin) h.origin = 'http://' + INNER_AUTH;
  if (h.referer) h.referer = 'http://' + INNER_AUTH + '/';
  delete h['x-forwarded-host'];
  delete h['x-forwarded-proto'];
  return h;
}

// dsh serves assets with "cache-control: no-cache", which makes an upstream CDN
// revalidate every file; that is dsh's own choice, not ours, so the header is passed
// through untouched. The origin is plain http behind the CDN, so a Secure cookie would
// never come back: drop only that attribute.
function relaxCookies(headers, url) {
  const out = Object.assign({}, headers);
  // The shell is per-visitor by gate, and a cached copy was once served to a stranger:
  // dsh itself sends no cache header here, so state it for both the browser and any CDN.
  if (url && (url.pathname === '/' || url.pathname === '/index.html')) {
    out['cache-control'] = 'no-store';
    out['cdn-cache-control'] = 'no-store';
  }
  if (out['set-cookie']) {
    out['set-cookie'] = [].concat(out['set-cookie']).map((c) =>
      String(c).replace(/;\s*secure/gi, ''));
  }
  return out;
}

// Only a real document navigation should be bounced to the gate; an XHR/JSON caller
// must keep the 401 so the client library can report it.
function wantsDocument(req) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  if (/^\/api\//.test(req.url || '')) return false;
  const accept = String(req.headers.accept || '');
  return accept.indexOf('text/html') >= 0;
}

function send(res, status, type, body, extra) {
  const h = Object.assign({ 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' }, extra || {});
  res.writeHead(status, h);
  res.end(body);
}

function readBody(req, limit, cb) {
  let buf = '';
  let size = 0;
  req.on('data', (d) => {
    size += d.length;
    if (size > limit) { req.destroy(); return; }
    buf += d.toString('utf8');
  });
  req.on('end', () => cb(buf));
  req.on('error', () => cb(buf));
}

const RESTART_JS = [
  'var st=document.getElementById("st"),go=document.getElementById("go");',
  'var tries=0;',
  'function setState(t){st.textContent=t}',
  'function poll(){',
  '  tries++;',
  '  fetch("/__boot",{cache:"no-store"}).then(function(r){return r.json()}).then(function(j){',
  '    if(j&&j.token){setState("已就绪，正在跳转…");location.href="/?token="+encodeURIComponent(j.token);return}',
  '    setState("dsh 启动中… 已等待 "+(tries*5)+" 秒");',
  '    if(tries<240)setTimeout(poll,5000);',
  '  }).catch(function(){setState("连接中断，继续重试…");if(tries<240)setTimeout(poll,5000)});',
  '}',
  'go.addEventListener("click",function(){',
  '  go.disabled=true;setState("正在发送重启请求…");',
  '  fetch("/__restart",{method:"POST",cache:"no-store"}).then(function(r){return r.json()}).then(function(j){',
  '    if(!j.ok){go.disabled=false;setState("未执行："+(j.reason||"unknown"));return}',
  '    setState("已受理，等待 dsh 启动…");setTimeout(poll,4000);',
  '  }).catch(function(e){go.disabled=false;setState("请求失败："+e)});',
  '});',
].join(String.fromCharCode(10));

function restartPage(base) {
  return shell('重启 DSH · ' + publicHost(base),
    '<div class="card">' + brand(base) +
    '<h1>重启 DSH</h1>' +
    '<p class="sub">只重启 dsh 进程，容器和启动器不退出。插件安装后提示“需重启”时用这里；' +
    '期间站点不可用，恢复后会自动跳到新的登录链接。</p>' +
    '<div id="st" class="sub">未开始</div>' +
    '<button id="go" type="button">立即重启</button>' +
    '<script>' + RESTART_JS + '</script>' +
    '</div>');
}

function handleGate(req, res, url) {
  const ip = clientIp(req);
  // Links must point at the domain the user is actually on, not the canonical one.
  const base = requestBase(req);

  if (url.pathname === '/__boot') {
    if (!bootAllowed(req, url)) return send(res, 401, 'application/json', JSON.stringify({ ok: false, auth: 'required' }));
    return send(res, 200, 'application/json', bootJson());
  }

  // Restart dsh from the browser. The plugin market refuses to restart itself behind a
  // gateway or under a supervisor (both true here), and a panel restart also pays a
  // container cold start, so the launcher does it instead: kill only the dsh child and
  // respawn it. POST only, admin key or a live gate grant — a stale tab cannot kill it.
  if (url.pathname === '/__restart') {
    const asHtml = String(req.headers.accept || '').indexOf('text/html') >= 0;
    if (!bootAllowed(req, url)) {
      if (asHtml && req.method === 'GET') {
        return send(res, 303, 'text/html; charset=utf-8', '', {
          Location: '/login?redirect_uri=' + encodeURIComponent('/__restart'),
        });
      }
      return send(res, 401, 'application/json', JSON.stringify({ ok: false, auth: 'required' }));
    }
    if (req.method === 'POST') {
      const r = restartDsh();
      return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(r));
    }
    if (req.method === 'GET' && asHtml) return send(res, 200, 'text/html; charset=utf-8', restartPage(requestBase(req)));
    if (req.method === 'GET') return send(res, 200, 'application/json', bootJson());
    return send(res, 405, 'application/json', JSON.stringify({ ok: false, error: 'method' }), { Allow: 'GET, POST' });
  }

  // Host routing needs a UI that is not dsh, so it lives in the gate (before dsh sees
  // the request). It is also the only place that can repoint a domain: writes ride the
  // gate session, and every write is appended to routes-audit.log.
  if (url.pathname === '/__admin' || url.pathname.indexOf('/__admin/') === 0) {
    return adminRoute(req, res, url, base);
  }

  if (url.pathname === '/login' && req.method === 'GET') {
    const target = safeRedirect(url.searchParams.get('redirect_uri') || url.searchParams.get('next'));
    if (unsign(parseCookies(req.headers.cookie)[GATE_COOKIE])) {
      return send(res, 303, 'text/html; charset=utf-8', '', { Location: '/auth/token?r=' + encodeURIComponent(target) });
    }
    const c = newChallenge();
    const err = locked(ip) ? '尝试过于频繁，请 10 分钟后再试。' : '';
    return send(res, 200, 'text/html; charset=utf-8', authPage(c.id, c.seed, err, target, base));
  }

  if ((url.pathname === '/login' || url.pathname === '/auth') && req.method === 'POST') {
    const cold = newChallenge();
    const back = safeRedirect(url.searchParams.get('redirect_uri') || '');
    if (locked(ip)) return send(res, 429, 'text/html; charset=utf-8', authPage(cold.id, cold.seed, '尝试过于频繁，请 10 分钟后再试。', back, base));
    return readBody(req, 4096, (body) => {
      const f = new URLSearchParams(body);
      const cid = f.get('cid') || '';
      const nonce = f.get('nonce') || '';
      const code = f.get('code') || '';
      const pass = f.get('password') || '';
      const dest = safeRedirect(f.get('redirect') || back);
      const ch = takeChallenge(cid);
      const powPassed = !!ch && powOk(ch.seed, nonce, ch.bits);
      const codeOk = totpOk(code);
      const passOk = !!GATE_PASSWORD && safeEq(pass, GATE_PASSWORD);
      if (!powPassed || !codeOk || !passOk) {
        noteFail(ip);
        log('auth failed from', ip,
          !powPassed ? '(bad pow)' : !codeOk ? '(bad totp)' : '(bad password)');
        const c = newChallenge();
        const msg = !powPassed ? '工作量证明无效或已过期，请重试。'
          : !codeOk ? '动态验证码不正确或已过期。' : '密码不正确。';
        return send(res, 403, 'text/html; charset=utf-8', authPage(c.id, c.seed, msg, dest, base));
      }
      noteOk(ip);
      const grant = sign({ exp: Date.now() + 12 * 3600 * 1000, ip });
      log('auth ok from', ip);
      send(res, 303, 'text/html; charset=utf-8', '', {
        Location: '/auth/token?r=' + encodeURIComponent(dest),
        'Set-Cookie': GATE_COOKIE + '=' + grant + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200',
      });
    });
  }

  if (url.pathname === '/auth/token') {
    const target = safeRedirect(url.searchParams.get('r'));
    if (!unsign(parseCookies(req.headers.cookie)[GATE_COOKIE])) {
      return send(res, 303, 'text/html; charset=utf-8', '', {
        Location: '/login?redirect_uri=' + encodeURIComponent(target),
      });
    }
    return send(res, 200, 'text/html; charset=utf-8', tokenPage(target, base));
  }

  if (url.pathname === '/logout' || url.pathname === '/auth/logout') {
    return send(res, 303, 'text/html; charset=utf-8', '', {
      Location: '/', 'Set-Cookie': GATE_COOKIE + '=; Path=/; Max-Age=0',
    });
  }

  return false;
}

function serveMissing() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const g = handleGate(req, res, url);
    if (g !== false) return g;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(page('DSH 未安装完成', [
      '没有找到 <code>node_modules/@deepseek-ai/dsh/lib/bin.js</code>。',
      '说明启动时的 <code>npm install</code> 没有成功，或者还没跑完（首次装包通常 2-5 分钟）。',
      '看面板 Console 里 <code>npm error</code> 开头的行，那才是真正原因。',
      '装完后点 Restart，本进程会自动切换到 DSH。',
      '若报 <code>ENOSPC</code>：磁盘满了；若报 <code>ETIMEDOUT/ECONNRESET/403</code>：容器出网或镜像源不通。',
    ]));
  });
  server.on('error', (e) => { log('listen failed:', e.message); process.exit(1); });
  server.listen(OUTER, '0.0.0.0', () => {
    log('dependency missing, serving status page on 0.0.0.0:' + OUTER);
  });
}

// ------------------------------------------------------------- bundle replay cache
// A page load asks for ~93 plugin bundles and dsh builds each one on demand. That build
// holds the single JS thread for 20-30s, so every other RPC queues behind it and the
// browser looks "reconnecting". Replaying the exact same URL for a short while removes
// the repeated work. It deliberately does NOT rewrite the rev in the page: pinning revs
// once made every bundle 404 and broke the whole app. A changed rev is just a miss.
const BUNDLE_TTL = Number(process.env.LAUNCH_BUNDLE_TTL_MS || 60000);
const BUNDLE_MAX_BYTES = 24 * 1024 * 1024;
const BUNDLE_POOL_BYTES = 160 * 1024 * 1024;
const BUNDLE_MAX_ENTRIES = 64;
const bundleCache = new Map();
let bundlePool = 0;

function aeClass(req) {
  const ae = String(req.headers['accept-encoding'] || '');
  if (/\bbr\b/.test(ae)) return 'br';
  if (/\bgzip\b/.test(ae)) return 'gzip';
  return 'identity';
}

function bundleCacheKey(req) {
  if (req.method !== 'GET' || req.headers.range) return '';
  const raw = String(req.url || '');
  if (raw.indexOf('/plugins/??') !== 0) return '';
  return raw + '|' + aeClass(req);
}

function bundleCacheGet(key) {
  const e = bundleCache.get(key);
  if (!e) return null;
  if (Date.now() - e.at > BUNDLE_TTL) {
    bundleCache.delete(key);
    bundlePool -= e.body.length;
    return null;
  }
  bundleCache.delete(key);
  bundleCache.set(key, e);
  return e;
}

function bundleCacheSet(key, status, headers, body) {
  if (status !== 200 || !body.length || body.length > BUNDLE_MAX_BYTES) return;
  const old = bundleCache.get(key);
  if (old) bundlePool -= old.body.length;
  const h = {};
  for (const k of ['content-type', 'content-encoding', 'cache-control', 'etag', 'vary', 'last-modified']) {
    if (headers[k] !== undefined) h[k] = headers[k];
  }
  bundleCache.set(key, { at: Date.now(), status: status, headers: h, body: body });
  bundlePool += body.length;
  while (bundlePool > BUNDLE_POOL_BYTES || bundleCache.size > BUNDLE_MAX_ENTRIES) {
    const k = bundleCache.keys().next().value;
    if (k === undefined) break;
    const e = bundleCache.get(k);
    bundleCache.delete(k);
    bundlePool -= e.body.length;
  }
}

function bundleCacheStats() {
  return { entries: bundleCache.size, bytes: bundlePool };
}

/* ---- stale-while-revalidate cache for the market's expensive reads ----------------
   Opening the plugin market makes dsh recompute listBundles (1.0 MB), listPlugins
   (0.6 MB) and pluginInventory/list (1.5 MB) from scratch, plus a 17 MB registry pull;
   all of it runs on dsh's single thread, so the tab stalls and CPU pins at the cgroup
   cap. Those reads are pure: answer from cache, refresh in the background, and drop the
   whole table the instant a plugin is installed / enabled / upgraded. Plugin bundle URLs
   carry a content rev, so they are self-invalidating and need no eviction logic here. */

const SWR_ENABLED = process.env.LAUNCH_SWR !== '0';
const SWR_SCALE = Number(process.env.LAUNCH_SWR_SCALE || 1) || 1;
const SWR_MAX_BYTES = Number(process.env.LAUNCH_SWR_BYTES || 96 * 1024 * 1024);
const SWR_MAX_ENTRIES = 128;
const SWR_MAX_BODY = 32 * 1024 * 1024;
const SWR_DIR = path.join(ROOT, '.swr');
// group decides what a write invalidates: 'plugin' listings, 'live' sidebar/telemetry
// reads, 'route' market documents (the 17 MB catalog must survive a plugin install).
function swrPolicy(group, fresh, stale, extra) {
  const o = { group: group, fresh: fresh, stale: stale };
  if (extra) for (const k of Object.keys(extra)) o[k] = extra[k];
  return o;
}

const SWR_POLICY = {
  'pluginManager/listBundles': swrPolicy('plugin', 5 * 60e3, 60 * 60e3),
  'pluginManager/listPlugins': swrPolicy('plugin', 5 * 60e3, 60 * 60e3),
  'pluginInventory/list': swrPolicy('plugin', 5 * 60e3, 60 * 60e3),
  'pluginManager/listVersions': swrPolicy('plugin', 5 * 60e3, 30 * 60e3),
  '/dsh-market/installed': swrPolicy('plugin', 30e3, 5 * 60e3),
  '/dsh-market/updates': swrPolicy('plugin', 60e3, 10 * 60e3),
  '/dsh-market/registry': swrPolicy('route', 30 * 60e3, 24 * 60 * 60e3, { disk: true }),
  '/dsh-market/sidebar-entry': swrPolicy('live', 60e3, 10 * 60e3),
};

// Every page mount fires these read-only RPCs, and each one waits behind the previous
// on dsh's single thread (measured 3-18 s apiece; costMeter/getTurnCost alone ran 22x
// in one minute). A 30 s fresh window plus a long stale window turns that storm into
// one upstream call per method, while the UI still refreshes itself in the background.
const SWR_LIVE = [
  'settings/describe', 'agentPresets/list', 'credentials/describe',
  'web/listProviders', 'llm/listProviders', 'llm/listConfigurableProviders',
  'commands/list', 'permissionPresets/catalog', 'schedule/catalog', 'skills/list',
  'dshMnemon/settings', 'dshMnemon/read',
  'dynamicCordisRunner/inventory', 'dynamicCordisRunner/syncInspectManifest',
  'pluginMarket/overview', 'dshMarket/overview',
  'costMeter/getTurnCost', 'costMeter/getSessionCost', 'costMeter/getState',
  'costMeter/getStateSince', 'costMeter/getLocalState', 'costMeter/getContextIntegration',
  'costMeter/getSessionTrajectory', 'costMeter/getSessionBilling',
  'dsh-im/dsh-im-sidebar', 'dsh-im/dsh-im-delivery', 'dsh-im/dsh-im-language',
  'michengai/dsh-archive-manager/sidebar-entry',
  'michengai/dsh-archive-manager/sidebar-favorite-star',
  'session/modelCatalog', 'workspaceRegistry/favoriteSessions', 'present.host',
];
for (const m of SWR_LIVE) SWR_POLICY[m] = swrPolicy('live', 30e3, 10 * 60e3);
// A session list changes under the user's own hand: keep that window short.
SWR_POLICY['session/list'] = swrPolicy('live', 10e3, 60e3);

// A plugin write also invalidates live reads (the sidebar shows the new entry), but it
// must not touch the market documents; an ordinary write only touches live reads.
// Only the last path segment counts, and it must START with a write verb: matching the
// whole method name would flag reads too ('agentPreSETs/list' once cleared its own cache).
const SWR_WRITE_VERB = /^(set|save|add|create|delete|remove|rename|update|write|import|move|reset|stop|start|kill|apply|patch|clear|run|exec|abort|cancel|submit|send|install|uninstall|upgrade|rollback|activate|deactivate|enable|disable|toggle|mark|dismiss|remember|forget|register|upload)/i;
const SWR_WRITE_PLUGIN = /^(install|uninstall|upgrade|rollback|activate|deactivate)/i;
function swrWriteVerb(method) {
  const seg = String(method || '').split('/').pop() || '';
  const m = SWR_WRITE_VERB.exec(seg);
  return m ? m[0] : '';
}

const swrCache = new Map();
const swrInflight = new Map();
let swrBytes = 0;
const swrStats = { hit: 0, stale: 0, miss: 0, refresh: 0, fail: 0, clears: 0, diskHits: 0 };

function swrHash(buf) {
  let payload;
  try {
    const j = JSON.parse(buf.toString('utf8'));
    payload = j && j.payload !== undefined ? j.payload : j;
  } catch (e) {
    payload = buf.toString('utf8');
  }
  return crypto.createHash('sha1')
    .update(typeof payload === 'string' ? payload : JSON.stringify(payload)).digest('hex');
}

function swrBr(raw) {
  try {
    return zlib.brotliCompressSync(raw, { params: {
      [zlib.constants.BROTLI_PARAM_QUALITY]: raw.length > 1024 * 1024 ? 4 : 9,
      [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
    } });
  } catch (e) { return null; }
}

function swrGz(raw) {
  try { return zlib.gzipSync(raw, { level: raw.length > 1024 * 1024 ? 6 : 9 }); } catch (e) { return null; }
}

function swrAccount(e) { return (e.br ? e.br.length : 0) + (e.gz ? e.gz.length : 0) + (e.raw ? e.raw.length : 0); }

function swrDrop(key) {
  const e = swrCache.get(key);
  if (!e) return;
  swrBytes -= swrAccount(e);
  swrCache.delete(key);
}

function swrDiskFile(key) { return path.join(SWR_DIR, crypto.createHash('sha1').update(key).digest('hex')); }

function swrDiskWrite(key, e) {
  try {
    fs.mkdirSync(SWR_DIR, { recursive: true });
    const f = swrDiskFile(key);
    if (e.br) fs.writeFileSync(f + '.br', e.br);
    fs.writeFileSync(f + '.meta', JSON.stringify({ key: key, at: e.at, status: e.status,
      ctype: e.headers['content-type'], size: e.size }));
  } catch (err) { log('swr disk write failed: ' + err.message); }
}

function swrDiskLoad(key) {
  const policy = SWR_POLICY[key.split('|')[0]];
  if (!policy || !policy.disk) return null;
  try {
    const f = swrDiskFile(key);
    const meta = JSON.parse(fs.readFileSync(f + '.meta', 'utf8'));
    if (!meta || meta.key !== key) return null;
    if (Date.now() - meta.at > policy.stale * SWR_SCALE) return null;
    const br = fs.readFileSync(f + '.br');
    if (!br.length) return null;
    const e = { key: key, at: meta.at, lastHit: Date.now(), status: meta.status || 200,
      headers: { 'content-type': meta.ctype || 'application/json' }, size: meta.size || 0,
      br: br, gz: null, raw: null };
    swrCache.set(key, e);
    swrBytes += swrAccount(e);
    swrStats.diskHits++;
    return e;
  } catch (err) { return null; }
}

function swrStore(key, status, ctype, raw, cookie) {
  if (!raw || !raw.length || raw.length > SWR_MAX_BODY) return null;
  const prev = swrCache.get(key);
  if (prev) swrBytes -= swrAccount(prev);
  const e = {
    key: key, at: Date.now(), lastHit: Date.now(), status: status || 200,
    headers: { 'content-type': ctype || 'application/json' }, size: raw.length,
    br: swrBr(raw), gz: null, raw: raw.length <= 8 * 1024 * 1024 ? raw : null,
    cookie: cookie || '',
  };
  swrCache.delete(key);
  swrCache.set(key, e);
  swrBytes += swrAccount(e);
  while (swrBytes > SWR_MAX_BYTES || swrCache.size > SWR_MAX_ENTRIES) {
    const k = swrCache.keys().next().value;
    if (k === undefined) break;
    swrDrop(k);
  }
  const policy = SWR_POLICY[key.split('|')[0]];
  if (policy && policy.disk) swrDiskWrite(key, e);
  return e;
}

function swrPick(e, aeRaw) {
  const ae = String(aeRaw || '');
  if (e.br && /(^|[,\s])br(\s*[,;]|$)/.test(ae)) return { body: e.br, enc: 'br' };
  if (/(^|[,\s])gzip/.test(ae)) {
    if (!e.gz) {
      let src = e.raw;
      if (!src && e.br) { try { src = zlib.brotliDecompressSync(e.br); } catch (err) { src = null; } }
      if (src) e.gz = swrGz(src);
    }
    if (e.gz) return { body: e.gz, enc: 'gzip' };
  }
  if (!e.raw && e.br) { try { e.raw = zlib.brotliDecompressSync(e.br); } catch (err) { e.raw = null; } }
  return e.raw ? { body: e.raw, enc: '' } : null;
}

function swrServe(req, res, url, e, how, t0) {
  const v = swrPick(e, req.headers['accept-encoding']);
  if (!v) return send(res, 500, 'application/json', JSON.stringify({ ok: false, error: 'cache-variant' }));
  const h = {
    'content-type': e.headers['content-type'] || 'application/json',
    'cache-control': url.pathname === '/dsh-market/registry' ? 'public, max-age=300' : 'no-store',
    'x-launcher-cache': how,
    'age': String(Math.floor((Date.now() - e.at) / 1000)),
    'content-length': String(v.body.length),
  };
  if (v.enc) h['content-encoding'] = v.enc;
  e.lastHit = Date.now();
  reqLog([new Date().toISOString(), Date.now() - t0, 0, v.body.length, e.status,
    req.method, req.url, normHost(req.headers['x-forwarded-host'] || req.headers.host) || '-',
    '(' + how + ')'].join(' '));
  res.writeHead(e.status || 200, h);
  res.end(v.body);
}

// dsh answers RPCs with {"type":"server-response","result":{"ok":true,...}} and serves
// the market catalog as a bare {"registry":...,"hostVersion":...} document; both
// envelopes must be recognized. Anything that fails to parse is never cached — that
// check is also what keeps a half-streamed catalog out of the cache.
function swrAccept(status, buf, base) {
  if (status !== 200 || !buf || !buf.length) return false;
  let j;
  try { j = JSON.parse(buf.toString('utf8')); } catch (e) { return false; }
  if (!j || typeof j !== 'object') return false;
  if (String(base || '').indexOf('/dsh-market/') === 0) return Object.keys(j).length > 0;
  const r = j.result || j;
  return !!(r && r.ok === true);
}

function swrFetch(spec, cb) {
  const overrides = { 'accept-encoding': 'identity' };
  if (spec.body) overrides['content-length'] = String(spec.body.length);
  const up = http.request({
    host: INNER_HOST, port: INNER_PORT, method: spec.method, path: spec.path,
    headers: innerHeaders(spec.headers, overrides),
  }, (ur) => {
    const parts = [];
    let total = 0;
    ur.on('data', (d) => { total += d.length; if (total <= SWR_MAX_BODY) parts.push(d); });
    ur.on('end', () => cb(null, { status: ur.statusCode, headers: ur.headers,
      buf: Buffer.concat(parts), complete: total <= SWR_MAX_BODY }));
    ur.on('error', (e) => cb(e));
  });
  up.on('error', (e) => cb(e));
  up.setTimeout(300000, () => up.destroy(new Error('swr upstream timeout')));
  if (spec.body) up.end(spec.body); else up.end();
}

// One refresh in flight per key, ever: a stale entry that five tabs hit at once must
// still cost dsh exactly one rebuild.
function swrRefresh(key, spec) {
  if (swrInflight.has(key)) return;
  swrInflight.set(key, []);
  swrStats.refresh++;
  swrFetch(spec, (err, r) => {
    swrInflight.delete(key);
    if (err || !r || !r.complete || !swrAccept(r.status, r.buf, key.split('|')[0])) { swrStats.fail++; return; }
    swrStore(key, r.status, r.headers['content-type'], r.buf, spec.headers && spec.headers.cookie);
  });
}

function swrGroupOf(key) {
  const p = SWR_POLICY[key.split('|')[0]];
  return (p && p.group) || 'live';
}

function swrClear(reason, groups) {
  let dropped = 0;
  for (const k of Array.from(swrCache.keys())) {
    if (groups && groups.indexOf(swrGroupOf(k)) < 0) continue;
    swrDrop(k);
    dropped++;
  }
  if (!dropped && groups) return;
  swrStats.clears++;
  log('swr cache cleared (' + reason + ')');
}

// Writes are the only source of staleness we cannot see the end of, so drop the
// affected families up front: the reply itself is never cached.
function swrInvalidate(method) {
  if (!SWR_ENABLED) return;
  const verb = swrWriteVerb(method);
  if (!verb) return;
  if (SWR_WRITE_PLUGIN.test(verb)) return swrClear(method + ' (plugin)', ['plugin', 'live']);
  return swrClear(method, ['live']);
}

function swrReport() {
  const now = Date.now();
  return {
    enabled: SWR_ENABLED,
    entries: swrCache.size,
    bytes: swrBytes,
    maxBytes: SWR_MAX_BYTES,
    stats: swrStats,
    policy: SWR_POLICY,
    items: Array.from(swrCache.values()).map((e) => ({
      key: e.key,
      ageSec: Math.round((now - e.at) / 1000),
      idleSec: Math.round((now - (e.lastHit || e.at)) / 1000),
      size: e.size,
      memory: swrAccount(e),
      br: e.br ? e.br.length : 0,
    })),
  };
}

// Keep the registry warm only while somebody is actually using the site: a background
// pull costs dsh ~2 minutes of CPU, which is silly to spend on an idle instance.
function swrKeepWarm() {
  if (!SWR_ENABLED) return;
  const now = Date.now();
  for (const e of Array.from(swrCache.values())) {
    const policy = SWR_POLICY[e.key.split('|')[0]];
    if (!policy || !policy.disk) continue;
    if (now - e.at < policy.fresh * 0.8 * SWR_SCALE) continue;
    if (now - (e.lastHit || e.at) > 20 * 60e3) continue;
    if (swrInflight.has(e.key)) continue;
    swrRefresh(e.key, { method: 'GET', path: '/' + e.key.split('|')[0].replace(/^\//, ''),
      headers: e.cookie ? { cookie: e.cookie } : {} });
  }
}

function proxy() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const t0 = Date.now();
    let upMs = 0;
    let rxBytes = 0;
    const g = handleGate(req, res, url);
    if (g !== false) return g;

    const hasDsh = dshGranted(req);
    const hasToken = url.searchParams.has('token');

    // Host -> backend. A host missing from routes.json always falls back to dsh: an
    // empty or broken table must never be able to turn the site into a 502.
    routesMaybeReload();
    const route = routeFor(req);
    if (!route.isDsh) {
      const allowed = route.auth === 'none' ? true
        : route.auth === 'gate' ? gateGranted(req)
        : (hasDsh || hasToken);
      if (!allowed) {
        return send(res, 303, 'text/html; charset=utf-8', '', {
          Location: '/login?redirect_uri=' + encodeURIComponent(safeRedirect(req.url)),
        });
      }
      return proxyService(req, res, url, route);
    }

    // Already authenticated to dsh? then never show the gate. A ?token= link is the
    // credential itself, so it must pass through even before the dsh cookie exists.
    if (!hasDsh && !hasToken) {
      // Same shape as the reference auth: the target lives in the URL, so the
      // service being protected just redirects here with ?redirect_uri=.
      const target = safeRedirect(req.url);
      return send(res, 303, 'text/html; charset=utf-8', '', {
        Location: '/login?redirect_uri=' + encodeURIComponent(target),
      });
    }

    // Carry ?next= through the token exchange: dsh answers the token link with a
    // 303 to "/", so that single response is the only place to redirect deeper.
    const nextRaw = url.searchParams.get('next');
    const next = nextRaw ? safeRedirect(nextRaw) : '';
    const apiMethod = url.pathname.indexOf('/api/') === 0 ? url.pathname.slice(5) : '';
    // Installing / enabling / upgrading a plugin invalidates every cached listing.
    swrInvalidate(apiMethod || url.pathname);

    // The document path rewrites plugin revs in place, so it needs plain text from
    // dsh: ask for identity rather than unwrapping a compressed stream.
    const docGet = req.method === 'GET' && String(req.headers.accept || '').indexOf('text/html') >= 0;
    const forward = (body, cacheKey) => {
    const overrides = body ? { 'content-length': String(body.length) } : {};
    if (docGet) overrides['accept-encoding'] = 'identity';
    const up = http.request({
      host: INNER_HOST, port: INNER_PORT, method: req.method, path: req.url,
      headers: innerHeaders(req.headers, overrides),
    }, (ur) => {
      // A dsh-auth cookie survives the 30-day browser lifetime but NOT a dsh restart:
      // the session is signed against the launch token, which rotates every boot. dsh
      // then answers a navigation with a bare 401 text body, so the browser keeps an
      // app shell whose every RPC fails ("stuck on loading plugins"). Turn that into a
      // trip through the gate instead, and drop the dead cookie on the way.
      if (ur.statusCode === 401 && wantsDocument(req)) {
        const stale = Object.keys(parseCookies(req.headers.cookie))
          .filter((k) => k.indexOf('dsh-auth-') === 0)
          .map((k) => k + '=; Path=/; Max-Age=0');
        res.writeHead(303, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          Location: '/login?redirect_uri=' + encodeURIComponent(safeRedirect(req.url)),
          'Set-Cookie': stale.length ? stale : ['dsh-stale=; Path=/; Max-Age=0'],
        });
        res.end();
        return;
      }
      const h = relaxCookies(ur.headers, url);
      if (next && next !== '/' && ur.statusCode >= 300 && ur.statusCode < 400) h.location = next;
      upMs = Date.now() - t0;
      ur.on('data', (d) => { rxBytes += d.length; });
      res.on('finish', () => {
        // The host goes last so existing column-slicing probes keep working.
        reqLog([new Date().toISOString(), Date.now() - t0, upMs, rxBytes, ur.statusCode,
          req.method, req.url, normHost(req.headers['x-forwarded-host'] || req.headers.host) || '-'].join(' '));
      });
      // Bundle responses are the expensive ones, so buffer them and replay the bytes.
      if (cacheKey) {
        const bparts = [];
        let btotal = 0;
        ur.on('data', (d) => { btotal += d.length; if (btotal <= BUNDLE_MAX_BYTES) bparts.push(d); });
        ur.on('end', () => {
          const buf = Buffer.concat(bparts);
          if (ur.statusCode === 200 && btotal <= BUNDLE_MAX_BYTES && buf.length) {
            bundleCacheSet(cacheKey, ur.statusCode, h, buf);
          }
          delete h['transfer-encoding'];
          delete h['content-length'];
          h['content-length'] = String(buf.length);
          h['x-launcher-cache'] = 'MISS';
          if (!res.headersSent) { res.writeHead(ur.statusCode || 502, h); res.end(buf); }
        });
        return;
      }
      const htmlDoc = req.method === 'GET' && ur.statusCode === 200 &&
        String(ur.headers['content-type'] || '').indexOf('text/html') === 0;
      if (htmlDoc) {
        const parts = [];
        let total = 0;
        ur.on('data', (d) => { total += d.length; if (total <= 512 * 1024) parts.push(d); });
        ur.on('end', () => {
          let out = Buffer.concat(parts);
          try {
            if (ur.headers['content-encoding'] === 'gzip') out = zlib.gunzipSync(out);
            else if (ur.headers['content-encoding'] === 'br') out = zlib.brotliDecompressSync(out);
            delete h['content-encoding'];
            let _page = out.toString('utf8');
            // The tab title is the only chrome that names the site; keep it on the
            // canonical domain instead of whatever dsh was built against.
            if (route.isDsh) {
              _page = _page.replace(/<title>[\s\S]*?<\/title>/i, '<title>' + pageTitleFor(requestBase(req)) + '</title>');
            }
            out = Buffer.from(_page, 'utf8');
          } catch (e) {}
          delete h['content-length'];
          delete h['transfer-encoding'];
          h['content-length'] = String(out.length);
          if (!res.headersSent) { res.writeHead(ur.statusCode, h); res.end(out); }
        });
        return;
      }
      res.writeHead(ur.statusCode || 502, h);
      ur.pipe(res);
    });
    up.on('error', (e) => {
      if (res.headersSent) { res.destroy(); return; }
      res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(page('DSH 还没起来', [
        '<code>' + e.code + '</code> ' + e.message,
        '正在连 <code>' + INNER_HOST + ':' + INNER_PORT + '</code>。',
        '请回面板 Console 看 dsh 自身的输出，通常是缺 DEEPSEEK_API_KEY 或在初始化 profile。',
      ]));
    });
    if (body) up.end(body); else req.pipe(up);
    };

    // Cached reads for the plugin market: answer immediately, rebuild in background.
    const swrBase = !SWR_ENABLED ? '' : (url.pathname.indexOf('/dsh-market/') === 0 && SWR_POLICY[url.pathname]
      ? url.pathname : (apiMethod && SWR_POLICY[apiMethod] ? apiMethod : ''));
    if (swrBase) {
      const policy = SWR_POLICY[swrBase];
      const now = Date.now();
      const fresh = policy.fresh * SWR_SCALE;
      const stale = policy.stale * SWR_SCALE;
      const handle = (bodyBuf) => {
        const key = swrBase + '|' + (bodyBuf ? swrHash(bodyBuf)
          : 'g' + crypto.createHash('sha1').update(req.url).digest('hex'));
        const spec = { method: req.method, path: req.url, headers: req.headers, body: bodyBuf };
        let e = swrCache.get(key);
        if (!e && policy.disk) e = swrDiskLoad(key);
        if (e) {
          if (now - e.at <= fresh) { swrStats.hit++; return swrServe(req, res, url, e, 'SWR-HIT', t0); }
          if (now - e.at <= stale) {
            swrStats.stale++;
            swrServe(req, res, url, e, 'SWR-STALE', t0);
            return swrRefresh(key, spec);
          }
          swrDrop(key);
        }
        const waiting = swrInflight.get(key);
        if (waiting) { waiting.push({ req: req, res: res, url: url, t0: t0 }); return; }
        swrInflight.set(key, []);
        swrStats.miss++;
        swrFetch(spec, (err, r) => {
          const waiters = swrInflight.get(key) || [];
          swrInflight.delete(key);
          const cookie = (req.headers && req.headers.cookie) || '';
          if (err || !r || !r.complete) {
            swrStats.fail++;
            if (!res.headersSent && !res.writableEnded) {
              send(res, 502, 'application/json',
                JSON.stringify({ ok: false, error: 'cache-fill-failed', detail: String((err && err.message) || 'incomplete') }));
            }
          } else {
            const storable = swrAccept(r.status, r.buf, swrBase);
            const ent = storable ? swrStore(key, r.status, r.headers['content-type'], r.buf, cookie) : null;
            if (!res.headersSent && !res.writableEnded) {
              // The fill asked dsh for identity bytes, so re-send in the client's own
              // encoding: a 17 MB registry would otherwise crawl the uplink as plain text.
              const pick = ent ? swrPick(ent, req.headers['accept-encoding']) : null;
              if (pick) {
                const hh = {
                  'content-type': ent.headers['content-type'] || 'application/json',
                  'content-length': String(pick.body.length),
                  'x-launcher-cache': 'SWR-MISS',
                  'cache-control': url.pathname === '/dsh-market/registry' ? 'public, max-age=300' : 'no-store',
                };
                if (pick.enc) hh['content-encoding'] = pick.enc;
                res.writeHead(r.status || 502, hh);
                res.end(pick.body);
              } else {
                const h = {};
                for (const k of Object.keys(r.headers)) if (HOP_HEADERS.indexOf(k) < 0) h[k] = r.headers[k];
                delete h['transfer-encoding'];
                h['content-length'] = String(r.buf.length);
                h['x-launcher-cache'] = 'SWR-MISS';
                res.writeHead(r.status || 502, h);
                res.end(r.buf);
              }
            }
          }
          for (const w of waiters) {
            if (!w.res || w.res.headersSent || w.res.writableEnded) continue;
            const ready = swrCache.get(key);
            if (ready) { swrStats.hit++; swrServe(w.req, w.res, w.url, ready, 'SWR-HIT', w.t0); }
            else {
              swrStats.fail++;
              send(w.res, 502, 'application/json', JSON.stringify({ ok: false, error: 'cache-fill-failed' }));
            }
          }
        });
      };
      if (req.method === 'GET' || req.method === 'HEAD') return handle(null);
      const parts = [];
      let total = 0;
      req.on('data', (d) => { total += d.length; if (total <= 2 * 1024 * 1024) parts.push(d); });
      req.on('end', () => handle(Buffer.concat(parts)));
      return;
    }

    const bundleKey = bundleCacheKey(req);
    if (bundleKey) {
      const hit = bundleCacheGet(bundleKey);
      if (hit) {
        const hh = Object.assign({}, hit.headers, {
          'content-length': String(hit.body.length), 'x-launcher-cache': 'HIT',
        });
        reqLog([new Date().toISOString(), Date.now() - t0, 0, hit.body.length, hit.status,
          req.method, req.url,
          normHost(req.headers['x-forwarded-host'] || req.headers.host) || '-',
          '(bundle-cache HIT)'].join(' '));
        res.writeHead(hit.status, hh);
        res.end(hit.body);
        return;
      }
      return forward(null, bundleKey);
    }
    forward(null);
  });

  server.on('upgrade', (req, socket, head) => {
    // The gate is cookie-based, so it must cover the websocket path too: a browser
    // sends its cookies on upgrade, but a bare socket client sends none.
    routesMaybeReload();
    const route = routeFor(req);
    if (route.ws === false) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    const allowed = route.auth === 'none' ? true
      : route.auth === 'gate' ? gateGranted(req)
      : dshGranted(req);
    if (!allowed) {
      // end() flushes then FINs; write()+destroy() would drop the response bytes.
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    const up = net.connect(route.target.port, route.target.host, () => {
      const hdrs = Object.entries(serviceHeaders(req.headers, route))
        .map(([k, v]) => k + ': ' + (Array.isArray(v) ? v.join(', ') : v)).join('\r\n');
      up.write(req.method + ' ' + req.url + ' HTTP/1.1\r\n' + hdrs + '\r\n\r\n');
      if (head && head.length) up.write(head);
      up.pipe(socket); socket.pipe(up);
    });
    const kill = () => { up.destroy(); socket.destroy(); };
    up.on('error', kill); socket.on('error', kill);
  });

  server.on('error', (e) => { log('listen failed:', e.message); process.exit(1); });
  server.listen(OUTER, '0.0.0.0', () => {
    log('proxy 0.0.0.0:' + OUTER + ' -> ' + INNER_HOST + ':' + INNER_PORT);
    log('auth page: ' + PUBLIC_URL + '/   token json: /__boot?key=<LAUNCH_ADMIN_KEY>');
  });
}

// -------------------------------------------------------------- gateway routes
// One public port serves several backends, chosen by the Host header. The table is
// plain JSON (routes.json) so it can be edited by hand, and it is re-read whenever its
// mtime changes: adding a service never needs a restart. A table that fails any check
// is rejected as a whole and the previous one keeps serving; a host that is not listed
// always goes to dsh, because that default is worth more than any feature here.
let routesState = { version: 1, list: [] };
let routesStamp = -1;

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?){1,}$/;
const TARGET_RE = /^127\.0\.0\.1:([0-9]{1,5})$/;
const HOP_HEADERS = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade'];

function defaultRoute() {
  return { host: '', target: { host: INNER_HOST, port: INNER_PORT }, auth: 'dsh',
    ws: true, timeoutMs: 0, note: 'dsh (default)', isDsh: true };
}

function normHost(raw) {
  return String(raw || '').split(',')[0].trim().toLowerCase()
    .replace(/:[0-9]+$/, '').replace(/\.$/, '');
}

function validateRoutes(obj) {
  if (!obj || typeof obj !== 'object') return { ok: false, error: 'not an object' };
  if (obj.version !== 1) return { ok: false, error: 'version must be 1' };
  const list = Array.isArray(obj.routes) ? obj.routes : null;
  if (!list) return { ok: false, error: 'routes must be an array' };
  if (!list.length || list.length > 32) return { ok: false, error: 'routes must hold 1..32 entries' };
  const out = [];
  const seen = {};
  for (const r of list) {
    if (!r || typeof r !== 'object') return { ok: false, error: 'route must be an object' };
    const host = normHost(r.host);
    if (!HOST_RE.test(host) || host.length > 253) return { ok: false, error: 'bad host: ' + host };
    if (seen[host]) return { ok: false, error: 'duplicate host: ' + host };
    seen[host] = 1;
    const m = TARGET_RE.exec(String(r.target || ''));
    if (!m) return { ok: false, error: 'bad target (127.0.0.1:PORT): ' + r.target };
    const port = Number(m[1]);
    if (!(port >= 1 && port <= 65535)) return { ok: false, error: 'bad port: ' + port };
    if (port === OUTER) return { ok: false, error: 'target loops back to the public port' };
    const auth = String(r.auth || 'dsh');
    if (auth !== 'dsh' && auth !== 'gate' && auth !== 'none') return { ok: false, error: 'bad auth: ' + auth };
    if (port !== INNER_PORT && auth === 'dsh') {
      return { ok: false, error: 'only the dsh port may use auth "dsh" (host ' + host + ')' };
    }
    const timeoutMs = r.timeoutMs == null ? 0 : Number(r.timeoutMs);
    if (!(timeoutMs === 0 || (timeoutMs >= 5000 && timeoutMs <= 120000))) {
      return { ok: false, error: 'bad timeoutMs: ' + r.timeoutMs };
    }
    out.push({
      host: host,
      target: { host: '127.0.0.1', port: port },
      auth: auth,
      ws: r.ws === false ? false : true,
      timeoutMs: timeoutMs,
      note: String(r.note || '').replace(/[\u0000-\u001f]/g, '').slice(0, 60),
      isDsh: port === INNER_PORT,
    });
  }
  return { ok: true, routes: out };
}

function loadRoutes() {
  let raw = null;
  try { raw = fs.readFileSync(ROUTES_FILE, 'utf8'); }
  catch (e) {
    routesState = { version: 1, list: [] };
    return;
  }
  let obj = null;
  try { obj = JSON.parse(raw); }
  catch (e) { log('routes.json is not JSON (' + e.message + '); keeping the old table'); return; }
  const v = validateRoutes(obj);
  if (!v.ok) { log('routes.json rejected (' + v.error + '); keeping the old table'); return; }
  routesState = { version: 1, list: v.routes };
  log('routes: ' + v.routes.length + ' host(s); every other host -> dsh');
}

function routesMaybeReload() {
  let st = null;
  try { st = fs.statSync(ROUTES_FILE); }
  catch (e) {
    if (routesState.list.length) routesState = { version: 1, list: [] };
    routesStamp = -1;
    return;
  }
  if (st.mtimeMs !== routesStamp) { routesStamp = st.mtimeMs; loadRoutes(); }
}

function saveRoutes(obj) {
  const v = validateRoutes(obj);
  if (!v.ok) return { ok: false, error: v.error };
  const clean = {
    version: 1,
    default: 'dsh',
    routes: v.routes.map((r) => ({
      host: r.host, target: '127.0.0.1:' + r.target.port, auth: r.auth,
      ws: r.ws, timeoutMs: r.timeoutMs, note: r.note,
    })),
  };
  const body = JSON.stringify(clean, null, 2) + String.fromCharCode(10);
  const tmp = ROUTES_FILE + '.tmp';
  try {
    fs.writeFileSync(tmp, body);
    if (fs.existsSync(ROUTES_FILE)) { try { fs.copyFileSync(ROUTES_FILE, ROUTES_BAK); } catch (e) {} }
    fs.renameSync(tmp, ROUTES_FILE);
  } catch (e) { return { ok: false, error: 'write failed: ' + e.message }; }
  routesStamp = -1;
  routesMaybeReload();
  return { ok: true, routes: routesState.list.length };
}

function audit(req, action, detail) {
  try {
    let st = null;
    try { st = fs.statSync(AUDIT_LOG); } catch (e) {}
    if (st && st.size > AUDIT_LOG_MAX) fs.renameSync(AUDIT_LOG, AUDIT_LOG + '.1');
    fs.appendFileSync(AUDIT_LOG, [new Date().toISOString(), clientIp(req),
      normHost(req.headers['x-forwarded-host'] || req.headers.host) || '-', action,
      String(detail || '')].join(' ') + String.fromCharCode(10));
  } catch (e) {}
}

function routeFor(req) {
  const host = normHost(req.headers['x-forwarded-host'] || req.headers.host);
  for (const r of routesState.list) if (r.host === host) return r;
  return defaultRoute();
}

function gateGranted(req) {
  return !!unsign(parseCookies(req.headers.cookie)[GATE_COOKIE]);
}

function dshGranted(req) {
  return Object.keys(parseCookies(req.headers.cookie)).some((k) => k.indexOf('dsh-auth-') === 0);
}

// A plain host header is what the backend sees when it is not dsh: dsh needs the
// loopback authority (its cookie is signed against it), any other service wants to
// know which public name it was reached by.
function serviceHeaders(src, route) {
  if (route.isDsh) return innerHeaders(src);
  const h = Object.assign({}, src);
  delete h['x-forwarded-host'];
  if (!h['x-forwarded-proto']) h['x-forwarded-proto'] = 'https';
  return h;
}

function proxyService(req, res, url, route) {
  const t0 = Date.now();
  let upMs = 0;
  let rxBytes = 0;
  const up = http.request({
    host: route.target.host, port: route.target.port, method: req.method, path: req.url,
    headers: serviceHeaders(req.headers, route),
  }, (ur) => {
    upMs = Date.now() - t0;
    const h = {};
    for (const k of Object.keys(ur.headers)) if (HOP_HEADERS.indexOf(k) < 0) h[k] = ur.headers[k];
    res.on('finish', () => {
      reqLog([new Date().toISOString(), Date.now() - t0, upMs, rxBytes, ur.statusCode,
        req.method, req.url, route.host || '-'].join(' '));
    });
    ur.on('data', (d) => { rxBytes += d.length; });
    res.writeHead(ur.statusCode || 502, h);
    ur.pipe(res);
  });
  if (route.timeoutMs) {
    up.setTimeout(route.timeoutMs, () => { up.destroy(new Error('upstream timeout after ' + route.timeoutMs + 'ms')); });
  }
  up.on('error', (e) => {
    if (res.headersSent) { res.destroy(); return; }
    send(res, 502, 'text/html; charset=utf-8', page('后端不可用', [
      '<code>' + escHtml(e.code || e.message) + '</code> ' + escHtml(e.message || ''),
      '<code>' + escHtml(route.host) + '</code> 指向 <code>' +
        escHtml(route.target.host + ':' + route.target.port) + '</code>，连不上。',
      '改 <code>routes.json</code> 保存即生效，不需要重启。',
    ]));
  });
  req.on('aborted', () => { try { up.destroy(); } catch (e) {} });
  req.pipe(up);
}

function probeTarget(t, cb) {
  const s = net.connect(t.port, t.host);
  const t0 = Date.now();
  let spent = false;
  const done = (ok, err) => {
    if (spent) return;
    spent = true;
    try { s.destroy(); } catch (e) {}
    cb({ ok: ok, rttMs: Date.now() - t0, error: err || '' });
  };
  s.setTimeout(2500, () => done(false, 'timeout'));
  s.on('connect', () => done(true));
  s.on('error', (e) => done(false, e.code || e.message));
}

// == admin assets (generated by deploy/build-admin.js — edit deploy/admin/* instead) ==
const ADMIN_CSS = "\n:root{\n  --bg:#0b1020; --bg2:#121a33; --panel:#151d36; --panel2:#1b2440;\n  --line:#28324f; --line2:#33406a;\n  --txt:#e8edf9; --dim:#9aa7c7; --dim2:#6f7da0;\n  --acc:#5b8cff; --acc2:#8f6bff; --ok:#35d39a; --warn:#ffb454; --bad:#ff5f7a;\n  --shadow:0 10px 30px rgba(3,8,22,.45);\n  --mono:ui-monospace,SFMono-Regular,\"Cascadia Mono\",Menlo,Consolas,monospace;\n  --sans:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"PingFang SC\",\"Hiragino Sans GB\",\"Microsoft YaHei\",sans-serif;\n}\n@media (prefers-color-scheme:light){\n  :root{--bg:#f5f7fc;--bg2:#eaeefb;--panel:#ffffff;--panel2:#f4f6fd;--line:#e2e7f4;--line2:#cfd7ec;\n    --txt:#101833;--dim:#5a6784;--dim2:#8b97b3;--shadow:0 8px 24px rgba(24,40,90,.10);}\n}\n*{box-sizing:border-box}\nhtml,body{margin:0;padding:0}\nbody{background:radial-gradient(1200px 600px at 12% -10%,rgba(91,140,255,.18),transparent 60%),\n  radial-gradient(900px 500px at 100% 0%,rgba(143,107,255,.16),transparent 55%),var(--bg);\n  color:var(--txt);font:14px/1.6 var(--sans);min-height:100vh;-webkit-font-smoothing:antialiased}\na{color:var(--acc);text-decoration:none}\ncode,.mono,pre,input[type=text],select,textarea{font-family:var(--mono)}\n.wrap{max-width:1180px;margin:0 auto;padding:0 18px 64px}\n\n/* header */\nheader.top{position:sticky;top:0;z-index:30;backdrop-filter:blur(14px);\n  background:color-mix(in srgb,var(--bg) 78%,transparent);border-bottom:1px solid var(--line)}\n.top-in{max-width:1180px;margin:0 auto;padding:12px 18px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}\n.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.2px}\n.logo{width:28px;height:28px;border-radius:9px;background:linear-gradient(135deg,var(--acc),var(--acc2));\n  display:grid;place-items:center;color:#fff;font-size:13px;font-weight:800;box-shadow:0 6px 18px rgba(91,140,255,.35)}\n.host{font-family:var(--mono);font-size:12px;color:var(--dim);background:var(--panel);\n  border:1px solid var(--line);padding:3px 9px;border-radius:999px}\n.spacer{flex:1}\n.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:var(--panel);\n  padding:5px 11px;border-radius:999px;font-size:12.5px;color:var(--dim);white-space:nowrap}\n.pill b{color:var(--txt);font-weight:600}\n.dot{width:8px;height:8px;border-radius:50%;background:var(--dim2);box-shadow:0 0 0 3px rgba(255,255,255,.04)}\n.dot.on{background:var(--ok);box-shadow:0 0 0 3px rgba(53,211,154,.16)}\n.dot.wait{background:var(--warn);box-shadow:0 0 0 3px rgba(255,180,84,.16);animation:pulse 1.4s infinite}\n.dot.off{background:var(--bad);box-shadow:0 0 0 3px rgba(255,95,122,.16)}\n@keyframes pulse{50%{opacity:.35}}\n\n/* buttons */\nbutton{font:inherit;color:var(--txt);background:var(--panel2);border:1px solid var(--line2);\n  padding:7px 13px;border-radius:10px;cursor:pointer;transition:.15s transform,.15s background,.15s border-color}\nbutton:hover{background:var(--panel);border-color:var(--acc)}\nbutton:active{transform:translateY(1px)}\nbutton.primary{background:linear-gradient(135deg,var(--acc),var(--acc2));border:0;color:#fff;font-weight:600;\n  box-shadow:0 8px 20px rgba(91,140,255,.28)}\nbutton.primary:hover{filter:brightness(1.07)}\nbutton.ghost{background:transparent}\nbutton.danger{color:var(--bad);border-color:rgba(255,95,122,.45)}\nbutton:disabled{opacity:.45;cursor:not-allowed;transform:none}\nbutton.sm{padding:4px 9px;font-size:12.5px;border-radius:8px}\n\n/* tabs */\nnav.tabs{display:flex;gap:6px;margin:18px 0 16px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:10px}\nnav.tabs button{border:0;background:transparent;color:var(--dim);padding:7px 12px;border-radius:9px;font-weight:600}\nnav.tabs button:hover{background:var(--panel);color:var(--txt)}\nnav.tabs button.on{background:var(--panel);color:var(--txt);box-shadow:inset 0 0 0 1px var(--line2)}\n\n/* cards */\n.grid{display:grid;gap:14px}\n.g4{grid-template-columns:repeat(4,minmax(0,1fr))}\n.g2{grid-template-columns:repeat(2,minmax(0,1fr))}\n.g3{grid-template-columns:repeat(3,minmax(0,1fr))}\n@media(max-width:900px){.g4,.g3,.g2{grid-template-columns:1fr}}\n.card{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);\n  border-radius:16px;padding:16px 18px;box-shadow:var(--shadow)}\n.card h2{margin:0 0 4px;font-size:15px;letter-spacing:.2px}\n.card .hint{color:var(--dim);font-size:12.5px;margin:0 0 12px}\n.stat .k{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.08em}\n.stat .v{font-size:22px;font-weight:700;font-family:var(--mono);margin-top:2px}\n.stat .s{color:var(--dim2);font-size:12px}\n.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}\n.sec{margin-top:18px}\n\n/* tables */\ntable{width:100%;border-collapse:collapse;font-size:13px}\nth,td{padding:9px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle}\nth{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em}\ntbody tr:hover{background:rgba(91,140,255,.06)}\ntd.mono,th.mono{font-family:var(--mono);font-size:12.5px}\n.tbl-wrap{overflow:auto;border-radius:12px;border:1px solid var(--line)}\n.tbl-wrap table{border:0}\n\n/* route rows: a card per host so a phone shows whole values, not \"free-c\" */\n#rt{display:flex;flex-direction:column}\n.rt{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr) 92px 58px minmax(0,1fr) 66px;\n  gap:10px;align-items:end;padding:12px 2px;border-bottom:1px solid var(--line)}\n.rt:last-child{border-bottom:0}\n.rt .fld{display:flex;flex-direction:column;gap:5px;min-width:0}\n.rt .fld>span{font-size:11px;color:var(--dim2);letter-spacing:.05em;line-height:1.2}\n.rt .f-ws{align-items:flex-start}\n.rt .f-ws>span{margin-bottom:1px}\n.rt .f-del{height:33px;white-space:nowrap}\n@media(max-width:720px){\n  .rt{grid-template-columns:1fr 1fr;gap:10px 12px;padding:14px 0}\n  .rt .f-host,.rt .f-note{grid-column:1/-1}\n  .rt .f-del{grid-column:1/-1;width:100%;height:36px}\n  input[type=text],select{font-size:14px;padding:8px 10px}\n}\n@media(max-width:360px){.rt{grid-template-columns:1fr}}\n\n/* forms inside route table */\ninput[type=text],select{background:var(--bg2);border:1px solid var(--line2);color:var(--txt);\n  border-radius:8px;padding:6px 9px;font-size:12.5px;width:100%}\ninput[type=text]:focus,select:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px rgba(91,140,255,.16)}\ninput[type=checkbox]{accent-color:var(--acc);width:15px;height:15px}\n\n/* logs */\npre.log{background:#070c19;color:#cfe0ff;border:1px solid var(--line);border-radius:12px;\n  padding:12px 14px;max-height:480px;overflow:auto;font-size:12.3px;line-height:1.55;margin:0;white-space:pre-wrap;word-break:break-all}\n@media (prefers-color-scheme:light){pre.log{background:#0d1224;color:#d6e2ff}}\npre.log .l-err{color:#ff9db0}\npre.log .l-warn{color:#ffcf8a}\npre.log .l-dim{color:#8aa0c8}\n\n/* modal + toast */\n.mask{position:fixed;inset:0;background:rgba(4,8,18,.62);backdrop-filter:blur(3px);z-index:60;\n  display:grid;place-items:center;padding:20px}\n.modal{background:var(--panel);border:1px solid var(--line2);border-radius:16px;box-shadow:var(--shadow);\n  padding:20px;width:min(560px,100%)}\n.modal h3{margin:0 0 8px;font-size:16px}\n.modal p{color:var(--dim);margin:0 0 14px;font-size:13px}\n.toasts{position:fixed;right:18px;top:16px;z-index:70;display:flex;flex-direction:column;gap:8px}\n.toast{background:var(--panel);border:1px solid var(--line2);border-left:3px solid var(--acc);\n  padding:10px 14px;border-radius:10px;box-shadow:var(--shadow);font-size:13px;max-width:min(420px,80vw);\n  animation:slide .22s ease-out}\n.toast.ok{border-left-color:var(--ok)} .toast.bad{border-left-color:var(--bad)} .toast.warn{border-left-color:var(--warn)}\n@keyframes slide{from{opacity:0;transform:translateX(12px)}to{opacity:1;transform:none}}\n\n/* stepper */\n.steps{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 14px}\n.step{display:flex;align-items:center;gap:7px;padding:6px 11px;border-radius:999px;border:1px solid var(--line);\n  color:var(--dim);font-size:12.5px;background:var(--panel2)}\n.step.on{color:var(--txt);border-color:var(--acc);box-shadow:0 0 0 3px rgba(91,140,255,.14)}\n.step.ok{color:var(--ok);border-color:rgba(53,211,154,.4)}\n.step.bad{color:var(--bad);border-color:rgba(255,95,122,.4)}\n.ver{font-family:var(--mono);font-weight:700;font-size:15px}\n.chip{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line2);background:var(--panel2);\n  border-radius:999px;padding:5px 11px;font-size:12.5px;cursor:pointer;color:var(--dim)}\n.chip.on{color:#fff;background:linear-gradient(135deg,var(--acc),var(--acc2));border:0}\n.warnbox{border:1px solid rgba(255,180,84,.4);background:rgba(255,180,84,.08);border-radius:12px;\n  padding:11px 13px;font-size:12.7px;color:#ffd7a6;margin:12px 0}\n@media (prefers-color-scheme:light){.warnbox{color:#8a5a14}}\n.empty{color:var(--dim2);font-size:12.7px;padding:10px 0}\n.kv{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:13px}\n.kv dt{color:var(--dim)} .kv dd{margin:0;font-family:var(--mono)}\n";
const ADMIN_JS = "\n(function () {\n  'use strict';\n  var TABS = [\n    { id: 'overview', name: '概览' },\n    { id: 'routes', name: '路由' },\n    { id: 'cache', name: '缓存' },\n    { id: 'upgrade', name: '升级' },\n    { id: 'logs', name: '日志' }\n  ];\n  var S = {\n    tab: (location.hash || '').replace('#', '') || 'overview',\n    state: null, ps: null, swr: null, versions: null, upg: null,\n    logs: { source: 'req', lines: [] },\n    logAuto: true, upgSince: 0, upgLines: [], busy: false, boot: null\n  };\n\n  function esc(v) {\n    return String(v == null ? '' : v).replace(/[&<>\"']/g, function (c) {\n      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c];\n    });\n  }\n  function el(tag, attrs, html) {\n    var a = '';\n    Object.keys(attrs || {}).forEach(function (k) {\n      if (attrs[k] === false || attrs[k] == null) return;\n      a += ' ' + k + (attrs[k] === true ? '' : '=\"' + esc(attrs[k]) + '\"');\n    });\n    return '<' + tag + a + '>' + (html || '') + '</' + tag + '>';\n  }\n  function bytes(n) {\n    n = Number(n) || 0;\n    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';\n    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';\n    return n + ' B';\n  }\n  function ago(sec) {\n    sec = Math.max(0, Math.round(Number(sec) || 0));\n    if (sec < 60) return sec + ' 秒';\n    if (sec < 3600) return Math.round(sec / 60) + ' 分钟';\n    if (sec < 86400) return (sec / 3600).toFixed(1) + ' 小时';\n    return Math.round(sec / 86400) + ' 天';\n  }\n  function getJson(url) {\n    return fetch(url, { cache: 'no-store', headers: { accept: 'application/json' } })\n      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });\n  }\n  function postJson(url, body) {\n    return fetch(url, {\n      method: 'POST', cache: 'no-store',\n      headers: { 'content-type': 'application/json', 'x-admin-action': '1' },\n      body: JSON.stringify(body || {})\n    }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });\n  }\n\n  function toast(msg, kind) {\n    var box = document.getElementById('toasts');\n    var d = document.createElement('div');\n    d.className = 'toast ' + (kind || '');\n    d.textContent = msg;\n    box.appendChild(d);\n    setTimeout(function () { d.style.opacity = '0'; d.style.transition = 'opacity .3s'; }, 3200);\n    setTimeout(function () { if (d.parentNode) d.parentNode.removeChild(d); }, 3600);\n  }\n  function modal(title, bodyHtml, okText, onOk, danger) {\n    var mask = document.createElement('div');\n    mask.className = 'mask';\n    mask.innerHTML = '<div class=\"modal\"><h3>' + esc(title) + '</h3><div class=\"mbody\">' + bodyHtml + '</div>' +\n      '<div class=\"row\" style=\"justify-content:flex-end;margin-top:16px\">' +\n      '<button class=\"ghost\" data-m=\"cancel\">取消</button>' +\n      '<button class=\"' + (danger ? 'danger' : 'primary') + '\" data-m=\"ok\">' + esc(okText || '确定') + '</button></div></div>';\n    document.body.appendChild(mask);\n    function close() { if (mask.parentNode) mask.parentNode.removeChild(mask); }\n    mask.addEventListener('click', function (e) {\n      var t = e.target;\n      if (t === mask || t.getAttribute('data-m') === 'cancel') close();\n      if (t.getAttribute('data-m') === 'ok') { close(); onOk && onOk(); }\n    });\n  }\n\n  // ---------------------------------------------------------------- layout\n  function statusPill() {\n    var token = S.boot && S.boot.token;\n    var cls = S.busy ? 'wait' : (token ? 'on' : 'off');\n    var text = S.busy ? '正在重启' : (token ? 'DSH 在线' : 'DSH 未就绪');\n    var ver = S.state && S.state.dshVersion ? ' · ' + esc(S.state.dshVersion) : '';\n    return '<span class=\"pill\"><span class=\"dot ' + cls + '\"></span>' + text + ver + '</span>';\n  }\n  function layout() {\n    var nav = TABS.map(function (t) {\n      return '<button data-tab=\"' + t.id + '\" class=\"' + (S.tab === t.id ? 'on' : '') + '\">' + t.name + '</button>';\n    }).join('');\n    document.getElementById('root').innerHTML =\n      '<header class=\"top\"><div class=\"top-in\">' +\n      '<div class=\"brand\"><span class=\"logo\">DSH</span>网关控制台</div>' +\n      '<span class=\"host\">' + esc(window.__ADMIN__.host) + '</span>' +\n      '<span class=\"spacer\"></span>' +\n      '<span id=\"statuspill\">' + statusPill() + '</span>' +\n      '<button class=\"primary\" data-act=\"restart\">重启 DSH</button>' +\n      '<a class=\"pill\" href=\"/\" target=\"_blank\" rel=\"noreferrer\">打开站点 ↗</a>' +\n      '</div></header>' +\n      '<div class=\"wrap\"><nav class=\"tabs\">' + nav + '</nav><main id=\"view\"></main></div>';\n    render();\n  }\n\n  function render() {\n    var v = document.getElementById('view');\n    if (!v) return;\n    if (S.tab === 'routes') renderRoutes(v);\n    else if (S.tab === 'cache') renderCache(v);\n    else if (S.tab === 'upgrade') renderUpgrade(v);\n    else if (S.tab === 'logs') renderLogs(v);\n    else renderOverview(v);\n  }\n\n  // ---------------------------------------------------------------- overview\n  function renderOverview(v) {\n    var st = S.state || {};\n    var ps = S.ps || {};\n    var mem = ps.mem || {};\n    var token = S.boot && S.boot.token;\n    var cards = [\n      ['DSH 进程', token ? '在线' : (S.busy ? '重启中' : '未就绪'),\n        'pid ' + ((ps.launcher && ps.launcher.dsh) || st.dshPid || '-') + '，端口 ' + esc(st.dsh || '')],\n      ['DSH 版本', esc(st.dshVersion || '-'), '根目录 package.json'],\n      ['容器 CPU 上限', esc(ps.cpuMax || '-'), '宿主负载 ' + ((ps.loadavg || []).slice(0, 3).join(' / ') || '-')],\n      ['插件市场缓存', (S.swr ? S.swr.entries + ' 条' : '-'), S.swr ? bytes(S.swr.bytes) + ' / ' + bytes(S.swr.maxBytes) : '']\n    ];\n    var procs = (ps.procs || []).slice(0, 10).map(function (p) {\n      return '<tr><td class=\"mono\">' + esc(p.pid) + '</td><td class=\"mono\">' + (Number(p.pct) || 0).toFixed(1) + '%</td>' +\n        '<td class=\"mono\">' + esc(p.rssMB) + ' MB</td><td class=\"mono\">' + esc(p.comm) + '</td></tr>';\n    }).join('');\n    var routes = (st.routes || []).map(function (r) {\n      return '<tr><td class=\"mono\">' + esc(r.host) + '</td><td class=\"mono\">' + esc(r.target) + '</td>' +\n        '<td>' + esc(r.auth) + '</td><td>' + (r.ws ? '是' : '否') + '</td><td>' + esc(r.note) + '</td></tr>';\n    }).join('');\n    v.innerHTML =\n      '<div class=\"grid g4\">' + cards.map(function (c) {\n        return '<div class=\"card stat\"><div class=\"k\">' + c[0] + '</div><div class=\"v\">' + c[1] + '</div>' +\n          '<div class=\"s\">' + c[2] + '</div></div>';\n      }).join('') + '</div>' +\n      '<div class=\"grid g2 sec\">' +\n      '<div class=\"card\"><h2>服务器进程</h2><p class=\"hint\">按近 0.4 秒 CPU 占用排序；loadavg 是宿主机的口径。</p>' +\n      '<div class=\"tbl-wrap\"><table><thead><tr><th>PID</th><th>CPU</th><th>内存</th><th>进程</th></tr></thead><tbody>' +\n      (procs || '<tr><td colspan=\"4\" class=\"empty\">暂无数据</td></tr>') + '</tbody></table></div>' +\n      '<div class=\"row\" style=\"margin-top:12px\"><button class=\"sm\" data-act=\"refresh\">刷新</button>' +\n      '<span class=\"hint\" style=\"margin:0\">' + (ps.launcher ? 'launcher pid ' + esc(ps.launcher.pid) + ' · komari pid ' + esc(ps.launcher.komari || '-') : '') + '</span></div></div>' +\n      '<div class=\"card\"><h2>转发规则</h2><p class=\"hint\">表里没有的域名一律回 dsh（安全默认）。</p>' +\n      '<div class=\"tbl-wrap\"><table><thead><tr><th>域名</th><th>后端</th><th>鉴权</th><th>WS</th><th>备注</th></tr></thead><tbody>' +\n      (routes || '<tr><td colspan=\"5\" class=\"empty\">暂无</td></tr>') + '</tbody></table></div></div>' +\n      '</div>';\n  }\n\n  // ---------------------------------------------------------------- routes\n  // Rows are cards, not table cells: on a phone a five-column table squeezes every\n  // input down to a few characters (\"free-c\", \"127.0.\"). Labels sit above the fields\n  // and the grid collapses to two columns under 720px.\n  function authOptions(cur) {\n    return ['dsh', 'gate', 'none'].map(function (a) {\n      return '<option value=\"' + a + '\"' + (cur === a ? ' selected' : '') + '>' + a + '</option>';\n    }).join('');\n  }\n  function routeRow(r, i) {\n    r = r || {};\n    return '<div class=\"rt\" data-row=\"' + i + '\">' +\n      '<label class=\"fld f-host\"><span>域名</span>' +\n      '<input type=\"text\" data-f=\"host\" value=\"' + esc(r.host || '') + '\" placeholder=\"new.example.com\"></label>' +\n      '<label class=\"fld f-target\"><span>后端</span>' +\n      '<input type=\"text\" data-f=\"target\" value=\"' + esc(r.target || '127.0.0.1:3080') + '\"></label>' +\n      '<label class=\"fld f-auth\"><span>鉴权</span><select data-f=\"auth\">' + authOptions(r.auth || 'dsh') + '</select></label>' +\n      '<label class=\"fld f-ws\"><span>WS</span><input type=\"checkbox\" data-f=\"ws\"' + (r.ws ? ' checked' : '') + '></label>' +\n      '<label class=\"fld f-note\"><span>备注</span>' +\n      '<input type=\"text\" data-f=\"note\" value=\"' + esc(r.note || '') + '\"></label>' +\n      '<button class=\"sm ghost f-del\" data-act=\"delrow\" data-i=\"' + i + '\">删除</button></div>';\n  }\n  function renderRoutes(v) {\n    var rows = ((S.state && S.state.routes) || []).map(routeRow).join('');\n    v.innerHTML =\n      '<div class=\"card\"><h2>按域名转发</h2>' +\n      '<p class=\"hint\">保存后立刻生效，不用重启。后端只能是 127.0.0.1:PORT，且不能用公网端口；指向 dsh 端口的条目一律走 dsh 登录态。</p>' +\n      '<div id=\"rt\">' + (rows || '<p class=\"empty\">还没有路由，点下面「添加一行」</p>') + '</div>' +\n      '<div class=\"row\" style=\"margin-top:14px\">' +\n      '<button class=\"sm\" data-act=\"addrow\">添加一行</button>' +\n      '<button class=\"primary\" data-act=\"save\">保存并生效</button>' +\n      '<button data-act=\"probe\">探测后端</button>' +\n      '<button class=\"ghost\" data-act=\"reset\">从备份恢复</button>' +\n      '<span id=\"rmsg\" class=\"hint\" style=\"margin:0\"></span></div></div>';\n  }\n  function collectRoutes() {\n    var out = [];\n    document.querySelectorAll('#rt [data-row]').forEach(function (tr) {\n      var o = {};\n      tr.querySelectorAll('[data-f]').forEach(function (inp) {\n        var f = inp.getAttribute('data-f');\n        o[f] = inp.type === 'checkbox' ? inp.checked : inp.value.trim();\n      });\n      if (o.host) out.push(o);\n    });\n    return { version: 1, default: 'dsh', routes: out };\n  }\n  function say(msg, bad) {\n    var n = document.getElementById('rmsg');\n    if (n) { n.textContent = msg; n.style.color = bad ? 'var(--bad)' : 'var(--dim)'; }\n    else toast(msg, bad ? 'bad' : '');\n  }\n\n  // ---------------------------------------------------------------- cache\n  function renderCache(v) {\n    var c = S.swr || {};\n    var s = c.stats || {};\n    if (!c.enabled && c.enabled !== undefined) {\n      v.innerHTML = '<div class=\"card\"><h2>插件市场缓存</h2><p class=\"hint\">缓存已关闭（/.env 中 LAUNCH_SWR=0）。</p></div>';\n      return;\n    }\n    var items = (c.items || []).map(function (it) {\n      return '<tr><td class=\"mono\">' + esc(it.key) + '</td><td class=\"mono\">' + bytes(it.size) + '</td>' +\n        '<td class=\"mono\">' + ago(it.ageSec) + '前</td></tr>';\n    }).join('');\n    v.innerHTML =\n      '<div class=\"grid g4\">' +\n      ['命中 ' + (s.hit || 0), '过期回旧 ' + (s.stale || 0), '冷填 ' + (s.miss || 0), '后台刷新 ' + (s.refresh || 0)].map(function (t) {\n        return '<div class=\"card stat\"><div class=\"k\">' + t.split(' ')[0] + '</div><div class=\"v\">' + t.split(' ')[1] + '</div></div>';\n      }).join('') + '</div>' +\n      '<div class=\"card sec\"><h2>缓存条目</h2>' +\n      '<p class=\"hint\">' + bytes(c.bytes || 0) + ' / ' + bytes(c.maxBytes || 0) + '，共 ' + (c.entries || 0) + ' 条。安装或启用插件会自动清空。</p>' +\n      '<div class=\"tbl-wrap\"><table><thead><tr><th>键</th><th>大小</th><th>写入</th></tr></thead><tbody>' +\n      (items || '<tr><td colspan=\"3\" class=\"empty\">还没有缓存条目</td></tr>') + '</tbody></table></div>' +\n      '<div class=\"row\" style=\"margin-top:14px\"><button class=\"sm\" data-act=\"refresh\">刷新</button>' +\n      '<button class=\"sm danger\" data-act=\"clearswr\">清空缓存</button>' +\n      '<span class=\"hint\" style=\"margin:0\">失败 ' + (s.fail || 0) + ' 次 · 清空 ' + (s.clears || 0) + ' 次</span></div></div>';\n  }\n\n  // ---------------------------------------------------------------- upgrade\n  function renderUpgrade(v) {\n    var st = S.state || {};\n    var vs = S.versions || {};\n    var up = S.upg || { phase: 'idle' };\n    var tags = vs.tags || {};\n    var chips = ['latest', 'next', 'alpha'].map(function (k) {\n      if (!tags[k]) return '';\n      var on = up.to === tags[k];\n      return '<span class=\"chip' + (on ? ' on' : '') + '\" data-act=\"pick\" data-v=\"' + esc(tags[k]) + '\">' +\n        k + ' ' + esc(tags[k]) + '</span>';\n    }).join(' ');\n    var opts = (vs.versions || []).map(function (x) {\n      return '<option value=\"' + esc(x.v) + '\"' + (up.to === x.v ? ' selected' : '') + '>' + esc(x.v) +\n        (x.at ? '  · ' + esc(String(x.at).slice(0, 10)) : '') + '</option>';\n    }).join('');\n    var steps = ['preparing', 'stopping', 'installing', 'verifying', 'starting', 'done'];\n    var order = steps.indexOf(up.phase);\n    var stepHtml = steps.map(function (s, i) {\n      var cls = 'step';\n      if (up.phase === 'failed') cls += (i <= Math.max(0, order) ? ' bad' : '');\n      else if (up.phase === 'done') cls += ' ok';\n      else if (i === order) cls += ' on';\n      else if (i < order) cls += ' ok';\n      var name = { preparing: '准备', stopping: '停服务', installing: '安装', verifying: '校验', starting: '启动', done: '完成' }[s];\n      return '<span class=\"' + cls + '\">' + name + '</span>';\n    }).join('');\n    var busy = up.busy || up.phase === 'installing' || up.phase === 'stopping' || up.phase === 'starting' || up.phase === 'verifying';\n    var log = (S.upgLines || []).map(function (l) {\n      var cls = /FAILED|failed|MISSING|WARNING/.test(l) ? 'l-warn' : (/^\\$ /.test(l) ? 'l-dim' : '');\n      return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n    }).join('\\n');\n    v.innerHTML =\n      '<div class=\"grid g2\">' +\n      '<div class=\"card\"><h2>当前版本</h2><p class=\"hint\">运行中的 DSH 来自根目录 package.json。</p>' +\n      '<div class=\"ver\">' + esc(st.dshVersion || '-') + '</div>' +\n      '<p class=\"hint\" style=\"margin-top:10px\">升级会改写 /package.json 并执行 npm install，然后重启 DSH；期间站点不可用，最坏约 10 分钟。</p>' +\n      '<div class=\"warnbox\">本网关不提供回滚：升级失败时新版本会留在磁盘上，页面会给出失败原因和日志。要换回去只能手动改回版本号再升一次。</div>' +\n      '</div>' +\n      '<div class=\"card\"><h2>选择目标版本</h2><p class=\"hint\">版本列表来自容器自己查询 npm（npmmirror 优先）。</p>' +\n      '<div class=\"row\" style=\"margin-bottom:10px\">' + (chips || '<span class=\"hint\">标签读取中…</span>') + '</div>' +\n      '<select id=\"verpick\"' + (busy ? ' disabled' : '') + ' style=\"margin-bottom:12px\">' + (opts || '<option>版本列表不可用</option>') + '</select>' +\n      '<div class=\"row\"><button class=\"primary\" data-act=\"upgrade\"' + (busy ? ' disabled' : '') + '>开始升级</button>' +\n      '<button class=\"sm\" data-act=\"reloadVersions\"' + (busy ? ' disabled' : '') + '>重新读取版本</button></div>' +\n      '<p class=\"hint\" style=\"margin:10px 0 0\">' + (vs.error ? '版本接口错误：' + esc(vs.error) : '') + '</p></div>' +\n      '</div>' +\n      '<div class=\"card sec\"><h2>升级进度</h2><div class=\"steps\">' + stepHtml + '</div>' +\n      '<pre class=\"log\" id=\"uplog\">' + (log || '（还没有升级记录）') + '</pre>' +\n      (up.error ? '<p class=\"hint\" style=\"color:var(--bad);margin-top:10px\">失败：' + esc(up.error) + '</p>' : '') +\n      '</div>';\n    var sel = document.getElementById('verpick');\n    if (sel) sel.addEventListener('change', function () { S.pick = sel.value; });\n  }\n\n  // ---------------------------------------------------------------- logs\n  function renderLogs(v) {\n    var srcs = [['req', '请求日志'], ['dsh', 'DSH 日志'], ['upgrade', '升级日志']];\n    var lines = (S.logs.lines || []).map(function (l) {\n      var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';\n      return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n    }).join('\\n');\n    v.innerHTML =\n      '<div class=\"card\"><div class=\"row\" style=\"justify-content:space-between\">' +\n      '<div class=\"row\">' + srcs.map(function (s) {\n        return '<button class=\"sm' + (S.logs.source === s[0] ? ' primary' : '') + '\" data-act=\"src\" data-v=\"' + s[0] + '\">' + s[1] + '</button>';\n      }).join('') + '</div>' +\n      '<div class=\"row\"><label class=\"hint\" style=\"margin:0\"><input type=\"checkbox\" id=\"auto\"' + (S.logAuto ? ' checked' : '') +\n      '> 自动刷新</label><button class=\"sm\" data-act=\"refreshlogs\">刷新</button></div></div>' +\n      '<pre class=\"log\" style=\"margin-top:12px\" id=\"logbox\">' + (lines || '（空）') + '</pre></div>';\n    var chk = document.getElementById('auto');\n    if (chk) chk.addEventListener('change', function () { S.logAuto = chk.checked; if (chk.checked) loadLogs(); });\n  }\n\n  // ---------------------------------------------------------------- data\n  function boot() {\n    return getJson('/__boot').then(function (r) { S.boot = r.body || {}; }).catch(function () { S.boot = {}; });\n  }\n  function loadState() {\n    return getJson('/__admin/state').then(function (r) {\n      if (r.body && r.body.ok) {\n        S.state = r.body;\n        if (!S.pick && r.body.routes && r.body.routes.length) S.pick = '';\n      }\n    });\n  }\n  function loadPs() { return getJson('/__admin/ps').then(function (r) { if (r.body) S.ps = r.body; }).catch(function () {}); }\n  function loadSwr() { return getJson('/__admin/swr').then(function (r) { if (r.body) S.swr = r.body; }).catch(function () {}); }\n  function loadVersions() {\n    return getJson('/__admin/versions').then(function (r) { if (r.body) S.versions = r.body; }).catch(function () { S.versions = { error: '读取失败' }; });\n  }\n  function loadUpgrade() {\n    return getJson('/__admin/upgrade/status?since=' + S.upgSince).then(function (r) {\n      if (!r.body || !r.body.ok) return;\n      var b = r.body;\n      S.upg = b;\n      if (b.lines && b.lines.length) S.upgLines = (S.upgLines || []).concat(b.lines).slice(-400);\n      S.upgSince = b.since;\n      if (b.busy) setTimeout(pollUpgrade, 2000);\n    }).catch(function () {});\n  }\n  function pollUpgrade() {\n    loadUpgrade().then(function () {\n      if (S.tab === 'upgrade') render();\n    });\n  }\n  function loadLogs() {\n    var src = S.logs.source;\n    return getJson('/__admin/logs?source=' + encodeURIComponent(src) + '&lines=300').then(function (r) {\n      if (r.body && r.body.lines) {\n        S.logs.lines = r.body.lines;\n        var box = document.getElementById('logbox');\n        if (box) { box.innerHTML = S.logs.lines.map(function (l) {\n          var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';\n          return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n        }).join('\\n'); box.scrollTop = box.scrollHeight; }\n      }\n    }).catch(function () {});\n  }\n\n  // ---------------------------------------------------------------- actions\n  function doRestart() {\n    modal('重启 DSH', '<p>重启会轮换登录 token：当前浏览器会自动跳到新地址，其它设备需要重新登录一次。</p>' +\n      '<p>正在安装插件时不要重启，dshmarket 会把该操作标为已取消。</p>', '立即重启', function () {\n      postJson('/__admin/restart').then(function (r) {\n        if (r.status === 202) { startRestartWatch(); } else { toast('重启失败：' + (r.body.reason || r.status), 'bad'); }\n      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });\n    }, true);\n  }\n  function startRestartWatch() {\n    S.busy = true;\n    var ev = document.createElement('div');\n    ev.className = 'mask';\n    ev.innerHTML = '<div class=\"modal\"><h3>正在重启 DSH</h3>' +\n      '<p id=\"rm\">已停止 dsh，正在拉起新进程。这个页面由网关提供，所以刷新不会断。</p>' +\n      '<div class=\"steps\"><span class=\"step on\" id=\"rs\">等待启动令牌…</span></div>' +\n      '<pre class=\"log\" id=\"rl\" style=\"max-height:200px\">等待中</pre>' +\n      '<div class=\"row\" style=\"justify-content:flex-end;margin-top:14px\"><button class=\"ghost\" data-m=\"cancel\">关闭</button>' +\n      '<button class=\"primary\" data-m=\"open\" disabled>打开站点</button></div></div>';\n    document.body.appendChild(ev);\n    var t0 = Date.now();\n    function close() { if (ev.parentNode) ev.parentNode.removeChild(ev); }\n    ev.addEventListener('click', function (e) {\n      var m = e.target.getAttribute('data-m');\n      if (m === 'cancel' || e.target === ev) close();\n      if (m === 'open' && ev.__token) location.href = '/?token=' + encodeURIComponent(ev.__token);\n    });\n    (function tick() {\n      getJson('/__boot').then(function (r) {\n        var j = r.body || {};\n        var secs = Math.round((Date.now() - t0) / 1000);\n        if (j.token) {\n          S.busy = false;\n          ev.__token = j.token;\n          document.getElementById('rm').textContent = '已就绪，用时 ' + secs + ' 秒。';\n          var rs = document.getElementById('rs');\n          rs.className = 'step ok'; rs.textContent = '完成';\n          var btn = ev.querySelector('[data-m=\"open\"]');\n          btn.disabled = false;\n          loadState().then(render);\n          return;\n        }\n        document.getElementById('rs').textContent = '等待启动令牌… ' + secs + 's';\n        document.getElementById('rl').textContent = 'dsh 还在初始化（冷启动通常 2-7 分钟）。\\n' +\n          (j.pid ? 'launcher pid ' + j.pid : 'launcher 未响应') + '\\n刷新页面不会中断重启。';\n        setTimeout(tick, 3000);\n      }).catch(function () { setTimeout(tick, 4000); });\n    })();\n  }\n  function doUpgrade() {\n    var sel = document.getElementById('verpick');\n    var v = (sel && sel.value) || S.pick || '';\n    if (!v) return toast('先选择一个版本', 'warn');\n    modal('升级 DSH 到 ' + v, '<p>将执行：改写 /package.json → 停止 DSH → npm install → 校验 → 启动。整个站点会在期间不可用。</p>' +\n      '<p>没有回滚：失败后需要手动改回版本号再升一次。确认继续？</p>', '开始升级', function () {\n      postJson('/__admin/upgrade', { version: v }).then(function (r) {\n        if (r.status === 202) {\n          S.upgLines = [];\n          S.upgSince = 0;\n          S.tab = 'upgrade';\n          location.hash = '#upgrade';\n          toast('已开始升级，进度会实时显示', 'ok');\n          pollUpgrade();\n        } else toast('无法开始：' + (r.body.error || r.status), 'bad');\n      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });\n    }, true);\n  }\n\n  function bindActions() {\n    document.addEventListener('click', function (e) {\n      var t = e.target.closest ? e.target.closest('[data-act]') : null;\n      var tabBtn = e.target.closest ? e.target.closest('[data-tab]') : null;\n      if (tabBtn) {\n        S.tab = tabBtn.getAttribute('data-tab');\n        location.hash = '#' + S.tab;\n        layout();\n        if (S.tab === 'logs') loadLogs();\n        if (S.tab === 'upgrade') { if (!S.versions) loadVersions().then(render); else render(); loadUpgrade(); }\n        if (S.tab === 'cache') loadSwr().then(render);\n        return;\n      }\n      if (!t) return;\n      var act = t.getAttribute('data-act');\n      if (act === 'restart') return doRestart();\n      if (act === 'refresh') {\n        Promise.all([loadState(), loadPs(), loadSwr(), boot()]).then(render);\n        return;\n      }\n      if (act === 'addrow') {\n        var tb = document.getElementById('rt');\n        var empty = tb.querySelector('.empty');\n        if (empty) tb.innerHTML = '';\n        var i = tb.querySelectorAll('[data-row]').length;\n        var box = document.createElement('div');\n        box.innerHTML = routeRow({ host: '', target: '127.0.0.1:3080', auth: 'dsh', ws: true, note: '' }, i);\n        tb.appendChild(box.firstChild);\n        return;\n      }\n      if (act === 'delrow') {\n        var row = t.closest('[data-row]');\n        if (row) row.parentNode.removeChild(row);\n        return;\n      }\n      if (act === 'save') {\n        var obj = collectRoutes();\n        if (!obj.routes.length) return say('至少保留一行', true);\n        say('保存中…');\n        postJson('/__admin/save', obj).then(function (r) {\n          if (r.status === 200) { say('已保存 ' + (r.body.routes || 0) + ' 条，立即生效'); toast('路由已生效', 'ok'); loadState().then(render); }\n          else say('失败：' + (r.body.error || r.status), true);\n        }).catch(function (err) { say('请求失败：' + err, true); });\n        return;\n      }\n      if (act === 'probe') {\n        say('探测中…');\n        postJson('/__admin/probe', { routes: collectRoutes().routes }).then(function (r) {\n          if (r.status !== 200) return say('失败：' + (r.body.error || r.status), true);\n          var txt = (r.body.results || []).map(function (x) {\n            return x.host + ' → ' + x.target + ' ' + (x.ok ? 'OK ' + x.rttMs + 'ms' : 'FAIL ' + (x.error || ''));\n          }).join(' · ');\n          say(txt);\n        }).catch(function (err) { say('请求失败：' + err, true); });\n        return;\n      }\n      if (act === 'reset') {\n        modal('从备份恢复路由表', '<p>这会用上一次保存前的备份覆盖当前表，立即生效。</p>', '恢复', function () {\n          postJson('/__admin/reset').then(function (r) {\n            if (r.status === 200) { toast('已恢复', 'ok'); loadState().then(render); }\n            else toast('失败：' + (r.body.error || r.status), 'bad');\n          });\n        });\n        return;\n      }\n      if (act === 'clearswr') {\n        modal('清空插件市场缓存', '<p>下一次打开插件市场会让 dsh 重新计算一次（约 30 秒）。</p>', '清空', function () {\n          postJson('/__admin/swr/clear').then(function () { loadSwr().then(render); toast('已清空', 'ok'); });\n        }, true);\n        return;\n      }\n      if (act === 'reloadVersions') { S.versions = null; loadVersions().then(render); return; }\n      if (act === 'upgrade') return doUpgrade();\n      if (act === 'pick') {\n        var sel = document.getElementById('verpick');\n        if (sel) sel.value = t.getAttribute('data-v');\n        return;\n      }\n      if (act === 'src') { S.logs.source = t.getAttribute('data-v'); loadLogs().then(render); return; }\n      if (act === 'refreshlogs') { loadLogs(); return; }\n    });\n    document.addEventListener('change', function (e) {\n      if (e.target.id === 'verpick') S.pick = e.target.value;\n    });\n  }\n\n  function start() {\n    layout();\n    bindActions();\n    boot().then(function () {\n      loadState().then(function () {\n        document.getElementById('statuspill').innerHTML = statusPill();\n        render();\n      });\n    });\n    Promise.all([loadPs(), loadSwr()]).then(render);\n    setInterval(function () {\n      boot().then(function () {\n        var n = document.getElementById('statuspill');\n        if (n) n.innerHTML = statusPill();\n      });\n      if (S.tab === 'overview') { loadPs().then(function () { if (S.tab === 'overview') render(); }); }\n      if (S.tab === 'logs' && S.logAuto) loadLogs();\n    }, 5000);\n  }\n  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);\n  else start();\n})();\n";
// == end admin assets ==


function adminPage(base) {
  // Standalone document: the gate page carries its own design system.
  return '<!doctype html><html lang="zh-CN"><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
    '<meta name="color-scheme" content="light dark">' +
    '<meta name="robots" content="noindex,nofollow">' +
    '<title>网关控制台 · ' + escHtml(publicHost(base)) + '</title>' +
    '<style>' + ADMIN_CSS + '</style>' +
    '<body><div id="root"></div><div id="toasts" class="toasts"></div>' +
    '<script>window.__ADMIN__=' + JSON.stringify({ host: publicHost(base), dsh: INNER_HOST + ':' + INNER_PORT }) + ';</script>' +
    '<script>' + ADMIN_JS + '</script></body></html>';
}

function adminRoute(req, res, url, base) {
  const asHtml = String(req.headers.accept || '').indexOf('text/html') >= 0;
  if (!bootAllowed(req, url)) {
    if (asHtml && req.method === 'GET') {
      return send(res, 303, 'text/html; charset=utf-8', '', {
        Location: '/login?redirect_uri=' + encodeURIComponent('/__admin'),
      });
    }
    return send(res, 401, 'application/json', JSON.stringify({ ok: false, auth: 'required' }));
  }
  if (req.method === 'GET' && url.pathname === '/__admin') {
    if (asHtml) return send(res, 200, 'text/html; charset=utf-8', adminPage(base));
    return send(res, 200, 'application/json', JSON.stringify(adminState()));
  }
  if (req.method === 'GET' && url.pathname === '/__admin/state') {
    return send(res, 200, 'application/json', JSON.stringify(adminState()));
  }
  if (req.method === 'GET' && url.pathname === '/__admin/swr') {
    return send(res, 200, 'application/json', JSON.stringify(Object.assign({ ok: true }, swrReport())));
  }
  if (req.method === 'GET' && url.pathname === '/__admin/ps') {
    const s1 = procSample();
    const t1 = Date.now();
    return setTimeout(() => {
      send(res, 200, 'application/json', JSON.stringify(psReport(s1, procSample(), (Date.now() - t1) / 1000)));
    }, 400);
  }
  if (req.method === 'GET' && url.pathname === '/__admin/versions') {
    return fetchVersions((err, doc) => {
      if (err) return send(res, 502, 'application/json', JSON.stringify({ ok: false, error: err.message }));
      send(res, 200, 'application/json', JSON.stringify(Object.assign({ ok: true }, doc)));
    });
  }
  if (req.method === 'GET' && url.pathname === '/__admin/upgrade/status') {
    return send(res, 200, 'application/json', JSON.stringify(upgradeStatus(url.searchParams.get('since'))));
  }
  if (req.method === 'GET' && url.pathname === '/__admin/logs') {
    const files = { req: REQ_LOG, dsh: DSH_LOG, upgrade: UPGRADE_LOG };
    const file = files[String(url.searchParams.get('source') || 'req')];
    if (!file) return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad source' }));
    let text = '';
    try { text = fs.readFileSync(file, 'utf8'); } catch (e) { text = ''; }
    const n = Math.min(500, Math.max(1, Number(url.searchParams.get('lines')) || 300));
    return send(res, 200, 'application/json', JSON.stringify({
      ok: true, source: url.searchParams.get('source') || 'req',
      lines: tailLines(text, n).split(String.fromCharCode(10)),
    }));
  }
  if (req.method !== 'POST') {
    return send(res, 405, 'application/json', JSON.stringify({ ok: false, error: 'method' }), { Allow: 'GET, POST' });
  }
  // Writes ride the gate session (password + TOTP, 12h) so there is no separate key to
  // type. The cookie is SameSite=Lax, so a cross-site form POST never carries it, and the
  // custom header below is something a cross-origin page cannot set either.
  if (String(req.headers['x-admin-action'] || '') !== '1') {
    audit(req, 'admin-denied', url.pathname);
    return send(res, 403, 'application/json', JSON.stringify({ ok: false, error: 'cross-site write blocked' }));
  }
  if (url.pathname === '/__admin/restart') {
    const r = restartDsh();
    audit(req, 'admin-restart', r.ok ? 'ok pid ' + r.pid : r.reason);
    return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(Object.assign({ ok: r.ok }, r)));
  }
  if (url.pathname === '/__admin/upgrade') {
    const busy = upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed';
    if (busy) return send(res, 409, 'application/json', JSON.stringify({ ok: false, error: 'upgrade already running' }));
    return readBody(req, 8 * 1024, (body) => {
      let v = '';
      try { v = String((JSON.parse(body) || {}).version || ''); }
      catch (e) { return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' })); }
      if (!/^[0-9A-Za-z.+-]{2,40}$/.test(v)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad version' }));
      }
      audit(req, 'admin-upgrade', v);
      setImmediate(() => runUpgrade(v));
      send(res, 202, 'application/json', JSON.stringify({ ok: true, version: v }));
    });
  }
  if (url.pathname === '/__admin/save') {
    return readBody(req, 128 * 1024, (body) => {
      let obj = null;
      try { obj = JSON.parse(body); }
      catch (e) { return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' })); }
      const r = saveRoutes(obj);
      audit(req, 'admin-save', r.ok ? 'ok ' + r.routes : r.error);
      return send(res, r.ok ? 200 : 400, 'application/json', JSON.stringify(r));
    });
  }
  if (url.pathname === '/__admin/probe') {
    return readBody(req, 128 * 1024, (body) => {
      let list = [];
      try { list = (JSON.parse(body) || {}).routes || []; } catch (e) { list = []; }
      if (!Array.isArray(list) || !list.length || list.length > 32) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'routes[] required' }));
      }
      const results = [];
      let pending = list.length;
      const finish = () => {
        if (--pending > 0) return;
        send(res, 200, 'application/json', JSON.stringify({ ok: true, results: results }));
      };
      for (const r of list) {
        const host = normHost(r.host);
        const m = TARGET_RE.exec(String(r.target || ''));
        if (!m) { results.push({ host: host, target: String(r.target || ''), ok: false, rttMs: 0, error: 'bad target' }); finish(); continue; }
        const port = Number(m[1]);
        probeTarget({ host: '127.0.0.1', port: port }, (x) => {
          results.push({ host: host, target: '127.0.0.1:' + port, ok: x.ok, rttMs: x.rttMs, error: x.error });
          finish();
        });
      }
    });
  }
  if (url.pathname === '/__admin/swr/clear') {
    swrClear('admin');
    audit(req, 'admin-swr-clear', 'ok');
    return send(res, 200, 'application/json', JSON.stringify({ ok: true, entries: swrCache.size }));
  }
  if (url.pathname === '/__admin/reset') {
    let raw = null;
    try { raw = fs.readFileSync(ROUTES_BAK, 'utf8'); }
    catch (e) { return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'no backup yet' })); }
    let obj = null;
    try { obj = JSON.parse(raw); }
    catch (e) { return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'backup is not JSON' })); }
    const r = saveRoutes(obj);
    audit(req, 'admin-reset', r.ok ? 'ok' : r.error);
    return send(res, r.ok ? 200 : 400, 'application/json', JSON.stringify(r));
  }
  return send(res, 404, 'application/json', JSON.stringify({ ok: false, error: 'unknown admin action' }));
}

function adminState() {
  return {
    ok: true,
    file: ROUTES_FILE,
    publicPort: OUTER,
    dsh: INNER_HOST + ':' + INNER_PORT,
    routes: routesState.list.map((r) => ({
      host: r.host, target: '127.0.0.1:' + r.target.port, auth: r.auth,
      ws: r.ws, timeoutMs: r.timeoutMs, note: r.note,
    })),
    swr: swrReport(),
    dshVersion: currentDshVersion(),
    launcherPid: process.pid,
    dshPid: dshChild ? dshChild.pid : 0,
    ready: !!lastToken,
    upgrade: { phase: upgradeState.phase, to: upgradeState.to, error: upgradeState.error },
  };
}

// Two /proc samples 400ms apart turn jiffies into a live percentage. /proc/loadavg is
// not namespaced, so it reports the HOST load even from inside the container: that is
// the cheapest way to tell "our dsh is spinning" from "the host is oversubscribed".
function procSample() {
  const out = new Map();
  let names = [];
  try { names = fs.readdirSync('/proc'); } catch (e) { return out; }
  for (const n of names) {
    if (!/^[0-9]+$/.test(n)) continue;
    let raw = '';
    try { raw = fs.readFileSync('/proc/' + n + '/stat', 'utf8'); } catch (e) { continue; }
    const a = raw.indexOf('('), b = raw.lastIndexOf(')');
    if (a < 0 || b < 0) continue;
    const comm = raw.slice(a + 1, b);
    const rest = raw.slice(b + 2).split(' ');
    const jiffies = (Number(rest[11]) || 0) + (Number(rest[12]) || 0);
    let rss = 0;
    try { rss = Number(fs.readFileSync('/proc/' + n + '/statm', 'utf8').split(' ')[1]) * 4096; } catch (e) {}
    out.set(n, { pid: Number(n), comm: comm.slice(0, 24), jiffies: jiffies, rss: rss || 0 });
  }
  return out;
}

function readText(file) {
  try { return fs.readFileSync(file, 'utf8').trim(); } catch (e) { return ''; }
}

function psReport(s1, s2, dt) {
  const loadavg = (readText('/proc/loadavg') || '- - -').split(' ').slice(0, 3).map((x) => x || '-');
  const maxRaw = readText('/sys/fs/cgroup/cpu.max').split(' ');
  let cpuMax = '未限';
  if (maxRaw[0] && maxRaw[0] !== 'max' && Number(maxRaw[1]) > 0) {
    cpuMax = Math.round((Number(maxRaw[0]) / Number(maxRaw[1])) * 100) + '%';
  }
  const memCur = Number(readText('/sys/fs/cgroup/memory.current') || 0);
  const memMaxRaw = readText('/sys/fs/cgroup/memory.max');
  const memMax = memMaxRaw && memMaxRaw !== 'max' ? Number(memMaxRaw) : 0;
  const hostKB = (readText('/proc/meminfo').match(/MemTotal:\s+([0-9]+)/) || [0, 0])[1];
  const procs = [];
  for (const [, p2] of s2) {
    const p1 = s1.get(String(p2.pid));
    const delta = p1 ? p2.jiffies - p1.jiffies : 0;
    procs.push({ pid: p2.pid, comm: p2.comm, pct: dt > 0 ? delta / dt : 0, rssMB: Math.round(p2.rss / 1048576) });
  }
  procs.sort((a, b) => b.pct - a.pct || b.rssMB - a.rssMB);
  return {
    ok: true,
    at: new Date().toISOString(),
    loadavg: loadavg,
    cpuMax: cpuMax,
    mem: {
      usedMB: Math.round(memCur / 1048576),
      maxMB: Math.round(memMax / 1048576),
      hostTotalMB: Math.round(Number(hostKB) / 1024),
    },
    procs: procs.slice(0, 12),
    launcher: { pid: process.pid, dsh: dshChild ? dshChild.pid : null, komari: komariChild ? komariChild.pid : null },
    bundles: bundleCacheStats(),
  };
}

// --------------------------------------------------------------- komari agent
// The panel agent ships as a static binary and the container has no init system, so
// the launcher supervises it: fetch once, run forever, restart on exit with backoff.
const KOMARI_BIN = path.join(ROOT, 'komari-agent');
const KOMARI_LOG = path.join(ROOT, 'komari.log');
const KOMARI_TOKEN_FILE = path.join(ROOT, '.komari-token');
const KOMARI_ENDPOINT = 'https://ip.molie.top';
const KOMARI_URL = 'https://github.com/komari-monitor/komari-agent/releases/latest/download/komari-agent-linux-amd64';
let komariChild = null;
let komariRetry = 10000;

function komariToken() {
  const t = (process.env.KOMARI_TOKEN || '').trim();
  if (t) return t;
  try { return fs.readFileSync(KOMARI_TOKEN_FILE, 'utf8').trim(); } catch (e) { return ''; }
}

function komariLog(text) {
  try { fs.appendFileSync(KOMARI_LOG, '[' + new Date().toISOString() + '] ' + text); } catch (e) {}
  log('komari:', String(text).replace(/\s+$/, ''));
}

function komariDownload(cb) {
  komariLog('binary missing, downloading komari-agent\n');
  const tmp = KOMARI_BIN + '.part';
  const follow = (url, hops) => {
    if (hops > 6) { komariLog('too many redirects\n'); return cb(false); }
    const got = https.get(url, { headers: { 'user-agent': 'launcher/1.0' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return follow(new URL(res.headers.location, url).toString(), hops + 1);
      }
      if (res.statusCode !== 200) { res.resume(); komariLog('download failed: HTTP ' + res.statusCode + '\n'); return cb(false); }
      const out = fs.createWriteStream(tmp);
      res.pipe(out);
      out.on('finish', () => {
        try { fs.chmodSync(tmp, 0o755); fs.renameSync(tmp, KOMARI_BIN); } catch (e) { komariLog('install failed: ' + e.message + '\n'); return cb(false); }
        komariLog('agent installed\n');
        cb(true);
      });
    });
    got.on('error', (e) => { komariLog('download error: ' + e.message + '\n'); cb(false); });
    got.setTimeout(120000, () => { got.destroy(new Error('timeout')); });
  };
  follow(KOMARI_URL, 0);
}

function komariStart() {
  if (komariChild) return;
  const token = komariToken();
  if (!token) { komariLog('no token, agent disabled\n'); return; }
  if (!fs.existsSync(KOMARI_BIN)) {
    return komariDownload((ok) => { if (ok) setTimeout(() => komariStart(), 1000); else setTimeout(() => komariStart(), 60000); });
  }
  let child;
  try {
    child = spawn(KOMARI_BIN, ['-e', KOMARI_ENDPOINT, '-t', token, '--month-rotate', '1'],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    komariLog('spawn failed: ' + e.message + '\n');
    return setTimeout(() => komariStart(), komariRetry);
  }
  komariChild = child;
  komariLog('agent started pid ' + child.pid + ' -> ' + KOMARI_ENDPOINT + '\n');
  child.stdout.on('data', (d) => komariLog(d.toString('utf8')));
  child.stderr.on('data', (d) => komariLog(d.toString('utf8')));
  child.on('exit', (code, sig) => {
    komariChild = null;
    komariLog('agent exited ' + code + ' ' + sig + ', retry in ' + Math.round(komariRetry / 1000) + 's\n');
    const wait = komariRetry;
    komariRetry = Math.min(komariRetry * 2, 60000);
    setTimeout(() => komariStart(), wait);
  });
  child.on('error', (e) => komariLog('agent error: ' + e.message + '\n'));
  setTimeout(() => { komariRetry = 10000; }, 120000);
}

function ensureKomari() {
  try { komariStart(); } catch (e) { komariLog('init failed: ' + e.message + '\n'); }
}

// ------------------------------------------------------------------ dsh upgrade
// The launcher owns the dsh child, so it can do a version bump without any shell:
// rewrite /package.json, run npm, sanity-check the new tree with --dump-config, start
// it and wait for the launch token. There is deliberately NO rollback: the user asked
// for the smaller footprint, so a failed upgrade stays visible in the log instead of
// silently reinstalling the old tree.
const REGISTRY_HOSTS = ['registry.npmmirror.com', 'registry.npmjs.org'];
const UPGRADE_LOG = path.join(ROOT, 'upgrade.log');
const NPM_CMD = process.env.LAUNCH_NPM || 'npm';
const UPGRADE_READY_MS = Number(process.env.LAUNCH_UPGRADE_READY_MS || 300000);
let upgradeMode = false;
let upgradeState = { phase: 'idle', from: '', to: '', error: '', startedAt: 0, endedAt: 0, lines: [] };
let upgradeVersions = { at: 0, json: null, error: '' };

function currentDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const d = p && p.dependencies && p.dependencies['@deepseek-ai/dsh'];
    return d ? String(d) : '';
  } catch (e) { return ''; }
}

function upgLog(line) {
  const s = String(line == null ? '' : line).replace(/[\r\n]+$/, '');
  if (!s) return;
  upgradeState.lines.push(s);
  if (upgradeState.lines.length > 800) upgradeState.lines.splice(0, upgradeState.lines.length - 800);
  try { fs.appendFileSync(UPGRADE_LOG, s + String.fromCharCode(10)); } catch (e) {}
}

function upgPhase(phase, note) {
  upgradeState.phase = phase;
  upgLog('[' + phase + '] ' + (note || ''));
}

function upgFail(msg) {
  upgradeState.phase = 'failed';
  upgradeState.error = String(msg || 'failed');
  upgradeState.endedAt = Date.now();
  upgLog('FAILED: ' + upgradeState.error);
}

// Plain HTTPS here: the panel's registry is reachable from the container but not
// always from the browser, and the abbreviated npm doc keeps the payload small.
function httpsJson(host, pathname, cb) {
  const req2 = https.get({
    host: host, path: pathname, timeout: 20000,
    headers: { accept: 'application/vnd.npm.install-v1+json, application/json', 'user-agent': 'dsh-gateway' },
  }, (ur) => {
    if (ur.statusCode !== 200) { ur.resume(); return cb(new Error('HTTP ' + ur.statusCode + ' from ' + host)); }
    const parts = []; let total = 0;
    ur.on('data', (d) => { total += d.length; if (total <= 8 * 1024 * 1024) parts.push(d); });
    ur.on('end', () => {
      try { cb(null, JSON.parse(Buffer.concat(parts).toString('utf8'))); }
      catch (e) { cb(new Error('bad JSON from ' + host)); }
    });
    ur.on('error', cb);
  });
  req2.on('timeout', () => req2.destroy(new Error('timeout talking to ' + host)));
  req2.on('error', cb);
}

function fetchVersions(cb) {
  if (upgradeVersions.json && Date.now() - upgradeVersions.at < 10 * 60 * 1000) {
    return cb(null, upgradeVersions.json);
  }
  let i = 0;
  const tryNext = (lastErr) => {
    if (i >= REGISTRY_HOSTS.length) return cb(lastErr || new Error('no registry reachable'));
    httpsJson(REGISTRY_HOSTS[i++], '/@deepseek-ai/dsh', (err, doc) => {
      if (err) return tryNext(err);
      const tags = doc && doc['dist-tags'] ? doc['dist-tags'] : {};
      const times = (doc && doc.time) || {};
      const keys = Object.keys((doc && doc.versions) || {});
      if (!keys.length) return tryNext(new Error('registry returned no versions'));
      keys.sort((a, b) => {
        const ta = Date.parse(times[a] || 0) || 0;
        const tb = Date.parse(times[b] || 0) || 0;
        return tb - ta;
      });
      const out = { current: currentDshVersion(), tags: tags, versions: keys.slice(0, 40).map((v) => ({ v: v, at: times[v] || '' })) };
      upgradeVersions = { at: Date.now(), json: out, error: '' };
      cb(null, out);
    });
  };
  tryNext(null);
}

function npmSpawn(args, opts) {
  const cmd = String(NPM_CMD);
  if (/\.js$/.test(cmd)) return spawn(process.execPath, [cmd].concat(args), opts);
  return spawn(cmd, args, Object.assign({ shell: process.platform === 'win32' }, opts));
}

function tailLines(text, n) {
  const arr = String(text || '').split(String.fromCharCode(10));
  return arr.slice(Math.max(0, arr.length - n)).join(String.fromCharCode(10));
}

function runStep(title, args, timeoutMs, cb) {
  upgLog('$ ' + (args.exe ? args.exe + ' ' : 'npm ') + args.argv.join(' '));
  let child = null;
  try {
    child = args.exe ? spawn(args.exe, args.argv, { cwd: ROOT })
      : npmSpawn(args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { return cb(e); }
  let out = '';
  const onData = (d) => { out = (out + d.toString('utf8')).slice(-200000); tailLines(d.toString('utf8'), 40).split(String.fromCharCode(10)).forEach(upgLog); };
  if (child.stdout) child.stdout.on('data', onData);
  if (child.stderr) child.stderr.on('data', onData);
  let done = false;
  const finish = (err, code) => {
    if (done) return; done = true;
    clearTimeout(timer);
    cb(err, { code: code, out: out });
  };
  const timer = setTimeout(() => {
    upgLog(title + ': timeout after ' + Math.round(timeoutMs / 1000) + 's, killing');
    try { child.kill('SIGKILL'); } catch (e) {}
    finish(new Error('timeout'));
  }, timeoutMs);
  if (timer.unref) timer.unref();
  child.on('error', (e) => finish(e));
  child.on('exit', (code) => {
    if (code === 0) finish(null, code); else finish(new Error(title + ' exited ' + code), code);
  });
}

function writeManifest(target) {
  const file = path.join(ROOT, 'package.json');
  const p = JSON.parse(fs.readFileSync(file, 'utf8'));
  p.dependencies = p.dependencies || {};
  p.dependencies['@deepseek-ai/dsh'] = target;
  const text = JSON.stringify(p, null, 2) + String.fromCharCode(10);
  JSON.parse(text); // never write something we cannot read back
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
  upgLog('package.json -> @deepseek-ai/dsh ' + target);
}

function stopDshForUpgrade(cb) {
  if (!dshChild) return cb();
  const target = dshChild;
  lastToken = '';
  upgLog('stopping dsh pid ' + target.pid);
  let settled = false;
  const done = () => { if (settled) return; settled = true; cb(); };
  target.once('exit', done);
  try { target.kill('SIGTERM'); } catch (e) {}
  const t = setTimeout(() => {
    if (dshChild === target) { upgLog('dsh did not stop in 10s, SIGKILL'); try { target.kill('SIGKILL'); } catch (e) {} }
  }, 10000);
  if (t.unref) t.unref();
  const g = setTimeout(done, 20000);
  if (g.unref) g.unref();
}

function startAndWait(cb) {
  lastToken = '';
  startDsh();
  const t0 = Date.now();
  const tick = () => {
    if (lastToken) {
      upgradeState.phase = 'done';
      upgradeState.endedAt = Date.now();
      upgLog('dsh ready after ' + Math.round((Date.now() - t0) / 1000) + 's');
      return cb(null);
    }
    if (Date.now() - t0 > UPGRADE_READY_MS) {
      return cb(new Error('dsh did not produce a launch token in ' + Math.round(UPGRADE_READY_MS / 1000) + 's; check /dsh.log'));
    }
    setTimeout(tick, 3000);
  };
  setTimeout(tick, 3000);
}

function runUpgrade(target) {
  upgradeState = { phase: 'preparing', from: currentDshVersion(), to: target, error: '',
    startedAt: Date.now(), endedAt: 0, lines: [] };
  swrClear('upgrade');
  upgLog('upgrade ' + upgradeState.from + ' -> ' + target);
  upgradeMode = true;
  try {
    writeManifest(target);
  } catch (e) { return upgFail('cannot write package.json: ' + e.message); }

  upgPhase('stopping');
  stopDshForUpgrade(() => {
    upgPhase('installing', 'npm install');
    runStep('npm install', { argv: ['install', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error'] }, 900000, (err) => {
      if (err) return upgFail('npm install failed: ' + err.message);
      upgPhase('verifying', 'node --version + --dump-config');
      runStep('dsh --version', { exe: process.execPath, argv: [BIN, '--version'] }, 60000, (e1, r1) => {
        if (e1) upgLog('version check failed: ' + e1.message);
        else upgLog('version: ' + tailLines(r1.out, 3).trim());
        runStep('dsh --dump-config', { exe: process.execPath, argv: [BIN, '--profile', 'web', '--dump-config'] }, 180000, (e2, r2) => {
          if (e2) upgLog('WARNING: --dump-config failed (' + e2.message + '); starting anyway');
          else {
            const txt = r2.out;
            const hasMnemon = txt.indexOf('id: mnemon') >= 0 || txt.indexOf('name: dsh-mnemon') >= 0;
            const hasTrusted = txt.indexOf('remoteAccess: trusted-host') >= 0;
            upgLog('profile patch: mnemon ' + (hasMnemon ? 'present' : 'MISSING') + ', remoteAccess ' + (hasTrusted ? 'trusted-host' : 'MISSING'));
            if (!hasMnemon || !hasTrusted) upgLog('WARNING: profile patch looks different after the upgrade; check /.dsh/profiles/web/cordis.patch.yml');
          }
          upgradeMode = false;
          upgPhase('starting', 'wait for launch token');
          startAndWait((err3) => {
            if (err3) return upgFail(err3.message);
            upgLog('done: now running ' + currentDshVersion());
          });
        });
      });
    });
  });
}

function upgradeStatus(since) {
  const from = Math.max(0, Number(since) || 0);
  return {
    ok: true,
    phase: upgradeState.phase,
    from: upgradeState.from,
    to: upgradeState.to,
    error: upgradeState.error,
    startedAt: upgradeState.startedAt,
    endedAt: upgradeState.endedAt,
    current: currentDshVersion(),
    busy: upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed',
    since: upgradeState.lines.length,
    lines: upgradeState.lines.slice(from),
  };
}

// ------------------------------------------------------------------ dsh child
let dshChild = null;
let dshRestarting = false;
let dshEnv = {};

function startDsh() {
  if (dshChild || !fs.existsSync(BIN)) return null;
  const childEnv = Object.assign({}, process.env, dshEnv);
  if (!childEnv.DEEPSEEK_API_KEY) log('warning: DEEPSEEK_API_KEY is empty (create /home/container/.env)');
  const child = spawn(process.execPath, [BIN, 'web', '--port', String(INNER_PORT)], {
    cwd: ROOT, env: childEnv, stdio: ['ignore', 'pipe', 'pipe'],
  });
  dshChild = child;
  // The panel console is not readable over the API, so a dsh crash left no trace at
  // all last time. Keep the child's own output on disk, rotated when it grows.
  let dshLog = null;
  try {
    const st = fs.statSync(DSH_LOG);
    if (st.size > 2 * 1024 * 1024) fs.renameSync(DSH_LOG, DSH_LOG + '.1');
  } catch (e) { /* no log yet */ }
  try { dshLog = fs.createWriteStream(DSH_LOG, { flags: 'a' }); } catch (e) { dshLog = null; }
  if (dshLog) dshLog.write(String.fromCharCode(10) + '=== dsh start ' + new Date().toISOString() + ' ===' + String.fromCharCode(10));
  let tail = '';
  const tee = (stream) => (d) => {
    stream.write(d);
    if (dshLog) dshLog.write(d);
    tail = (tail + d.toString('utf8')).slice(-4096);
    grabToken(tail);
  };
  child.stdout.on('data', tee(process.stdout));
  child.stderr.on('data', tee(process.stderr));
  child.on('exit', (code, sig) => {
    dshChild = null;
    if (dshLog) { try { dshLog.end(); } catch (e) {} }
    if (upgradeMode) { log('dsh stopped for upgrade'); return; }

    // A restart we asked for is not a crash: respawn and keep launcher + container up.
    if (dshRestarting) {
      dshRestarting = false;
      lastToken = '';
      log('dsh stopped for restart, respawning');
      const t = setTimeout(startDsh, 800);
      if (t.unref) t.unref();
      return;
    }
    log('dsh exited', code, sig);
    process.exit(code == null ? 1 : code);
  });
  child.on('error', (e) => log('dsh spawn error', e.message));
  log('dsh started pid', child.pid);
  return child;
}

function restartDsh() {
  if (dshRestarting) return { ok: false, reason: 'already-restarting' };
  if (!dshChild) return { ok: false, reason: 'dsh-not-running' };
  dshRestarting = true;
  lastToken = '';
  const target = dshChild;
  const pid = target.pid;
  log('restart requested for dsh pid', pid);
  try { target.kill('SIGTERM'); } catch (e) { log('kill failed', e.message); }
  // dsh can sit in shutdown for a long time; escalate rather than wedge the site.
  const t = setTimeout(() => {
    if (dshChild === target) { try { target.kill('SIGKILL'); } catch (e) {} }
  }, 8000);
  if (t.unref) t.unref();
  return { ok: true, restarting: true, pid };
}

function main() {
  const env = readEnvFile();
  PUBLIC_URL = (env.PUBLIC_URL || PUBLIC_URL).replace(/\/+$/, '');
  GATE_PASSWORD = env.LAUNCH_PASSWORD || '';
  ADMIN_KEY = env.LAUNCH_ADMIN_KEY || '';
  SECRET = env.LAUNCH_SECRET || loadSecret();
  TOTP_SECRET = env.LAUNCH_TOTP_SECRET || '';
  if (!GATE_PASSWORD) log('warning: LAUNCH_PASSWORD is empty; the Auth form will always fail');
  if (!TOTP_SECRET) log('warning: LAUNCH_TOTP_SECRET is empty; the TOTP code check will always fail');
  if (!ADMIN_KEY) log('warning: LAUNCH_ADMIN_KEY is empty; ndp cannot read /__boot remotely');

  log('node', process.version, 'cwd', ROOT);
  ensurePnpm();
  runSetupHook();
  ensureKomari();
  loadRoutes();

  if (!fs.existsSync(BIN)) { log('dsh not installed yet'); return serveMissing(); }

  dshEnv = env;
  for (const s of ['SIGTERM', 'SIGINT']) {
    process.on(s, () => { if (dshChild) { try { dshChild.kill('SIGTERM'); } catch (e) {} } });
  }
  startDsh();
  if (SWR_ENABLED) {
    const warm = setInterval(swrKeepWarm, 60 * 1000);
    if (warm.unref) warm.unref();
  }

  proxy();
}

const CRASH_LOG = path.join(ROOT, 'crash.log');
const recordCrash = (kind, err) => {
  const line = '[' + new Date().toISOString() + '] ' + kind + ' ' + (err && err.stack ? err.stack : String(err)) + String.fromCharCode(10);
  try { fs.appendFileSync(CRASH_LOG, line); } catch (e) {}
};
process.on('uncaughtException', (e) => recordCrash('uncaught', e));
process.on('unhandledRejection', (e) => recordCrash('rejection', e));

main();
