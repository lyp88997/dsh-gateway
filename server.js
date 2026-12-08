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

// Fingerprint of the two login secrets. Every gate cookie carries it, so rotating
// the password or the TOTP secret invalidates other sessions on their next request
// instead of leaving twelve hours of stale access behind.
function credPrint() {
  return crypto.createHash('sha256').update(String(GATE_PASSWORD) + '|' + String(TOTP_SECRET))
    .digest('hex').slice(0, 16);
}

// 20 random bytes -> 32 base32 chars, the shape authenticator apps expect.
function newTotpSecret() {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const buf = crypto.randomBytes(20);
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += A[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += A[(value << (5 - bits)) & 31];
  return out;
}

function otpauthUri(secret) {
  const label = 'DSH:' + publicHost(PUBLIC_URL);
  return 'otpauth://totp/' + encodeURIComponent(label) + '?secret=' + secret +
    '&issuer=' + encodeURIComponent('DSH') + '&algorithm=SHA1&digits=6&period=30';
}

// Inline SVG straight from qrencode: no image endpoint, no extra runtime dep.
function qrSvg(text) {
  try {
    const r = spawnSync('qrencode', ['-t', 'SVG', '-o', '-', '-m', '2', String(text)],
      { encoding: 'utf8', timeout: 5000 });
    if (r.status === 0 && r.stdout) {
      const s = String(r.stdout);
      const i = s.indexOf('<svg');
      return i > 0 ? s.slice(i) : s;
    }
  } catch (e) {}
  return '';
}

function hasBlank(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 32 || c === 127) return true;
  }
  return false;
}

// Rewrite single keys in .env and leave everything else untouched. Values are
// written verbatim, so callers must reject anything containing whitespace.
function writeEnvValues(patch) {
  const CR = String.fromCharCode(13);
  const NL = String.fromCharCode(10);
  try {
    let text = '';
    try { text = fs.readFileSync(ENV_FILE, 'utf8'); }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
    const seen = {};
    const out = text.split(NL).map(function (rawLine) {
      const line = rawLine.split(CR).join('');
      const i = line.indexOf('=');
      if (i < 1) return line;
      const k = line.slice(0, i).trim();
      if (!Object.prototype.hasOwnProperty.call(patch, k)) return line;
      seen[k] = true;
      return k + '=' + patch[k];
    });
    for (const k of Object.keys(patch)) if (!seen[k]) out.push(k + '=' + patch[k]);
    let body = out.join(NL);
    while (body.slice(-1) === NL) body = body.slice(0, -1);
    const tmp = ENV_FILE + '.tmp';
    fs.writeFileSync(tmp, body + NL, { mode: 0o600 });
    fs.renameSync(tmp, ENV_FILE);
    return { ok: true };
  } catch (e) { return { ok: false, error: e.message }; }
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
    '<h1>安全验证</h1><p class="sub">请输入访问密码和六位数动态口令完成登录</p>' +
    e +
    '<form method="post" action="/login" id="f">' + hidden +
    '<label>账号</label>' +
    '<input type="text" name="username" id="user" autocomplete="username" autocapitalize="off"' +
    ' autocorrect="off" spellcheck="false" value="dsh" placeholder="dsh">' +
    '<label>访问密码</label>' +
    '<input type="password" name="password" id="pw" autocomplete="current-password" autofocus required>' +
    '<label>动态口令</label>' +
    '<input type="text" name="code" id="otp" inputmode="numeric" autocomplete="one-time-code"' +
    ' pattern="[0-9]{6}" maxlength="6" placeholder="123456" required>' +
    '<div class="check busy" id="pow"><div class="box" id="box"></div>' +
    '<span id="powText">正在完成人机验证…</span></div>' +
    '<button type="submit" id="go" disabled>验证并登录</button>' +
    '</form>' +
    '<p class="note">动态密码每 30 秒更新。连续失败 6 次将锁定该 IP 10 分钟。</p>' +
    '</div>' + powScript(seed));
}

// Both fields are visible from the first paint: iOS only offers iCloud Keychain
// autofill when a password input exists in the initial DOM, and the hidden-pane
// trick that used to live here is exactly what made Safari refuse to fill
// anything (report 2026-11-24). The TOTP box is a separate text input tagged
// one-time-code, so a password manager has no way to drop the code into the
// password field.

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
  return gateGranted(req);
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
  delete h['x-forwarded-for'];
  delete h['forwarded'];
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
    if (gateGranted(req)) {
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
      const grant = sign({ exp: Date.now() + 12 * 3600 * 1000, ip, cv: credPrint() });
      log('auth ok from', ip);
      send(res, 303, 'text/html; charset=utf-8', '', {
        Location: '/auth/token?r=' + encodeURIComponent(dest),
        'Set-Cookie': GATE_COOKIE + '=' + grant + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200',
      });
    });
  }

  if (url.pathname === '/auth/token') {
    const target = safeRedirect(url.searchParams.get('r'));
    if (!gateGranted(req)) {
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
  server.listen(OUTER, '::', () => {
    log('dependency missing, serving status page on 0.0.0.0:' + OUTER);
  });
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

    // The document path rewrites plugin revs in place, so it needs plain text from
    // dsh: ask for identity rather than unwrapping a compressed stream.
    const docGet = req.method === 'GET' && String(req.headers.accept || '').indexOf('text/html') >= 0;
    const forward = (body) => {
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
  server.listen(OUTER, '::', () => {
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
  const g = unsign(parseCookies(req.headers.cookie)[GATE_COOKIE]);
  return !!g && String(g.cv || '') === credPrint();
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
const ADMIN_JS = "\n(function () {\n  'use strict';\n  var TABS = [\n    { id: 'overview', name: '概览' },\n    { id: 'routes', name: '路由' },\n    { id: 'upgrade', name: '升级' },\n    { id: 'logs', name: '日志' },\n    { id: 'security', name: '安全' }\n  ];\n  var S = {\n    tab: (location.hash || '').replace('#', '') || 'overview',\n    state: null, ps: null, versions: null, upg: null,\n    logs: { source: 'req', lines: [] },\n    logAuto: true, upgSince: 0, upgBase: 0, upgLines: [], pollT: 0, pick: '', busy: false, boot: null, sec: null\n  };\n\n  function esc(v) {\n    return String(v == null ? '' : v).replace(/[&<>\"']/g, function (c) {\n      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c];\n    });\n  }\n  function el(tag, attrs, html) {\n    var a = '';\n    Object.keys(attrs || {}).forEach(function (k) {\n      if (attrs[k] === false || attrs[k] == null) return;\n      a += ' ' + k + (attrs[k] === true ? '' : '=\"' + esc(attrs[k]) + '\"');\n    });\n    return '<' + tag + a + '>' + (html || '') + '</' + tag + '>';\n  }\n  function bytes(n) {\n    n = Number(n) || 0;\n    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';\n    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';\n    return n + ' B';\n  }\n  function ago(sec) {\n    sec = Math.max(0, Math.round(Number(sec) || 0));\n    if (sec < 60) return sec + ' 秒';\n    if (sec < 3600) return Math.round(sec / 60) + ' 分钟';\n    if (sec < 86400) return (sec / 3600).toFixed(1) + ' 小时';\n    return Math.round(sec / 86400) + ' 天';\n  }\n  function getJson(url, ms) {\n    var ctl = typeof AbortController === 'function' ? new AbortController() : null;\n    var t = ctl ? setTimeout(function () { ctl.abort(); }, ms || 8000) : null;\n    return fetch(url, { cache: 'no-store', headers: { accept: 'application/json' }, signal: ctl ? ctl.signal : undefined })\n      .then(function (r) { return r.json().then(function (j) { clearTimeout(t); return { status: r.status, body: j }; }); })\n      .catch(function (e) { clearTimeout(t); throw e; });\n  }\n  function postJson(url, body) {\n    return fetch(url, {\n      method: 'POST', cache: 'no-store',\n      headers: { 'content-type': 'application/json', 'x-admin-action': '1' },\n      body: JSON.stringify(body || {})\n    }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });\n  }\n\n  function toast(msg, kind) {\n    var box = document.getElementById('toasts');\n    var d = document.createElement('div');\n    d.className = 'toast ' + (kind || '');\n    d.textContent = msg;\n    box.appendChild(d);\n    setTimeout(function () { d.style.opacity = '0'; d.style.transition = 'opacity .3s'; }, 3200);\n    setTimeout(function () { if (d.parentNode) d.parentNode.removeChild(d); }, 3600);\n  }\n  function modal(title, bodyHtml, okText, onOk, danger) {\n    var mask = document.createElement('div');\n    mask.className = 'mask';\n    mask.innerHTML = '<div class=\"modal\"><h3>' + esc(title) + '</h3><div class=\"mbody\">' + bodyHtml + '</div>' +\n      '<div class=\"row\" style=\"justify-content:flex-end;margin-top:16px\">' +\n      '<button class=\"ghost\" data-m=\"cancel\">取消</button>' +\n      '<button class=\"' + (danger ? 'danger' : 'primary') + '\" data-m=\"ok\">' + esc(okText || '确定') + '</button></div></div>';\n    document.body.appendChild(mask);\n    function close() { if (mask.parentNode) mask.parentNode.removeChild(mask); }\n    mask.addEventListener('click', function (e) {\n      var t = e.target;\n      if (t === mask || t.getAttribute('data-m') === 'cancel') close();\n      if (t.getAttribute('data-m') === 'ok') { close(); onOk && onOk(); }\n    });\n  }\n\n  // ---------------------------------------------------------------- layout\n  function statusPill() {\n    var token = S.boot && S.boot.token;\n    var cls = S.busy ? 'wait' : (token ? 'on' : 'off');\n    var text = S.busy ? '正在重启' : (token ? 'DSH 在线' : 'DSH 未就绪');\n    var ver = S.state && S.state.dshVersion ? ' · ' + esc(S.state.dshVersion) : '';\n    return '<span class=\"pill\"><span class=\"dot ' + cls + '\"></span>' + text + ver + '</span>';\n  }\n  function layout() {\n    var nav = TABS.map(function (t) {\n      return '<button data-tab=\"' + t.id + '\" class=\"' + (S.tab === t.id ? 'on' : '') + '\">' + t.name + '</button>';\n    }).join('');\n    document.getElementById('root').innerHTML =\n      '<header class=\"top\"><div class=\"top-in\">' +\n      '<div class=\"brand\"><span class=\"logo\">DSH</span>网关控制台</div>' +\n      '<span class=\"host\">' + esc(window.__ADMIN__.host) + '</span>' +\n      '<span class=\"spacer\"></span>' +\n      '<span id=\"statuspill\">' + statusPill() + '</span>' +\n      '<button class=\"primary\" data-act=\"restart\">重启 DSH</button>' +\n      '<a class=\"pill\" href=\"/\" target=\"_blank\" rel=\"noreferrer\">打开站点 ↗</a>' +\n      '</div></header>' +\n      '<div class=\"wrap\"><nav class=\"tabs\">' + nav + '</nav><main id=\"view\"></main></div>';\n    render();\n  }\n\n  function render() {\n    var v = document.getElementById('view');\n    if (!v) return;\n    if (S.tab === 'routes') renderRoutes(v);\n    else if (S.tab === 'upgrade') renderUpgrade(v);\n    else if (S.tab === 'logs') renderLogs(v);\n    else if (S.tab === 'security') renderSecurity(v);\n    else renderOverview(v);\n  }\n\n  // ---------------------------------------------------------------- overview\n  function renderOverview(v) {\n    var st = S.state || {};\n    var ps = S.ps || {};\n    var mem = ps.mem || {};\n    var token = S.boot && S.boot.token;\n    var cards = [\n      ['DSH 进程', token ? '在线' : (S.busy ? '重启中' : '未就绪'),\n        'pid ' + ((ps.launcher && ps.launcher.dsh) || st.dshPid || '-') + '，端口 ' + esc(st.dsh || '')],\n      ['DSH 版本', esc(st.dshVersion || '-'), '根目录 package.json'],\n      ['容器 CPU 上限', esc(ps.cpuMax || '-'), '宿主负载 ' + ((ps.loadavg || []).slice(0, 3).join(' / ') || '-')],\n    ];\n    var procs = (ps.procs || []).slice(0, 10).map(function (p) {\n      return '<tr><td class=\"mono\">' + esc(p.pid) + '</td><td class=\"mono\">' + (Number(p.pct) || 0).toFixed(1) + '%</td>' +\n        '<td class=\"mono\">' + esc(p.rssMB) + ' MB</td><td class=\"mono\">' + esc(p.comm) + '</td></tr>';\n    }).join('');\n    var routes = (st.routes || []).map(function (r) {\n      return '<tr><td class=\"mono\">' + esc(r.host) + '</td><td class=\"mono\">' + esc(r.target) + '</td>' +\n        '<td>' + esc(r.auth) + '</td><td>' + (r.ws ? '是' : '否') + '</td><td>' + esc(r.note) + '</td></tr>';\n    }).join('');\n    v.innerHTML =\n      '<div class=\"grid g4\">' + cards.map(function (c) {\n        return '<div class=\"card stat\"><div class=\"k\">' + c[0] + '</div><div class=\"v\">' + c[1] + '</div>' +\n          '<div class=\"s\">' + c[2] + '</div></div>';\n      }).join('') + '</div>' +\n      '<div class=\"grid g2 sec\">' +\n      '<div class=\"card\"><h2>服务器进程</h2><p class=\"hint\">按近 0.4 秒 CPU 占用排序；loadavg 是宿主机的口径。</p>' +\n      '<div class=\"tbl-wrap\"><table><thead><tr><th>PID</th><th>CPU</th><th>内存</th><th>进程</th></tr></thead><tbody>' +\n      (procs || '<tr><td colspan=\"4\" class=\"empty\">暂无数据</td></tr>') + '</tbody></table></div>' +\n      '<div class=\"row\" style=\"margin-top:12px\"><button class=\"sm\" data-act=\"refresh\">刷新</button>' +\n      '<span class=\"hint\" style=\"margin:0\">' + (ps.launcher ? 'launcher pid ' + esc(ps.launcher.pid) + ' · komari pid ' + esc(ps.launcher.komari || '-') : '') + '</span></div></div>' +\n      '<div class=\"card\"><h2>转发规则</h2><p class=\"hint\">表里没有的域名一律回 dsh（安全默认）。</p>' +\n      '<div class=\"tbl-wrap\"><table><thead><tr><th>域名</th><th>后端</th><th>鉴权</th><th>WS</th><th>备注</th></tr></thead><tbody>' +\n      (routes || '<tr><td colspan=\"5\" class=\"empty\">暂无</td></tr>') + '</tbody></table></div></div>' +\n      '</div>';\n  }\n\n  // ---------------------------------------------------------------- routes\n  // Rows are cards, not table cells: on a phone a five-column table squeezes every\n  // input down to a few characters (\"free-c\", \"127.0.\"). Labels sit above the fields\n  // and the grid collapses to two columns under 720px.\n  function authOptions(cur) {\n    return ['dsh', 'gate', 'none'].map(function (a) {\n      return '<option value=\"' + a + '\"' + (cur === a ? ' selected' : '') + '>' + a + '</option>';\n    }).join('');\n  }\n  function routeRow(r, i) {\n    r = r || {};\n    return '<div class=\"rt\" data-row=\"' + i + '\">' +\n      '<label class=\"fld f-host\"><span>域名</span>' +\n      '<input type=\"text\" data-f=\"host\" value=\"' + esc(r.host || '') + '\" placeholder=\"new.example.com\"></label>' +\n      '<label class=\"fld f-target\"><span>后端</span>' +\n      '<input type=\"text\" data-f=\"target\" value=\"' + esc(r.target || '127.0.0.1:3080') + '\"></label>' +\n      '<label class=\"fld f-auth\"><span>鉴权</span><select data-f=\"auth\">' + authOptions(r.auth || 'dsh') + '</select></label>' +\n      '<label class=\"fld f-ws\"><span>WS</span><input type=\"checkbox\" data-f=\"ws\"' + (r.ws ? ' checked' : '') + '></label>' +\n      '<label class=\"fld f-note\"><span>备注</span>' +\n      '<input type=\"text\" data-f=\"note\" value=\"' + esc(r.note || '') + '\"></label>' +\n      '<button class=\"sm ghost f-del\" data-act=\"delrow\" data-i=\"' + i + '\">删除</button></div>';\n  }\n  function renderRoutes(v) {\n    var rows = ((S.state && S.state.routes) || []).map(routeRow).join('');\n    v.innerHTML =\n      '<div class=\"card\"><h2>按域名转发</h2>' +\n      '<p class=\"hint\">保存后立刻生效，不用重启。后端只能是 127.0.0.1:PORT，且不能用公网端口；指向 dsh 端口的条目一律走 dsh 登录态。</p>' +\n      '<div id=\"rt\">' + (rows || '<p class=\"empty\">还没有路由，点下面「添加一行」</p>') + '</div>' +\n      '<div class=\"row\" style=\"margin-top:14px\">' +\n      '<button class=\"sm\" data-act=\"addrow\">添加一行</button>' +\n      '<button class=\"primary\" data-act=\"save\">保存并生效</button>' +\n      '<button data-act=\"probe\">探测后端</button>' +\n      '<button class=\"ghost\" data-act=\"reset\">从备份恢复</button>' +\n      '<span id=\"rmsg\" class=\"hint\" style=\"margin:0\"></span></div></div>';\n  }\n  function collectRoutes() {\n    var out = [];\n    document.querySelectorAll('#rt [data-row]').forEach(function (tr) {\n      var o = {};\n      tr.querySelectorAll('[data-f]').forEach(function (inp) {\n        var f = inp.getAttribute('data-f');\n        o[f] = inp.type === 'checkbox' ? inp.checked : inp.value.trim();\n      });\n      if (o.host) out.push(o);\n    });\n    return { version: 1, default: 'dsh', routes: out };\n  }\n  function say(msg, bad) {\n    var n = document.getElementById('rmsg');\n    if (n) { n.textContent = msg; n.style.color = bad ? 'var(--bad)' : 'var(--dim)'; }\n    else toast(msg, bad ? 'bad' : '');\n  }\n\n  // ---------------------------------------------------------------- upgrade\n  function versionBits(st) {\n    var bits = [];\n    if (st.installed) bits.push('已装 ' + esc(st.installed));\n    if (st.requested && st.requested !== st.installed) bits.push('请求 ' + esc(st.requested));\n    if (st.running && st.running !== st.installed) bits.push('运行 ' + esc(st.running));\n    var bad = (st.installed && st.requested && st.installed !== st.requested) ||\n      (st.installed && st.running && st.installed !== st.running);\n    return '<p class=\"hint\" style=\"margin:4px 0 0\">' + (bits.join(' · ') || '未知') +\n      (bad ? ' · <span style=\"color:var(--bad)\">三者不一致，建议再升一次或看日志</span>' : '') + '</p>';\n  }\n  function renderUpgrade(v) {\n    var st = S.state || {};\n    var vs = S.versions || {};\n    var up = S.upg || { phase: 'idle' };\n    var tags = vs.tags || {};\n    var cur = S.pick || up.to || st.installed || '';\n    var chips = ['latest', 'next', 'alpha'].map(function (k) {\n      if (!tags[k]) return '';\n      var on = cur === tags[k];\n      return '<span class=\"chip' + (on ? ' on' : '') + '\" data-act=\"pick\" data-v=\"' + esc(tags[k]) + '\">' +\n        k + ' ' + esc(tags[k]) + '</span>';\n    }).join(' ');\n    var opts = (vs.versions || []).map(function (x) {\n      var marks = [];\n      if (x.tag) marks.push(x.tag);\n      if (st.installed && x.v === st.installed) marks.push('当前');\n      return '<option value=\"' + esc(x.v) + '\"' + (cur === x.v ? ' selected' : '') + '>' + esc(x.v) +\n        (x.at ? ' · ' + esc(String(x.at).slice(0, 10)) : '') +\n        (marks.length ? ' [' + esc(marks.join('/')) + ']' : '') + '</option>';\n    }).join('');\n    var steps = ['preparing', 'stopping', 'installing', 'verifying', 'starting', 'done'];\n    var order = steps.indexOf(up.phase);\n    var failIdx = up.failedAt ? steps.indexOf(up.failedAt) : (up.phase === 'failed' ? steps.length - 1 : -1);\n    var stepHtml = steps.map(function (s, i) {\n      var cls = 'step';\n      if (up.phase === 'failed') cls += (i <= Math.max(0, failIdx) ? ' bad' : '');\n      else if (up.phase === 'done') cls += ' ok';\n      else if (i === order) cls += ' on';\n      else if (i < order) cls += ' ok';\n      var name = { preparing: '准备', stopping: '停服务', installing: '安装', verifying: '校验', starting: '启动', done: '完成' }[s];\n      return '<span class=\"' + cls + '\">' + name + '</span>';\n    }).join('');\n    var busy = !!up.busy;\n    var log = (S.upgLines || []).map(function (l) {\n      var cls = /FAILED|failed|MISSING|WARNING/.test(l) ? 'l-warn' : (String(l).slice(0, 2) === '$ ' ? 'l-dim' : '');\n      return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n    }).join(String.fromCharCode(10));\n    var fetched = vs.fetchedAt ? ' · 数据 ' + esc(String(vs.fetchedAt).slice(11, 19)) + 'Z' : '';\n    var lastRun = up.from || up.to ? '<p class=\"hint\" style=\"margin:4px 0 0\">最近一次：' + esc(up.from || '?') +\n      ' → ' + esc(up.to || '?') + (up.phase ? ' · ' + esc(up.phase) : '') +\n      (up.endedAt ? ' · ' + esc(ago((Date.now() - up.endedAt) / 1000)) + '前' : '') + '</p>' : '';\n    v.innerHTML =\n      '<div class=\"grid g2\">' +\n      '<div class=\"card\"><h2>当前版本</h2><p class=\"hint\">运行中的 DSH 由根目录 node_modules 决定。</p>' +\n      '<div class=\"ver\">' + esc(st.installed || st.dshVersion || '-') + '</div>' + versionBits(st) +\n      '<p class=\"hint\" style=\"margin-top:10px\">升级会改写 /package.json 并执行 npm install，然后重启 DSH；期间站点不可用，最坏约 10 分钟。</p>' +\n      '<div class=\"warnbox\">升级失败会自动把 package.json 写回原版本并给出原因；记录保存在 /upgrade.state.json 与 /upgrade.log，重启网关也不会丢。</div>' +\n      '</div>' +\n      '<div class=\"card\"><h2>选择目标版本</h2><p class=\"hint\">版本列表来自容器自己查询 npm（npmmirror 优先）' + fetched +\n      (vs.stale ? ' · <span style=\"color:var(--bad)\">读取失败，显示旧列表</span>' : '') + '。</p>' +\n      '<div class=\"row\" style=\"margin-bottom:10px\">' + (chips || '<span class=\"hint\">标签读取中…</span>') + '</div>' +\n      '<select id=\"verpick\"' + (busy ? ' disabled' : '') + ' style=\"margin-bottom:12px\">' + (opts || '<option>版本列表不可用</option>') + '</select>' +\n      '<div class=\"row\"><button class=\"primary\" data-act=\"upgrade\"' + (busy ? ' disabled' : '') + '>开始升级</button>' +\n      '<button class=\"sm\" data-act=\"reloadVersions\"' + (busy ? ' disabled' : '') + '>重新读取版本</button>' +\n      (busy ? '<button class=\"ghost\" data-act=\"abort\">中止</button>' : '') + '</div>' +\n      '<p class=\"hint\" style=\"margin:10px 0 0\">' + (vs.error ? '版本接口错误：' + esc(vs.error) : '') + '</p></div>' +\n      '</div>' +\n      '<div class=\"card sec\"><h2>升级进度</h2><div class=\"steps\">' + stepHtml + '</div>' + lastRun +\n      '<pre class=\"log\" id=\"uplog\">' + (log || '（还没有升级记录）') + '</pre>' +\n      (up.error ? '<p class=\"hint\" style=\"color:var(--bad);margin-top:10px\">失败于 ' + esc(up.failedAt || '?') + '：' + esc(up.error) + '</p>' : '') +\n      '</div>';\n    var sel = document.getElementById('verpick');\n    if (sel) sel.addEventListener('change', function () { S.pick = sel.value; });\n    var box = document.getElementById('uplog');\n    if (box) box.scrollTop = box.scrollHeight;\n  }\n  function renderLogs(v) {\n    var srcs = [['req', '请求日志'], ['dsh', 'DSH 日志'], ['upgrade', '升级日志']];\n    var lines = (S.logs.lines || []).map(function (l) {\n      var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';\n      return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n    }).join('\\n');\n    v.innerHTML =\n      '<div class=\"card\"><div class=\"row\" style=\"justify-content:space-between\">' +\n      '<div class=\"row\">' + srcs.map(function (s) {\n        return '<button class=\"sm' + (S.logs.source === s[0] ? ' primary' : '') + '\" data-act=\"src\" data-v=\"' + s[0] + '\">' + s[1] + '</button>';\n      }).join('') + '</div>' +\n      '<div class=\"row\"><label class=\"hint\" style=\"margin:0\"><input type=\"checkbox\" id=\"auto\"' + (S.logAuto ? ' checked' : '') +\n      '> 自动刷新</label><button class=\"sm\" data-act=\"refreshlogs\">刷新</button></div></div>' +\n      '<pre class=\"log\" style=\"margin-top:12px\" id=\"logbox\">' + (lines || '（空）') + '</pre></div>';\n    var chk = document.getElementById('auto');\n    if (chk) chk.addEventListener('change', function () { S.logAuto = chk.checked; if (chk.checked) loadLogs(); });\n  }\n\n  // ---------------------------------------------------------------- data\n  function boot() {\n    return getJson('/__boot').then(function (r) { S.boot = r.body || {}; }).catch(function () { S.boot = {}; });\n  }\n  function loadState() {\n    return getJson('/__admin/state').then(function (r) {\n      if (r.body && r.body.ok) {\n        S.state = r.body;\n        if (!S.pick && r.body.routes && r.body.routes.length) S.pick = '';\n      }\n    });\n  }\n  function loadPs() { return getJson('/__admin/ps').then(function (r) { if (r.body) S.ps = r.body; }).catch(function () {}); }\n  function loadVersions(refresh) {\n    var url = '/__admin/versions' + (refresh ? '?refresh=1&t=' + Date.now() : '');\n    return getJson(url, 30000).then(function (r) {\n      if (r.body && r.body.ok !== false) S.versions = r.body;\n      else S.versions = { error: (r.body && r.body.error) || '读取失败' };\n    }).catch(function () { S.versions = { error: '读取失败' }; });\n  }\n  function loadUpgrade() {\n    var url = '/__admin/upgrade/status?since=' + S.upgSince + (S.upgLines.length ? '' : '&history=1');\n    return getJson(url, 9000).then(function (r) {\n      if (!r.body || !r.body.ok) return false;\n      var b = r.body;\n      if (b.file || (b.base || 0) !== (S.upgBase || 0)) S.upgLines = [];\n      S.upgBase = b.base || 0;\n      if (b.lines && b.lines.length) S.upgLines = (S.upgLines || []).concat(b.lines).slice(-400);\n      var wasBusy = !!(S.upg && S.upg.busy);\n      S.upg = b;\n      S.upgSince = b.file ? 0 : (b.nextSince == null ? b.since : b.nextSince);\n      if (wasBusy && !b.busy) {\n        S.versions = null;\n        loadState().then(function () { if (S.tab === 'upgrade') render(); });\n      }\n      return true;\n    });\n  }\n  function pollUpgrade() {\n    if (S.pollT) { clearTimeout(S.pollT); S.pollT = 0; }\n    var fails = 0;\n    function again(ok) {\n      fails = ok ? 0 : fails + 1;\n      if (S.tab === 'upgrade') render();\n      var busy = !!(S.upg && S.upg.busy);\n      if (ok && !busy) return;\n      if (fails > 40) return;\n      S.pollT = setTimeout(tick, ok ? 2000 : Math.min(8000, 1500 * fails));\n    }\n    function tick() {\n      loadUpgrade().then(function () { again(true); }, function () { again(false); });\n    }\n    tick();\n  }\n  function loadLogs() {\n    var src = S.logs.source;\n    return getJson('/__admin/logs?source=' + encodeURIComponent(src) + '&lines=300').then(function (r) {\n      if (r.body && r.body.lines) {\n        S.logs.lines = r.body.lines;\n        var box = document.getElementById('logbox');\n        if (box) { box.innerHTML = S.logs.lines.map(function (l) {\n          var cls = /fail|error|uncaught| 50[0-9] /.test(String(l)) ? 'l-err' : '';\n          return '<span class=\"' + cls + '\">' + esc(l) + '</span>';\n        }).join('\\n'); box.scrollTop = box.scrollHeight; }\n      }\n    }).catch(function () {});\n  }\n\n  // ---------------------------------------------------------------- actions\n  function doRestart() {\n    modal('重启 DSH', '<p>重启会轮换登录 token：当前浏览器会自动跳到新地址，其它设备需要重新登录一次。</p>' +\n      '<p>正在安装插件时不要重启，dshmarket 会把该操作标为已取消。</p>', '立即重启', function () {\n      postJson('/__admin/restart').then(function (r) {\n        if (r.status === 202) { startRestartWatch(); } else { toast('重启失败：' + (r.body.reason || r.status), 'bad'); }\n      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });\n    }, true);\n  }\n  function startRestartWatch() {\n    S.busy = true;\n    var ev = document.createElement('div');\n    ev.className = 'mask';\n    ev.innerHTML = '<div class=\"modal\"><h3>正在重启 DSH</h3>' +\n      '<p id=\"rm\">已停止 dsh，正在拉起新进程。这个页面由网关提供，所以刷新不会断。</p>' +\n      '<div class=\"steps\"><span class=\"step on\" id=\"rs\">等待启动令牌…</span></div>' +\n      '<pre class=\"log\" id=\"rl\" style=\"max-height:200px\">等待中</pre>' +\n      '<div class=\"row\" style=\"justify-content:flex-end;margin-top:14px\"><button class=\"ghost\" data-m=\"cancel\">关闭</button>' +\n      '<button class=\"primary\" data-m=\"open\" disabled>打开站点</button></div></div>';\n    document.body.appendChild(ev);\n    var t0 = Date.now();\n    function close() { if (ev.parentNode) ev.parentNode.removeChild(ev); }\n    ev.addEventListener('click', function (e) {\n      var m = e.target.getAttribute('data-m');\n      if (m === 'cancel' || e.target === ev) close();\n      if (m === 'open' && ev.__token) location.href = '/?token=' + encodeURIComponent(ev.__token);\n    });\n    (function tick() {\n      getJson('/__boot').then(function (r) {\n        var j = r.body || {};\n        var secs = Math.round((Date.now() - t0) / 1000);\n        if (j.token) {\n          S.busy = false;\n          ev.__token = j.token;\n          document.getElementById('rm').textContent = '已就绪，用时 ' + secs + ' 秒。';\n          var rs = document.getElementById('rs');\n          rs.className = 'step ok'; rs.textContent = '完成';\n          var btn = ev.querySelector('[data-m=\"open\"]');\n          btn.disabled = false;\n          loadState().then(render);\n          return;\n        }\n        document.getElementById('rs').textContent = '等待启动令牌… ' + secs + 's';\n        document.getElementById('rl').textContent = 'dsh 还在初始化（冷启动通常 2-7 分钟）。\\n' +\n          (j.pid ? 'launcher pid ' + j.pid : 'launcher 未响应') + '\\n刷新页面不会中断重启。';\n        setTimeout(tick, 3000);\n      }).catch(function () { setTimeout(tick, 4000); });\n    })();\n  }\n  function doUpgrade() {\n    var sel = document.getElementById('verpick');\n    var v = S.pick || (sel && sel.value) || '';\n    if (!v) return toast('先选择一个版本', 'warn');\n    modal('升级 DSH 到 ' + v, '<p>将执行：改写 /package.json → 停止 DSH → npm install → 校验 → 启动。整个站点会在期间不可用。</p>' +\n      '<p>失败时网关会自动把 package.json 写回原版本；进度与记录都会保存在磁盘上。确认继续？</p>', '开始升级', function () {\n      postJson('/__admin/upgrade', { version: v }).then(function (r) {\n        if (r.status === 202) {\n          S.upgLines = [];\n          S.upgSince = 0;\n          S.upgBase = 0;\n          S.upg = null;\n          S.tab = 'upgrade';\n          location.hash = '#upgrade';\n          toast('已开始升级，进度会实时显示', 'ok');\n          layout();\n          pollUpgrade();\n        } else toast('无法开始：' + ((r.body && r.body.error) || r.status), 'bad');\n      }).catch(function (e) { toast('请求失败：' + e, 'bad'); });\n    }, true);\n  }\n\n\n  // ---------------------------------------------------------------- security\n  // Everything here rides the gate session that is already open, so there is no\n  // second password to remember. The server re-checks the current password and a\n  // fresh TOTP code on every write; this pane only collects them.\n  function renderSecurity(v) {\n    var q = S.sec && S.sec.qr;\n    v.innerHTML =\n      '<div class=\"card\"><h2>登录凭据</h2>' +\n      '<p class=\"hint\">改的是网关自己的访问密码和动态口令，不是 DSH 的。保存后立刻生效，其它已登录的设备会在下一次请求时退出。</p>' +\n      '<div class=\"row\" style=\"flex-wrap:wrap;gap:12px\">' +\n      '<label class=\"fld\" style=\"min-width:230px\"><span>当前访问密码</span>' +\n      '<input type=\"password\" id=\"curpw\" autocomplete=\"current-password\"></label>' +\n      '<label class=\"fld\" style=\"min-width:170px\"><span>当前动态口令</span>' +\n      '<input type=\"text\" id=\"curcode\" inputmode=\"numeric\" maxlength=\"6\" autocomplete=\"one-time-code\" placeholder=\"123456\"></label>' +\n      '</div>' +\n      '<div class=\"row\" style=\"flex-wrap:wrap;gap:12px;margin-top:12px\">' +\n      '<label class=\"fld\" style=\"min-width:230px\"><span>新访问密码（至少 12 位）</span>' +\n      '<input type=\"password\" id=\"newpw\" autocomplete=\"new-password\"></label>' +\n      '<label class=\"fld\" style=\"min-width:230px\"><span>再输一次</span>' +\n      '<input type=\"password\" id=\"newpw2\" autocomplete=\"new-password\"></label>' +\n      '</div>' +\n      '<label class=\"fld\" style=\"margin-top:12px\"><span>同时更换动态口令</span>' +\n      '<input type=\"checkbox\" id=\"rotate\"></label>' +\n      '<div class=\"row\" style=\"margin-top:14px\">' +\n      '<button class=\"primary\" data-act=\"savecred\">保存</button>' +\n      '<span id=\"smsg\" class=\"hint\" style=\"margin:0\"></span></div>' +\n      (q\n        ? '<div style=\"margin-top:20px\"><p class=\"hint\">新的动态口令已经生效。用验证器扫这个码，或者手动输入下面的密钥；旧口令当场作废。</p>' +\n          '<div style=\"background:#fff;padding:10px;border-radius:8px;display:inline-block;line-height:0\">' + q.svg + '</div>' +\n          '<p class=\"mono\" style=\"word-break:break-all;margin-top:10px\">' + esc(q.secret) + '</p></div>'\n        : '') +\n      '</div>';\n  }\n\n  function secSay(msg, bad) {\n    var n = document.getElementById('smsg');\n    if (n) { n.textContent = msg; n.style.color = bad ? 'var(--bad)' : 'var(--dim)'; }\n    else toast(msg, bad ? 'bad' : '');\n  }\n\n  function saveCredentials() {\n    var g = function (id) { var n = document.getElementById(id); return n ? n.value : ''; };\n    var curpw = g('curpw');\n    var curcode = g('curcode').replace(/\\s/g, '');\n    var newpw = g('newpw');\n    var newpw2 = g('newpw2');\n    var rot = document.getElementById('rotate');\n    if (newpw.length < 12) return secSay('新密码至少 12 位', true);\n    if (newpw !== newpw2) return secSay('两次输入的新密码不一致', true);\n    secSay('保存中…');\n    postJson('/__admin/credentials', {\n      currentPassword: curpw,\n      currentCode: curcode,\n      newPassword: newpw,\n      rotateTotp: !!(rot && rot.checked)\n    }).then(function (r) {\n      if (r.status !== 200) return secSay('失败：' + (r.body.error || r.status), true);\n      S.sec = { qr: r.body.qrSvg ? { svg: r.body.qrSvg, secret: r.body.secret } : null };\n      render();\n      toast(r.body.totpChanged ? '密码和动态口令都已更换' : '访问密码已更换', 'ok');\n    }).catch(function (err) { secSay('请求失败：' + err, true); });\n  }\n\n  function bindActions() {\n    document.addEventListener('click', function (e) {\n      var t = e.target.closest ? e.target.closest('[data-act]') : null;\n      var tabBtn = e.target.closest ? e.target.closest('[data-tab]') : null;\n      if (tabBtn) {\n        S.tab = tabBtn.getAttribute('data-tab');\n        location.hash = '#' + S.tab;\n        layout();\n        if (S.tab === 'logs') loadLogs();\n        if (S.tab === 'upgrade') { if (!S.versions) loadVersions().then(render); else render(); loadUpgrade(); }\n        return;\n      }\n      if (!t) return;\n      var act = t.getAttribute('data-act');\n      if (act === 'restart') return doRestart();\n      if (act === 'savecred') return saveCredentials();\n      if (act === 'refresh') {\n        Promise.all([loadState(), loadPs(), boot()]).then(render);\n        return;\n      }\n      if (act === 'addrow') {\n        var tb = document.getElementById('rt');\n        var empty = tb.querySelector('.empty');\n        if (empty) tb.innerHTML = '';\n        var i = tb.querySelectorAll('[data-row]').length;\n        var box = document.createElement('div');\n        box.innerHTML = routeRow({ host: '', target: '127.0.0.1:3080', auth: 'dsh', ws: true, note: '' }, i);\n        tb.appendChild(box.firstChild);\n        return;\n      }\n      if (act === 'delrow') {\n        var row = t.closest('[data-row]');\n        if (row) row.parentNode.removeChild(row);\n        return;\n      }\n      if (act === 'save') {\n        var obj = collectRoutes();\n        if (!obj.routes.length) return say('至少保留一行', true);\n        say('保存中…');\n        postJson('/__admin/save', obj).then(function (r) {\n          if (r.status === 200) { say('已保存 ' + (r.body.routes || 0) + ' 条，立即生效'); toast('路由已生效', 'ok'); loadState().then(render); }\n          else say('失败：' + (r.body.error || r.status), true);\n        }).catch(function (err) { say('请求失败：' + err, true); });\n        return;\n      }\n      if (act === 'probe') {\n        say('探测中…');\n        postJson('/__admin/probe', { routes: collectRoutes().routes }).then(function (r) {\n          if (r.status !== 200) return say('失败：' + (r.body.error || r.status), true);\n          var txt = (r.body.results || []).map(function (x) {\n            return x.host + ' → ' + x.target + ' ' + (x.ok ? 'OK ' + x.rttMs + 'ms' : 'FAIL ' + (x.error || ''));\n          }).join(' · ');\n          say(txt);\n        }).catch(function (err) { say('请求失败：' + err, true); });\n        return;\n      }\n      if (act === 'reset') {\n        modal('从备份恢复路由表', '<p>这会用上一次保存前的备份覆盖当前表，立即生效。</p>', '恢复', function () {\n          postJson('/__admin/reset').then(function (r) {\n            if (r.status === 200) { toast('已恢复', 'ok'); loadState().then(render); }\n            else toast('失败：' + (r.body.error || r.status), 'bad');\n          });\n        });\n        return;\n      }\n      if (act === 'reloadVersions') { S.versions = null; loadVersions(true).then(render); return; }\n      if (act === 'upgrade') return doUpgrade();\n      if (act === 'abort') {\n        modal('中止升级', '<p>会杀掉正在跑的 npm/安装进程，并把本次升级标记为失败。已下载的包可能不完整，建议中止后重新升一次。</p>', '中止', function () {\n          postJson('/__admin/upgrade', { abort: true }).then(function (r) {\n            toast(r.status === 202 ? '已请求中止' : '中止失败：' + ((r.body && r.body.error) || r.status), r.status === 202 ? 'warn' : 'bad');\n            pollUpgrade();\n          }).catch(function (e) { toast('请求失败：' + e, 'bad'); });\n        }, true);\n        return;\n      }\n      if (act === 'pick') {\n        S.pick = t.getAttribute('data-v');\n        var sel = document.getElementById('verpick');\n        if (sel) sel.value = S.pick;\n        render();\n        return;\n      }\n      if (act === 'src') { S.logs.source = t.getAttribute('data-v'); loadLogs().then(render); return; }\n      if (act === 'refreshlogs') { loadLogs(); return; }\n    });\n    document.addEventListener('change', function (e) {\n      if (e.target.id === 'verpick') S.pick = e.target.value;\n    });\n  }\n\n  function start() {\n    layout();\n    bindActions();\n    boot().then(function () {\n      loadState().then(function () {\n        document.getElementById('statuspill').innerHTML = statusPill();\n        render();\n        if (S.tab === 'upgrade') { if (!S.versions) loadVersions().then(render); loadUpgrade(); }\n      });\n    });\n    loadPs().then(render);\n    setInterval(function () {\n      boot().then(function () {\n        var n = document.getElementById('statuspill');\n        if (n) n.innerHTML = statusPill();\n      });\n      if (S.tab === 'overview') { loadPs().then(function () { if (S.tab === 'overview') render(); }); }\n      if (S.tab === 'logs' && S.logAuto) loadLogs();\n    }, 5000);\n  }\n  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);\n  else start();\n})();\n";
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
  if (req.method === 'GET' && url.pathname === '/__admin/ps') {
    const s1 = procSample();
    const t1 = Date.now();
    return setTimeout(() => {
      send(res, 200, 'application/json', JSON.stringify(psReport(s1, procSample(), (Date.now() - t1) / 1000)));
    }, 400);
  }
  if (req.method === 'GET' && url.pathname === '/__admin/versions') {
    const doRefresh = url.searchParams.get('refresh') === '1';
    return fetchVersions(doRefresh, (err, doc) => {
      if (err) return send(res, 502, 'application/json', JSON.stringify({ ok: false, error: err.message }));
      send(res, 200, 'application/json', JSON.stringify(Object.assign({ ok: true }, doc)));
    });
  }
  if (req.method === 'GET' && url.pathname === '/__admin/upgrade/status') {
    return send(res, 200, 'application/json', JSON.stringify(upgradeStatus(url.searchParams.get('since'), url.searchParams.get('history') === '1')));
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
    return readBody(req, 8 * 1024, (body) => {
      let o = {};
      try { o = JSON.parse(body) || {}; } catch (e) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' }));
      }
      if (o.abort) {
        const r = abortUpgrade();
        audit(req, 'admin-upgrade-abort', r.ok ? 'ok' : r.reason);
        return send(res, r.ok ? 202 : 409, 'application/json', JSON.stringify(r));
      }
      if (upgradeBusy()) {
        const alive = upgradeProcessAlive();
        if (!(o.force && !alive)) {
          return send(res, 409, 'application/json', JSON.stringify({
            ok: false, error: upgradeState.phase + ' still running', phase: upgradeState.phase, alive: alive,
          }));
        }
        upgLog('WARNING: stale upgrade state (' + upgradeState.phase + ') cleared by force');
        upgradeState.phase = 'failed';
        upgradeState.error = 'stale state cleared by force';
        upgradeState.endedAt = Date.now();
        saveUpgradeState();
      }
      const v = String(o.version || '');
      if (!/^[0-9A-Za-z.+-]{2,40}$/.test(v)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'bad version' }));
      }
      audit(req, 'admin-upgrade', v);
      setImmediate(() => runUpgrade(v));
      send(res, 202, 'application/json', JSON.stringify({ ok: true, version: v }));
    });
  }
  if (url.pathname === '/__admin/credentials') {
    return readBody(req, 8 * 1024, (body) => {
      let o = null;
      try { o = JSON.parse(body) || {}; } catch (e) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: 'body is not JSON' }));
      }
      const curPass = String(o.currentPassword || '');
      const curCode = String(o.currentCode || '');
      const newPass = String(o.newPassword || '');
      const rotate = !!o.rotateTotp;
      if (!GATE_PASSWORD || !safeEq(curPass, GATE_PASSWORD)) {
        noteFail(clientIp(req));
        audit(req, 'admin-credential-denied', 'bad current password');
        return send(res, 403, 'application/json', JSON.stringify({ ok: false, error: '当前访问密码不正确' }));
      }
      if (!totpOk(curCode)) {
        noteFail(clientIp(req));
        audit(req, 'admin-credential-denied', 'bad current totp');
        return send(res, 403, 'application/json', JSON.stringify({ ok: false, error: '当前动态口令不正确' }));
      }
      if (newPass.length < 12 || newPass.length > 128 || hasBlank(newPass)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: '新密码至少 12 位，且不能包含空格' }));
      }
      if (safeEq(newPass, GATE_PASSWORD)) {
        return send(res, 400, 'application/json', JSON.stringify({ ok: false, error: '新密码不能与当前密码相同' }));
      }
      const nextTotp = rotate ? newTotpSecret() : TOTP_SECRET;
      const w = writeEnvValues({ LAUNCH_PASSWORD: newPass, LAUNCH_TOTP_SECRET: nextTotp });
      if (!w.ok) {
        audit(req, 'admin-credential', 'write failed: ' + w.error);
        return send(res, 500, 'application/json', JSON.stringify({ ok: false, error: '写入 .env 失败：' + w.error }));
      }
      GATE_PASSWORD = newPass;
      TOTP_SECRET = nextTotp;
      audit(req, 'admin-credential', 'password changed' + (rotate ? ' + totp rotated' : ''));
      const out = { ok: true, totpChanged: rotate };
      if (rotate) {
        out.otpauth = otpauthUri(nextTotp);
        out.secret = nextTotp;
        out.qrSvg = qrSvg(out.otpauth);
      }
      // Re-issue the caller own grant under the new fingerprint, otherwise the
      // person who just made the change would be logged out by it.
      const grant = sign({ exp: Date.now() + 12 * 3600 * 1000, ip: clientIp(req), cv: credPrint() });
      return send(res, 200, 'application/json', JSON.stringify(out), {
        'Set-Cookie': GATE_COOKIE + '=' + grant + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200',
      });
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
    dshVersion: displayDshVersion(),
    requested: currentDshVersion(),
    installed: installedDshVersion(),
    running: runningDshVersion(),
    launcherPid: process.pid,
    dshPid: dshChild ? dshChild.pid : 0,
    ready: !!lastToken,
    upgrade: {
      phase: upgradeState.phase, from: upgradeState.from, to: upgradeState.to,
      error: upgradeState.error, failedAt: upgradeState.failedAt || '',
      startedAt: upgradeState.startedAt, endedAt: upgradeState.endedAt, npmPid: upgradeState.npmPid || 0,
    },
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

// ------------------------------------------------------------- cloudflare tunnel
// A named tunnel's token IS the credential, so it lives in a file (the env var wins
// for one-off runs). Two hard rules learned the hard way:
//   * the container drops outbound UDP, so QUIC flaps every 30-60s: force http2;
//   * the tunnel must point at THIS process, not dsh, or the gate, the rev pinning
//     and the 401->/login redirect are all bypassed.
const CF_BIN = path.join(ROOT, 'cloudflared');
const CF_LOG = path.join(ROOT, 'cloudflared.log');
const CF_TOKEN_FILE = path.join(ROOT, '.cf-tunnel-token');
const CF_URL = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64';
let cfChild = null;
let cfRetry = 10 * 1000;

function cfToken() {
  const t = (process.env.CF_TUNNEL_TOKEN || '').trim();
  if (t) return t;
  try { return fs.readFileSync(CF_TOKEN_FILE, 'utf8').trim(); } catch (e) { return ''; }
}

function cfLog(text) {
  try { fs.appendFileSync(CF_LOG, '[' + new Date().toISOString() + '] ' + text); } catch (e) {}
}

function cfDownload(cb) {
  cfLog('binary missing, downloading cloudflared\n');
  const tmp = CF_BIN + '.part';
  const follow = (url, hops) => {
    if (hops > 6) { cfLog('too many redirects\n'); return cb(false); }
    https.get(url, { headers: { 'user-agent': 'dsh-launcher' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return follow(res.headers.location, hops + 1);
      }
      if (res.statusCode !== 200) { res.resume(); cfLog('download failed: HTTP ' + res.statusCode + '\n'); return cb(false); }
      const got = fs.createWriteStream(tmp);
      res.pipe(got);
      got.on('finish', () => {
        got.close(() => {
          try { fs.chmodSync(tmp, 0o755); fs.renameSync(tmp, CF_BIN); } catch (e) { cfLog('install failed: ' + e.message + '\n'); return cb(false); }
          cfLog('binary installed ' + fs.statSync(CF_BIN).size + ' bytes\n');
          cb(true);
        });
      });
    }).on('error', (e) => { cfLog('download error: ' + e.message + '\n'); cb(false); });
  };
  follow(CF_URL, 0);
}

function cfStart() {
  if (cfChild) return;
  const token = cfToken();
  if (!token) { cfLog('no token, tunnel disabled\n'); return; }
  if (!fs.existsSync(CF_BIN)) {
    return cfDownload((ok) => { if (ok) setTimeout(() => { cfChild = null; cfStart(); }, 1000); else setTimeout(() => { cfChild = null; cfStart(); }, cfRetry); });
  }
  let child = null;
  try {
    child = spawn(CF_BIN, ['tunnel', '--protocol', 'http2', 'run', '--token', token], {
      cwd: ROOT,
      env: Object.assign({}, process.env, { TUNNEL_TRANSPORT_PROTOCOL: 'http2', NO_AUTOUPDATE: 'true' }),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (e) {
    cfLog('spawn failed: ' + e.message + '\n');
    return setTimeout(() => cfStart(), cfRetry);
  }
  cfChild = child;
  cfLog('tunnel started pid ' + child.pid + ' -> 127.0.0.1:' + OUTER + '\n');
  child.stdout.on('data', (d) => cfLog(d.toString('utf8')));
  child.stderr.on('data', (d) => cfLog(d.toString('utf8')));
  let done = false;
  const retry = (why) => {
    if (done) return;
    done = true;
    cfChild = null;
    cfLog('tunnel ' + why + ', retry in ' + Math.round(cfRetry / 1000) + 's\n');
    const wait = cfRetry;
    cfRetry = Math.min(cfRetry * 2, 60 * 1000);
    setTimeout(() => cfStart(), wait);
  };
  child.on('exit', (code, sig) => retry('exited ' + code + ' ' + sig));
  child.on('error', (e) => retry('error: ' + e.message));
  setTimeout(() => { if (cfChild === child) cfRetry = 10 * 1000; }, 120 * 1000);
}

function ensureCloudflared() {
  try { cfStart(); } catch (e) { cfLog('init failed: ' + e.message + '\n'); }
}

// ------------------------------------------------------------------ dsh upgrade
// The launcher owns the dsh child, so it can do a version bump without any shell:
// rewrite /package.json, run npm, sanity-check the new tree with --dump-config, start
// it and wait for the launch token. There is deliberately NO rollback: the user asked
// for the smaller footprint, so a failed upgrade stays visible in the log instead of
// silently reinstalling the old tree.
const REGISTRY_HOSTS = ['registry.npmmirror.com', 'registry.npmjs.org'];
const UPGRADE_LOG = path.join(ROOT, 'upgrade.log');
const UPGRADE_STATE = path.join(ROOT, 'upgrade.state.json');
let upgradeLogWrites = 0;
const NPM_CMD = process.env.LAUNCH_NPM || 'npm';
const UPGRADE_READY_MS = Number(process.env.LAUNCH_UPGRADE_READY_MS || 300000);
let upgradeMode = false;
let upgradeState = {
  phase: 'idle', from: '', to: '', error: '', failedAt: '', note: '',
  startedAt: 0, endedAt: 0, lines: [], base: 0, pid: 0, npmPid: 0,
};
let upgradeVersions = { at: 0, json: null, error: '' };

function currentDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const d = p && p.dependencies && p.dependencies['@deepseek-ai/dsh'];
    return d ? String(d) : '';
  } catch (e) { return ''; }
}
function installedDshVersion() {
  try {
    const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'node_modules', '@deepseek-ai', 'dsh', 'package.json'), 'utf8'));
    return p && p.version ? String(p.version) : '';
  } catch (e) { return ''; }
}
let runningVersionProbe = { at: 0, v: '', busy: false };
function runningDshVersion() {
  if (runningVersionProbe.v && Date.now() - runningVersionProbe.at < 60 * 1000) return runningVersionProbe.v;
  if (!runningVersionProbe.busy && fs.existsSync(BIN)) {
    runningVersionProbe.busy = true;
    try {
      const c = spawn(process.execPath, [BIN, '--version'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      const guard = setTimeout(() => { try { c.kill('SIGKILL'); } catch (e) {} }, 4000);
      if (guard.unref) guard.unref();
      c.stdout.on('data', (d) => { out += d.toString('utf8'); });
      c.on('close', () => { clearTimeout(guard); runningVersionProbe = { at: Date.now(), v: out.trim().split(/\s+/).pop() || '', busy: false }; });
      c.on('error', () => { runningVersionProbe.busy = false; });
    } catch (e) { runningVersionProbe.busy = false; }
  }
  return runningVersionProbe.v || installedDshVersion();
}
function displayDshVersion() {
  return runningDshVersion() || installedDshVersion() || currentDshVersion();
}

function upgLog(line) {
  const s = String(line == null ? '' : line).replace(/[\r\n]+$/, '');
  if (!s) return;
  upgradeState.lines.push(s);
  if (upgradeState.lines.length > 800) {
    const drop = upgradeState.lines.length - 800;
    upgradeState.lines.splice(0, drop);
    upgradeState.base = (upgradeState.base || 0) + drop;
  }
  try { fs.appendFileSync(UPGRADE_LOG, s + String.fromCharCode(10)); } catch (e) {}
  if (++upgradeLogWrites % 200 === 0) {
    try {
      const st = fs.statSync(UPGRADE_LOG);
      if (st.size > 2 * 1024 * 1024) {
        const text = fs.readFileSync(UPGRADE_LOG, 'utf8');
        fs.writeFileSync(UPGRADE_LOG, text.slice(-512 * 1024));
      }
    } catch (e) {}
  }
}

function upgPhase(phase, note) {
  upgradeState.phase = phase;
  upgradeState.note = String(note || '');
  upgLog('[' + phase + '] ' + (note || ''));
  saveUpgradeState();
}

function upgFail(msg) {
  const at = upgradeState.phase;
  upgradeState.phase = 'failed';
  upgradeState.failedAt = at === 'failed' ? (upgradeState.failedAt || 'preparing') : at;
  upgradeState.error = String(msg || 'failed');
  upgradeState.endedAt = Date.now();
  upgLog('FAILED: ' + upgradeState.error);
  saveUpgradeState();
  const back = upgradeState.from;
  if (back) {
    try {
      if (currentDshVersion() !== back) { writeManifest(back); upgLog('package.json restored to ' + back); }
    } catch (e) { upgLog('cannot restore package.json: ' + e.message); }
  }
}

function pidAlive(p) {
  const n = Number(p) || 0;
  if (n <= 0) return false;
  try { return fs.existsSync('/proc/' + n); } catch (e) { return false; }
}
function upgradeBusy() {
  return upgradeState.phase !== 'idle' && upgradeState.phase !== 'done' && upgradeState.phase !== 'failed';
}
function upgradeProcessAlive() {
  if (!upgradeBusy()) return false;
  if (upgradeState.pid === process.pid) return true;
  return pidAlive(upgradeState.pid) || pidAlive(upgradeState.npmPid);
}
function saveUpgradeState() {
  try {
    const tmp = UPGRADE_STATE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({
      phase: upgradeState.phase, from: upgradeState.from, to: upgradeState.to,
      error: upgradeState.error, failedAt: upgradeState.failedAt || '',
      startedAt: upgradeState.startedAt || 0, endedAt: upgradeState.endedAt || 0,
      pid: process.pid, npmPid: upgradeState.npmPid || 0,
    }));
    fs.renameSync(tmp, UPGRADE_STATE);
  } catch (e) {}
}
function loadUpgradeState() {
  let o = null;
  try { o = JSON.parse(fs.readFileSync(UPGRADE_STATE, 'utf8')); } catch (e) { return; }
  if (!o || !o.phase) return;
  upgradeState.phase = o.phase;
  upgradeState.from = o.from || '';
  upgradeState.to = o.to || '';
  upgradeState.error = o.error || '';
  upgradeState.failedAt = o.failedAt || '';
  upgradeState.startedAt = o.startedAt || 0;
  upgradeState.endedAt = o.endedAt || 0;
  upgradeState.pid = o.pid || 0;
  upgradeState.npmPid = o.npmPid || 0;
  if (!upgradeBusy()) return;
  if (o.pid !== process.pid) {
    const alive = pidAlive(o.npmPid) || pidAlive(o.pid);
    if (!alive) {
      upgradeState.phase = 'failed';
      upgradeState.error = 'interrupted: launcher restarted mid-upgrade';
      upgradeState.failedAt = o.phase;
      upgradeState.endedAt = Date.now();
      upgLog('FAILED: ' + upgradeState.error + ' (was ' + o.phase + ')');
      saveUpgradeState();
    } else {
      upgLog('WARNING: upgrade (' + o.phase + ') still running from pid ' + o.pid + ', npm pid ' + o.npmPid);
    }
  }
}
function abortUpgrade() {
  if (!upgradeBusy()) return { ok: false, reason: 'no upgrade is running' };
  const n = upgradeState.npmPid;
  upgLog('abort requested by admin');
  if (pidAlive(n)) { try { process.kill(n, 'SIGKILL'); } catch (e) {} }
  upgFail('aborted by admin');
  return { ok: true, aborted: true, npmPid: n || 0 };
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

function fetchVersions(refresh, cb) {
  if (!refresh && upgradeVersions.json && Date.now() - upgradeVersions.at < 10 * 60 * 1000) {
    return cb(null, upgradeVersions.json);
  }
  let i = 0;
  const tryNext = (lastErr) => {
    if (i >= REGISTRY_HOSTS.length) {
      if (upgradeVersions.json) {
        return cb(null, Object.assign({}, upgradeVersions.json, { stale: true, error: lastErr ? lastErr.message : '' }));
      }
      return cb(lastErr || new Error('no registry reachable'));
    }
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
      const list = keys.slice(0, 60).map((v) => ({ v: v, at: times[v] || '', tag: '' }));
      const seen = {};
      list.forEach((x) => { seen[x.v] = true; });
      Object.keys(tags).forEach((k) => {
        const v = tags[k];
        if (!v) return;
        const hit = list.find((x) => x.v === v);
        if (hit) { hit.tag = hit.tag ? hit.tag + ',' + k : k; return; }
        if (seen[v]) return;
        list.unshift({ v: v, at: times[v] || '', tag: k });
        seen[v] = true;
      });
      const out = {
        current: currentDshVersion(),
        installed: installedDshVersion(),
        running: runningDshVersion(),
        tags: tags,
        versions: list,
        total: keys.length,
        fetchedAt: new Date().toISOString(),
      };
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
    child = args.exe ? spawn(args.exe, args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] })
      : npmSpawn(args.argv, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { return cb(e); }
  if (args.onSpawn) { try { args.onSpawn(child); } catch (e) {} }
  let out = '';
  let pend = '';
  let flushTimer = null;
  const flush = () => {
    flushTimer = null;
    if (!pend) return;
    const text = pend;
    pend = '';
    tailLines(text, 40).split(String.fromCharCode(10)).forEach((l) => { if (l.trim()) upgLog(l); });
  };
  const onData = (d) => {
    const text = d.toString('utf8');
    out = (out + text).slice(-200000);
    if (args.quiet) return;
    pend = (pend + text).slice(-8000);
    if (!flushTimer) flushTimer = setTimeout(flush, 300);
  };
  if (child.stdout) child.stdout.on('data', onData);
  if (child.stderr) child.stderr.on('data', onData);
  let done = false;
  const finish = (err, code) => {
    if (done) return; done = true;
    clearTimeout(timer);
    if (flushTimer) clearTimeout(flushTimer);
    flush();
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
      upgradeState.npmPid = 0;
      upgLog('dsh ready after ' + Math.round((Date.now() - t0) / 1000) + 's');
      saveUpgradeState();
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
  upgradeState = { phase: 'preparing', from: currentDshVersion(), to: target, error: '', failedAt: '',
    startedAt: Date.now(), endedAt: 0, lines: [], base: 0, pid: process.pid, npmPid: 0, note: '' };
  upgLog('upgrade ' + upgradeState.from + ' -> ' + target);
  saveUpgradeState();
  upgradeMode = true;
  try {
    writeManifest(target);
  } catch (e) { return upgFail('cannot write package.json: ' + e.message); }

  upgPhase('stopping');
  stopDshForUpgrade(() => {
    upgPhase('installing', 'npm install');
    runStep('npm install', {
      argv: ['install', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error'],
      onSpawn: (c) => { upgradeState.npmPid = c.pid; saveUpgradeState(); },
    }, 900000, (err) => {
      upgradeState.npmPid = 0;
      if (err) return upgFail('npm install failed: ' + err.message);
      upgPhase('verifying', 'node --version + --dump-config');
      runStep('dsh --version', { exe: process.execPath, argv: [BIN, '--version'] }, 60000, (e1, r1) => {
        if (e1) upgLog('version check failed: ' + e1.message);
        else upgLog('version: ' + tailLines(r1.out, 3).trim());
        runStep('dsh --dump-config', { exe: process.execPath, argv: [BIN, '--profile', 'web', '--dump-config'], quiet: true }, 180000, (e2, r2) => {
          if (e2) upgLog('WARNING: --dump-config failed (' + e2.message + '); starting anyway');
          else {
            const txt = r2.out;
            const mods = (txt.split(String.fromCharCode(10))).filter((l) => l.indexOf('      - id: ') === 0).length;
            const hasTrusted = txt.indexOf('trustedHosts') >= 0 || txt.indexOf('remoteAccess: trusted-host') >= 0;
            upgLog('profile patch: ' + mods + ' module entries, trusted host ' + (hasTrusted ? 'present' : 'MISSING'));
            if (!hasTrusted) upgLog('WARNING: this profile lost its trusted-host patch; check $HOME/.dsh/profiles/web/cordis.patch.yml');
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

function upgradeStatus(since, history) {
  const want = Math.max(0, Number(since) || 0);
  const arr = upgradeState.lines;
  const base = upgradeState.base || 0;
  let from = want - base;
  if (from < 0) from = 0;
  if (from > arr.length) from = arr.length;
  const out = {
    ok: true,
    phase: upgradeState.phase,
    from: upgradeState.from,
    to: upgradeState.to,
    error: upgradeState.error,
    failedAt: upgradeState.failedAt || '',
    startedAt: upgradeState.startedAt,
    endedAt: upgradeState.endedAt,
    current: displayDshVersion(),
    requested: currentDshVersion(),
    installed: installedDshVersion(),
    running: runningDshVersion(),
    busy: upgradeBusy(),
    base: base,
    since: base + arr.length,
    nextSince: base + arr.length,
    lines: arr.slice(from),
  };
  if (history && !upgradeState.lines.length) {
    let text = '';
    try { text = fs.readFileSync(UPGRADE_LOG, 'utf8'); } catch (e) { text = ''; }
    const fileLines = text ? tailLines(text, 200).split(String.fromCharCode(10)) : [];
    while (fileLines.length && !fileLines[fileLines.length - 1].trim()) fileLines.pop();
    out.file = true;
    out.lines = fileLines;
    out.base = 0;
    out.since = 0;
    out.nextSince = 0;
  }
  return out;
}

loadUpgradeState();

// ------------------------------------------------------------------ dsh child
let dshChild = null;
let dshRestarting = false;
let dshEnv = {};

function startDsh() {
  if (dshChild || !fs.existsSync(BIN)) return null;
  const childEnv = Object.assign({}, process.env, dshEnv);
  if (!childEnv.DEEPSEEK_API_KEY) log('warning: DEEPSEEK_API_KEY is empty (create ' + ENV_FILE + ')');
  const child = spawn(process.execPath, [BIN, 'web', '--no-open', '--host', INNER_HOST, '--port', String(INNER_PORT)], {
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
  ensureCloudflared();
  loadRoutes();

  if (!fs.existsSync(BIN)) { log('dsh not installed yet'); return serveMissing(); }

  dshEnv = env;
  for (const s of ['SIGTERM', 'SIGINT']) {
    process.on(s, () => { if (dshChild) { try { dshChild.kill('SIGTERM'); } catch (e) {} } });
  }
  startDsh();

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
