/**
 * 英特尔博锐网页管理台 —— 本地后端（零依赖，Node >= 18）
 *
 * 功能：
 *  1. 两级登录：先通过面板本地账户登录页（login.html）验证身份，才能进入控制台（index.html）；
 *     面板登录账户由“登录管理”独立维护，与博锐 AMT 账户完全分开；
 *  2. 控制台内再连接博锐主机：对 AMT 的 16993 端口发起 TLS 连接，
 *     走 /wsman HTTP Digest（WS-Management over SOAP）完成身份校验；
 *     面板登录支持“记住登录”（加密 HttpOnly Cookie）；AMT 连接也可单独记住密码；
 *  3. 登录管理：面板账户增删改、错误验证（验证码 + 错误次数锁定）设置、登录来源 IP 记录；
 *  4. 浏览器到 AMT 的 WS-Management 代理（/api/wsman），只接受已连接主机的面板会话，凭证保存在服务端；
 *  5. 远程桌面（KVM）：/ws/kvm WebSocket 桥接到 AMT 重定向端口（TLS 16995 / 明文 16994），
 *     服务端完成 AMT 重定向私有协议的 Digest 认证后，把 RFB 流双向转发给浏览器；
 *  6. 局域网 vPro 设备扫描（16992 / 16993）。
 */

'use strict';

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { handleKvmUpgrade } = require('./kvm');

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const WEB_DIR = path.join(__dirname, 'web');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const REQUEST_TIMEOUT_MS = Number(process.env.WSMAN_TIMEOUT || 15000);

const PANEL_SESSION_COOKIE = 'vpro_panel_sid';
const PANEL_REMEMBER_COOKIE = 'vpro_panel_remember';
const AMT_REMEMBER_COOKIE = 'vpro_amt_remember';
const PANEL_SESSION_TTL_MS = 12 * 60 * 60 * 1000;       // 面板会话 12 小时
const PANEL_REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000;  // 记住登录 30 天
const AMT_REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000;   // 记住博锐主机凭证 30 天
const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const LOGIN_LOG_FILE = path.join(DATA_DIR, 'login-audit.json');
const MAX_LOGIN_LOGS = 1000;
const DEFAULT_SETTINGS = { errorVerifyEnabled: true, captchaAfter: 2, maxFailures: 5, lockMinutes: 15 };

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

// ---------- 工具 ----------

function sendJson(res, status, obj, extraHeaders) {
  const body = JSON.stringify(obj);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  };
  if (extraHeaders) Object.assign(headers, extraHeaders);
  res.writeHead(status, headers);
  res.end(body);
}

function readBody(req, limit = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers && req.headers.cookie;
  if (!raw) return out;
  for (const part of String(raw).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

// ---------- 密钥 / 会话 / 记住密码 Cookie ----------

function loadSecret() {
  if (process.env.SESSION_SECRET) {
    return crypto.createHash('sha256').update(String(process.env.SESSION_SECRET)).digest();
  }
  const file = path.join(DATA_DIR, 'secret.key');
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(txt)) return Buffer.from(txt, 'hex');
    }
    const key = crypto.randomBytes(32);
    fs.writeFileSync(file, key.toString('hex'), { mode: 0o600 });
    return key;
  } catch (e) {
    console.warn('[会话] 无法持久化密钥（' + e.message + '），使用临时密钥；服务重启后“记住密码”将需要重新登录。');
    return crypto.randomBytes(32);
  }
}

const SECRET = loadSecret();
const PANEL_REMEMBER_KEY = crypto.createHash('sha256').update(SECRET).update('vpro-panel-remember-v2').digest();
const AMT_REMEMBER_KEY = crypto.createHash('sha256').update(SECRET).update('vpro-amt-remember-v2').digest();

function publicConn(s) {
  return { host: s.host, port: s.port, tls: s.tls, user: s.user, name: s.name || s.host };
}

// ---------- 面板本地账户 / 错误验证设置 / 登录审计 ----------

function nowIso() { return new Date().toISOString(); }
function clampInt(v, min, max, fallback) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback;
}
function newId() { return crypto.randomBytes(8).toString('hex'); }

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(String(password), s, 64).toString('hex');
  return `scrypt$${s}$${h}`;
}
function verifyPassword(password, stored) {
  try {
    const parts = String(stored || '').split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const expected = Buffer.from(parts[2], 'hex');
    const actual = crypto.scryptSync(String(password), parts[1], expected.length);
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}
function normalizeSettings(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  return {
    errorVerifyEnabled: s.errorVerifyEnabled !== false,
    captchaAfter: clampInt(s.captchaAfter, 1, 20, DEFAULT_SETTINGS.captchaAfter),
    maxFailures: clampInt(s.maxFailures, 2, 100, DEFAULT_SETTINGS.maxFailures),
    lockMinutes: clampInt(s.lockMinutes, 1, 1440, DEFAULT_SETTINGS.lockMinutes),
  };
}
function normalizeStoredUser(u) {
  if (!u || typeof u !== 'object') return u;
  u.id = String(u.id || newId());
  u.username = String(u.username || '').trim();
  u.displayName = String(u.displayName || u.username || '').trim().slice(0, 40);
  u.role = u.role === 'admin' ? 'admin' : 'viewer';
  u.enabled = u.enabled !== false;
  u.tokenVersion = clampInt(u.tokenVersion, 1, 2147483647, 1);
  u.failedCount = clampInt(u.failedCount, 0, 100000, 0);
  u.lockUntil = clampInt(u.lockUntil, 0, Number.MAX_SAFE_INTEGER, 0);
  u.mustChangePassword = Boolean(u.mustChangePassword);
  u.createdAt = u.createdAt || nowIso();
  u.updatedAt = u.updatedAt || u.createdAt;
  u.lastLoginAt = u.lastLoginAt || null;
  u.lastLoginIp = u.lastLoginIp || '';
  u.lastLoginDirectIp = u.lastLoginDirectIp || '';
  u.lastLoginUserAgent = u.lastLoginUserAgent || '';
  return u;
}
function saveAuthStore(store) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(AUTH_FILE, JSON.stringify(store || authStore, null, 2), { mode: 0o600 });
  } catch (e) { console.warn('[登录管理] 保存账户数据失败：' + e.message); }
}
function loadAuthStore() {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}
  let store = null;
  if (fs.existsSync(AUTH_FILE)) {
    try { store = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8')); }
    catch (e) { console.warn('[登录管理] auth.json 损坏，已重新初始化：' + e.message); }
  }
  if (!store || typeof store !== 'object') store = { version: 1, users: [], settings: normalizeSettings() };
  if (!Array.isArray(store.users)) store.users = [];
  store.users = store.users.map(normalizeStoredUser).filter(u => u && u.username && u.passwordHash);
  store.settings = normalizeSettings(store.settings);
  store.version = 1;
  if (!store.users.length) {
    const uname = String(process.env.PANEL_ADMIN_USER || 'admin').trim() || 'admin';
    const pwd = String(process.env.PANEL_ADMIN_PASSWORD || 'admin123');
    store.users.push(normalizeStoredUser({
      id: newId(), username: uname, displayName: '系统管理员', role: 'admin', enabled: true,
      passwordHash: hashPassword(pwd), tokenVersion: 1, mustChangePassword: !process.env.PANEL_ADMIN_PASSWORD,
      createdAt: nowIso(), updatedAt: nowIso(),
    }));
    saveAuthStore(store);
    console.log(`[登录管理] 已创建默认面板管理员「${uname}」，默认密码 admin123（可用环境变量 PANEL_ADMIN_PASSWORD 自定义），请登录后立即修改。`);
  }
  return store;
}
let authStore = loadAuthStore();

function loadLoginAudit() {
  try {
    const arr = JSON.parse(fs.readFileSync(LOGIN_LOG_FILE, 'utf8'));
    return Array.isArray(arr) ? arr.filter(x => x && typeof x === 'object').slice(0, MAX_LOGIN_LOGS) : [];
  } catch { return []; }
}
const loginAudit = loadLoginAudit();
function saveLoginAudit() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(LOGIN_LOG_FILE, JSON.stringify(loginAudit, null, 2), { mode: 0o600 });
  } catch (e) { console.warn('[登录管理] 保存登录记录失败：' + e.message); }
}
function appendLoginLog(entry) {
  loginAudit.unshift({ id: newId(), time: nowIso(), ...entry });
  if (loginAudit.length > MAX_LOGIN_LOGS) loginAudit.length = MAX_LOGIN_LOGS;
  saveLoginAudit();
}

function findUserByUsername(name) {
  const key = String(name || '').trim().toLowerCase();
  if (!key) return null;
  return authStore.users.find(u => String(u.username).toLowerCase() === key) || null;
}
function findUserById(id) { return authStore.users.find(u => u.id === id) || null; }
function countEnabledAdmins(excludeId) {
  return authStore.users.filter(u => u.role === 'admin' && u.enabled !== false && u.id !== excludeId).length;
}
function publicUser(u, detailed) {
  const out = {
    id: u.id, username: u.username, displayName: u.displayName || '', role: u.role === 'admin' ? 'admin' : 'viewer',
    enabled: u.enabled !== false, createdAt: u.createdAt || null, updatedAt: u.updatedAt || null,
    lastLoginAt: u.lastLoginAt || null, lastLoginIp: u.lastLoginIp || '', mustChangePassword: Boolean(u.mustChangePassword),
  };
  if (detailed) {
    out.lastLoginDirectIp = u.lastLoginDirectIp || '';
    out.lastLoginUserAgent = u.lastLoginUserAgent || '';
    out.failedCount = u.failedCount || 0;
    const rem = u.lockUntil && u.lockUntil > Date.now() ? Math.ceil((u.lockUntil - Date.now()) / 1000) : 0;
    out.locked = rem > 0;
    out.lockRemainingSec = rem;
  }
  return out;
}

// ---------- 客户端 IP（兼容 Lucky 等反向代理） ----------
function normalizeIp(ip) { return String(ip || '').trim().replace(/^::ffff:/i, '').slice(0, 80); }
function getClientInfo(req) {
  const directIp = normalizeIp(req.socket && req.socket.remoteAddress) || 'unknown';
  const trustProxy = process.env.TRUST_PROXY !== 'false';
  let forwarded = '';
  if (trustProxy) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const real = String(req.headers['x-real-ip'] || '').trim();
    forwarded = normalizeIp(xff || real);
  }
  return { ip: forwarded || directIp, directIp, proxied: Boolean(forwarded && forwarded !== directIp) };
}

// ---------- Cookie / 会话 / 记住登录 ----------
function isSecureReq(req) { return String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https'; }
function cookieStr(req, name, value, maxAgeSec) {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${isSecureReq(req) ? '; Secure' : ''}`;
}
function clearCookie(req, name) { return cookieStr(req, name, '', 0); }
function panelSessionCookie(req, sid) { return cookieStr(req, PANEL_SESSION_COOKIE, sid, Math.floor(PANEL_SESSION_TTL_MS / 1000)); }
function panelRememberCookie(req, token) { return cookieStr(req, PANEL_REMEMBER_COOKIE, token, Math.floor(PANEL_REMEMBER_TTL_MS / 1000)); }
function amtRememberCookie(req, token) { return cookieStr(req, AMT_REMEMBER_COOKIE, token, Math.floor(AMT_REMEMBER_TTL_MS / 1000)); }

const sessions = new Map(); // sid -> { userId, createdAt, lastSeen, conn }

function createPanelSession(user) {
  const sid = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const s = { userId: user.id, createdAt: now, lastSeen: now, conn: null };
  sessions.set(sid, s);
  return { sid, s };
}
function getPanelSession(req, touch = true) {
  const cookies = parseCookies(req);
  const sid = cookies[PANEL_SESSION_COOKIE];
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  if (Date.now() - s.createdAt > PANEL_SESSION_TTL_MS || Date.now() - s.lastSeen > PANEL_SESSION_TTL_MS) {
    sessions.delete(sid);
    return null;
  }
  const user = findUserById(s.userId);
  if (!user || user.enabled === false) {
    sessions.delete(sid);
    return null;
  }
  if (touch) s.lastSeen = Date.now();
  return { sid, s, user };
}
function purgeUserSessions(userId, exceptSid) {
  for (const [sid, s] of sessions) {
    if (s.userId !== userId || sid === exceptSid) continue;
    sessions.delete(sid);
    try {
      const ctrl = activeKvm.get(sid);
      if (ctrl && ctrl.active) ctrl.close('账户信息已变更，请重新登录。');
    } catch {}
  }
}
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    if (now - s.createdAt > PANEL_SESSION_TTL_MS || now - s.lastSeen > PANEL_SESSION_TTL_MS) sessions.delete(sid);
  }
}, 10 * 60 * 1000).unref();

function encryptToken(key, obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64url');
}
function decryptToken(key, token) {
  try {
    const buf = Buffer.from(String(token || ''), 'base64url');
    if (buf.length < 29) return null;
    const iv = buf.subarray(0, 12), tag = buf.subarray(12, 28), ct = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    return JSON.parse(json);
  } catch { return null; }
}
function encryptPanelRemember(user) {
  return encryptToken(PANEL_REMEMBER_KEY, { uid: user.id, tv: user.tokenVersion || 1, exp: Date.now() + PANEL_REMEMBER_TTL_MS });
}
function decryptPanelRemember(token) {
  const o = decryptToken(PANEL_REMEMBER_KEY, token);
  if (!o || !o.uid || !o.exp || Date.now() > o.exp) return null;
  return o;
}
function encryptAmtRemember(conn) {
  return encryptToken(AMT_REMEMBER_KEY, {
    h: conn.host, p: conn.port, t: conn.tls, u: conn.username, w: conn.password, exp: Date.now() + AMT_REMEMBER_TTL_MS,
  });
}
function decryptAmtRemember(token) {
  const o = decryptToken(AMT_REMEMBER_KEY, token);
  if (!o || !o.h || !o.u || typeof o.w !== 'string' || !o.p || !o.exp || Date.now() > o.exp) return null;
  return o;
}
function rememberLogin(req) {
  const token = parseCookies(req)[PANEL_REMEMBER_COOKIE];
  if (!token) return null;
  const rem = decryptPanelRemember(token);
  if (!rem) return { bad: true };
  const user = findUserById(rem.uid);
  if (!user || user.enabled === false || Number(user.tokenVersion || 1) !== Number(rem.tv)) return { bad: true };
  const { sid, s } = createPanelSession(user);
  return { sid, s, user, token: encryptPanelRemember(user) };
}

// ---------- 错误验证：算术验证码 / 错误次数 / 账户锁定 ----------
const captchas = new Map(); // id -> { answer, exp }
function issueCaptcha() {
  const now = Date.now();
  for (const [k, v] of captchas) if (v.exp < now) captchas.delete(k);
  const a = 1 + Math.floor(Math.random() * 9);
  const b = 1 + Math.floor(Math.random() * 9);
  const op = Math.random() < 0.5 ? '+' : '×';
  const answer = op === '+' ? a + b : a * b;
  const id = crypto.randomBytes(12).toString('hex');
  captchas.set(id, { answer: String(answer), exp: now + 5 * 60 * 1000 });
  return { captchaId: id, question: `请计算：${a} ${op} ${b} = ?` };
}
function verifyCaptcha(id, answer) {
  if (!id) return false;
  const key = String(id);
  const c = captchas.get(key);
  if (!c || Date.now() > c.exp) { captchas.delete(key); return false; }
  captchas.delete(key);
  return String(answer == null ? '' : answer).trim() === c.answer;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of captchas) if (v.exp < now) captchas.delete(k);
}, 5 * 60 * 1000).unref();

const ipFailures = new Map(); // ip -> { count, updatedAt }
function getIpFailureCount(ip) {
  const e = ipFailures.get(ip);
  return e ? e.count : 0;
}
function bumpIpFailure(ip) {
  if (!ip) return;
  const now = Date.now();
  const e = ipFailures.get(ip);
  if (!e || now - e.updatedAt > 24 * 60 * 60 * 1000) ipFailures.set(ip, { count: 1, updatedAt: now });
  else { e.count += 1; e.updatedAt = now; }
}
function clearIpFailure(ip) { ipFailures.delete(ip); }
setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of ipFailures) if (now - e.updatedAt > 24 * 60 * 60 * 1000) ipFailures.delete(ip);
}, 60 * 60 * 1000).unref();

function formatDuration(sec) {
  sec = Math.max(1, Math.ceil(sec));
  if (sec < 60) return sec + ' 秒';
  return Math.ceil(sec / 60) + ' 分钟';
}

// 博锐主机连接失败限速（按来源 IP 计数，避免反复试错导致 AMT 账户被锁）
const amtLoginFailures = new Map(); // ip -> { count, resetAt }
function checkAmtThrottle(ip) {
  const e = amtLoginFailures.get(ip);
  if (e && Date.now() < e.resetAt && e.count >= 8) throw new Error('连接尝试过于频繁，请稍后再试。');
}
function noteAmtResult(ip, ok) {
  if (ok) { amtLoginFailures.delete(ip); return; }
  const now = Date.now();
  const e = amtLoginFailures.get(ip);
  if (!e || now >= e.resetAt) amtLoginFailures.set(ip, { count: 1, resetAt: now + 5 * 60 * 1000 });
  else e.count += 1;
}

// ---------- WS-Management 代理 ----------

/**
 * AMT 固件（实测 16.x）在 /wsman 上提供 HTTP Digest 认证：
 * 未携带凭证或凭证不对时返回 401 + WWW-Authenticate: Digest realm="Digest:..."。
 * 这里按 RFC 2617 计算 Digest 响应头，并在进程内缓存 nonce 以便复用。
 */
const digestCache = new Map(); // key: host:port:tls:user -> { chal, nc }
// 与 AMT 复用 TLS 连接，避免每条 WS-Management 请求都重新握手导致页面读取缓慢
const wsmanHttpAgent = new http.Agent({ keepAlive: true, keepAliveMsecs: 15000, maxSockets: 4 });
const wsmanHttpsAgent = new https.Agent({ keepAlive: true, keepAliveMsecs: 15000, maxSockets: 4, rejectUnauthorized: false });

function hashHex(str, alg) {
  return crypto.createHash(alg).update(str).digest('hex');
}

function parseDigestChallenge(header) {
  const out = {};
  const re = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,]*))/g;
  let m;
  while ((m = re.exec(header))) {
    out[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3].trim();
  }
  return out;
}

function buildDigestHeader(chal, { username, password, method, uri, nc }) {
  const algorithm = (chal.algorithm || 'MD5').toUpperCase();
  const alg = algorithm.includes('SHA-256') ? 'sha256' : 'md5';
  const realm = chal.realm || '';
  const nonce = chal.nonce || '';
  const qops = String(chal.qop || '').split(',').map((s) => s.trim()).filter(Boolean);
  const qop = qops.includes('auth') ? 'auth' : (qops[0] || '');
  const cnonce = crypto.randomBytes(8).toString('hex');
  const ncHex = nc.toString(16).padStart(8, '0');
  const ha1 = hashHex(`${username}:${realm}:${password}`, alg);
  const ha2 = hashHex(`${method}:${uri}`, alg);
  const response = qop
    ? hashHex(`${ha1}:${nonce}:${ncHex}:${cnonce}:${qop}:${ha2}`, alg)
    : hashHex(`${ha1}:${nonce}:${ha2}`, alg);
  let h = `Digest username="${username}", realm="${realm}", nonce="${nonce}", uri="${uri}", response="${response}"`;
  if (qop) h += `, qop=${qop}, nc=${ncHex}, cnonce="${cnonce}"`;
  if (chal.opaque) h += `, opaque="${chal.opaque}"`;
  if (chal.algorithm) h += `, algorithm=${chal.algorithm}`;
  return h;
}

function rawWsmanRequest(reqOpts, payload) {
  return new Promise((resolve, reject) => {
    const lib = reqOpts.protocol === 'https:' ? https : http;
    const upstream = lib.request(reqOpts, (upstreamRes) => {
      const chunks = [];
      upstreamRes.on('data', (c) => chunks.push(c));
      upstreamRes.on('end', () => {
        resolve({
          httpStatus: upstreamRes.statusCode,
          server: upstreamRes.headers.server || '',
          headers: upstreamRes.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    upstream.on('error', (err) => {
      const detail = err.code ? `${err.code}: ${err.message}` : err.message;
      reject(new Error(`连接 AMT 失败 — ${detail}`));
    });
    upstream.setTimeout(REQUEST_TIMEOUT_MS, () => upstream.destroy(new Error('请求超时')));
    upstream.write(payload);
    upstream.end();
  });
}

/**
 * 把一条标准 WSMAN/SOAP 报文转发到 AMT 设备。
 * 入参：host, port, tls, username, password, envelope(完整 SOAP XML)
 * 返回：{ status, httpStatus, server, headers, body(原始 XML), elapsedMs }
 */
async function forwardWsman({ host, port, tls, username, password, envelope }) {
  if (!host) throw new Error('缺少主机地址');
  if (!envelope || typeof envelope !== 'string') throw new Error('缺少 SOAP envelope');

  const useTls = Boolean(tls);
  const targetPort = Number(port) || (useTls ? 16993 : 16992);
  const user = username || 'admin';
  const pass = password || '';
  const uri = '/wsman';
  const payload = Buffer.from(envelope, 'utf8');
  const start = Date.now();
  const cacheKey = `${host}:${targetPort}:${useTls ? 'tls' : 'http'}:${user}`;

  const makeOpts = (authHeader) => ({
    protocol: useTls ? 'https:' : 'http:',
    host,
    port: targetPort,
    path: uri,
    method: 'POST',
    headers: Object.assign({
      'Content-Type': 'application/soap+xml;charset=UTF-8',
      'Content-Length': payload.length,
      'Host': `${host}:${targetPort}`,
      'User-Agent': 'vpro-web-panel/2.0 (MeshCommander-compatible)',
      'Connection': 'keep-alive',
    }, authHeader ? { 'Authorization': authHeader } : {}),
    agent: useTls ? wsmanHttpsAgent : wsmanHttpAgent,
    rejectUnauthorized: false, // AMT 出厂多为自签证书，与 MeshCommander 一样先放行
    timeout: REQUEST_TIMEOUT_MS,
  });

  // 1) 有缓存的 Digest challenge 就先直接带 Digest；否则先无凭证请求拿挑战
  let entry = digestCache.get(cacheKey);
  let res;
  if (entry) {
    entry.nc += 1;
    res = await rawWsmanRequest(makeOpts(buildDigestHeader(entry.chal, {
      username: user, password: pass, method: 'POST', uri, nc: entry.nc,
    })), payload);
  } else {
    res = await rawWsmanRequest(makeOpts(null), payload);
  }

  // 2) 收到 401 时按挑战重试一次
  if (res.httpStatus === 401) {
    const www = String(res.headers['www-authenticate'] || '');
    if (/^digest/i.test(www.trim())) {
      const chal = parseDigestChallenge(www.replace(/^digest\s+/i, ''));
      entry = { chal, nc: 1 };
      digestCache.set(cacheKey, entry);
      res = await rawWsmanRequest(makeOpts(buildDigestHeader(chal, {
        username: user, password: pass, method: 'POST', uri, nc: 1,
      })), payload);
      if (res.httpStatus === 401) digestCache.delete(cacheKey); // 凭证错误，清掉缓存
    } else if (/^basic/i.test(www.trim())) {
      const basic = Buffer.from(`${user}:${pass}`).toString('base64');
      res = await rawWsmanRequest(makeOpts(`Basic ${basic}`), payload);
    }
  }

  return Object.assign({ status: 'ok', elapsedMs: Date.now() - start }, res);
}

function buildProbeEnvelope() {
  const NS = {
    soap: 'http://www.w3.org/2003/05/soap-envelope',
    addr: 'http://schemas.xmlsoap.org/ws/2004/08/addressing',
    wsman: 'http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd',
    transfer: 'http://schemas.xmlsoap.org/ws/2004/09/transfer',
    enumB: 'http://schemas.xmlsoap.org/ws/2004/09/enumeration',
  };
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="${NS.soap}" xmlns:a="${NS.addr}" xmlns:w="${NS.wsman}" xmlns:n="${NS.enumB}">
  <s:Header>
    <a:Action>${NS.transfer}/Get</a:Action>
    <a:To>/wsman</a:To>
    <w:ResourceURI>http://intel.com/wbem/wscim/1/amt-schema/1/AMT_GeneralSettings</w:ResourceURI>
    <a:MessageID>uuid:${crypto.randomUUID()}</a:MessageID>
    <a:ReplyTo><a:Address>${NS.addr}/role/anonymous</a:Address></a:ReplyTo>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body></s:Body>
</s:Envelope>`;
}

function sanitizeConnInput(body) {
  const host = String(body.host || '').trim();
  if (!host) throw new Error('请填写主机地址');
  if (!/^[A-Za-z0-9._-]+$/.test(host)) throw new Error('主机地址格式不正确，请填写 IP 或主机名');
  const tls = body.tls !== false && body.tls !== 'false' && body.tls !== 0 && body.tls !== '0';
  let port = Number(body.port);
  if (!port) port = tls ? 16993 : 16992;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('端口号无效');
  const username = String(body.username || 'admin').trim() || 'admin';
  if (/[\r\n]/.test(username)) throw new Error('用户名格式不正确');
  const password = String(body.password == null ? '' : body.password);
  if (password.length > 256) throw new Error('密码过长');
  return { host, port, tls, username, password };
}

/**
 * 用与 MeshCommander 相同的方式校验账号密码：
 * 对 AMT 发起 TLS(或明文) 连接，WS-Management Get AMT_GeneralSettings，HTTP Digest 认证。
 */
async function verifyCredentials({ host, port, tls, username, password }) {
  if (!password) throw new Error('请输入密码');
  let res;
  try {
    res = await forwardWsman({ host, port, tls, username, password, envelope: buildProbeEnvelope() });
  } catch (e) {
    const msg = String(e.message || e);
    if (/ECONNREFUSED/.test(msg)) throw new Error(`无法连接 ${host}:${port}（连接被拒绝）：请确认端口正确且已在固件中启用对应管理接口。`);
    if (/EHOSTUNREACH|ENETUNREACH/.test(msg)) throw new Error(`无法到达 ${host}，请检查网络连通性。`);
    if (/超时/.test(msg)) throw new Error(`连接 ${host}:${port} 超时，请检查主机地址与防火墙。`);
    if (/CERT|SSL|TLS/i.test(msg)) throw new Error(`TLS 握手失败：${msg}`);
    throw new Error(msg);
  }
  if (res.httpStatus === 401) {
    const err = new Error('认证失败：用户名或密码错误，或账户已被临时锁定（HTTP 401）。');
    err.code = 'AUTH';
    throw err;
  }
  if (res.httpStatus === 403) {
    throw new Error('远端主机拒绝访问（HTTP 403）。');
  }
  if (res.httpStatus >= 400) {
    throw new Error('远端主机返回错误（HTTP ' + res.httpStatus + '）。');
  }
  const body = res.body || '';
  if (/<\w*:?Fault[\s>]/.test(body)) {
    const m = /<[^>]*(?:Text|faultstring)[^>]*>([\s\S]*?)<\/[^>]*(?:Text|faultstring)>/.exec(body);
    throw new Error('远端管理接口返回错误：' + (m ? m[1].trim() : 'SOAP 错误'));
  }
  return { ok: true, httpStatus: res.httpStatus };
}

// ---------- 局域网探测 ----------

function parseCidr(cidr) {
  const m = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.exec(cidr.trim());
  if (!m) return null;
  const [ip, prefix] = cidr.trim().split('/');
  const p = Number(prefix);
  if (p < 8 || p > 30) return null;
  const parts = ip.split('.').map(Number);
  if (parts.some((x) => x < 0 || x > 255)) return null;
  const mask = ~((1 << (32 - p)) - 1) >>> 0;
  const base = (parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]) >>> 0;
  const network = (base & mask) >>> 0;
  const count = 1 << (32 - p);
  const list = [];
  for (let i = 1; i < count - 1; i++) {
    const addr = network + i;
    list.push(`${(addr >>> 24) & 255}.${(addr >>> 16) & 255}.${(addr >>> 8) & 255}.${addr & 255}`);
  }
  return list;
}

function probePort(ip, port, useTls, timeout) {
  return new Promise((resolve) => {
    let sock;
    let connected = false;
    let done = false;
    let buf = '';

    const finish = (open, server, certCn) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch {}
      resolve({ ip, port, tls: useTls, open, server: server || '', certCn: certCn || '' });
    };

    const onData = (c) => {
      buf += c.toString('latin1');
      const idx = buf.toLowerCase().indexOf('server:');
      if (idx >= 0) {
        const end = buf.indexOf('\r\n', idx);
        const line = (end >= 0 ? buf.slice(idx, end) : buf.slice(idx)).replace(/^server:\s*/i, '').trim();
        finish(true, line);
      } else if (buf.length > 1024) {
        finish(true, '');
      }
    };

    const sendProbe = () => {
      connected = true;
      try {
        sock.write(`GET / HTTP/1.0\r\nHost: ${ip}:${port}\r\nUser-Agent: vpro-web-panel/2.0\r\nConnection: close\r\n\r\n`);
      } catch { /* ignore */ }
    };

    if (useTls) {
      sock = tls.connect({
        host: ip, port, rejectUnauthorized: false,
        servername: net.isIP(ip) ? undefined : ip, timeout,
      });
      let certCn = '';
      sock.on('secureConnect', () => {
        try {
          const cert = sock.getPeerCertificate();
          certCn = (cert && cert.subject && cert.subject.CN) || '';
        } catch {}
        sendProbe();
      });
      sock.on('data', onData);
      sock.on('error', () => finish(false));
      sock.on('close', () => finish(connected, buf ? '' : '', certCn));
      sock.on('timeout', () => finish(connected, '', certCn));
    } else {
      sock = net.connect({ host: ip, port });
      sock.on('connect', sendProbe);
      sock.on('data', onData);
      sock.on('error', () => finish(false));
      sock.on('close', () => finish(connected));
      sock.setTimeout(timeout, () => finish(connected));
    }
  });
}

async function scanCidr(cidr, timeoutMs) {
  const ips = parseCidr(cidr);
  if (!ips) throw new Error('网段格式无效，示例：192.168.2.0/24');
  const queue = ips.slice();
  const results = [];
  const concurrency = 24;
  async function worker() {
    while (queue.length) {
      const ip = queue.shift();
      const [a, b] = await Promise.all([
        probePort(ip, 16992, false, timeoutMs),
        probePort(ip, 16993, true, timeoutMs),
      ]);
      const hint = /intel|amt|management/i;
      if (a.open && hint.test(a.server)) results.push(a);
      if (b.open) {
        const verified = hint.test(b.server) || /intel|amt|management/i.test(b.certCn);
        results.push({ ...b, verified });
      }
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  results.sort((x, y) => x.ip.localeCompare(y.ip, undefined, { numeric: true }) || x.port - y.port);
  return results;
}

// ---------- 静态文件与页面访问控制 ----------

function redirect(res, location, cookies) {
  const headers = { Location: location, 'Cache-Control': 'no-store' };
  if (cookies && cookies.length) headers['Set-Cookie'] = cookies;
  res.writeHead(302, headers);
  res.end();
}

function serveStatic(req, res) {
  let urlPath;
  try { urlPath = decodeURIComponent(req.url.split('?')[0]); } catch { urlPath = '/'; }

  if (urlPath === '/') {
    const sess = getPanelSession(req, false);
    if (sess) return redirect(res, '/index.html');
    const rem = rememberLogin(req);
    if (rem && rem.sid) {
      return redirect(res, '/index.html', [panelSessionCookie(req, rem.sid), panelRememberCookie(req, rem.token)]);
    }
    return redirect(res, '/login.html', rem && rem.bad ? [clearCookie(req, PANEL_REMEMBER_COOKIE)] : null);
  }

  if (urlPath === '/login.html') {
    const sess = getPanelSession(req, false);
    if (sess) return redirect(res, '/index.html');
    const rem = rememberLogin(req);
    if (rem && rem.sid) {
      return redirect(res, '/index.html', [panelSessionCookie(req, rem.sid), panelRememberCookie(req, rem.token)]);
    }
    if (rem && rem.bad) return redirect(res, '/login.html', [clearCookie(req, PANEL_REMEMBER_COOKIE)]);
  }

  if (urlPath === '/index.html') {
    const sess = getPanelSession(req, false);
    if (!sess) {
      const rem = rememberLogin(req);
      if (rem && rem.sid) {
        return redirect(res, '/index.html', [panelSessionCookie(req, rem.sid), panelRememberCookie(req, rem.token)]);
      }
      return redirect(res, '/login.html', rem && rem.bad ? [clearCookie(req, PANEL_REMEMBER_COOKIE)] : null);
    }
  }

  const filePath = path.resolve(WEB_DIR, '.' + path.normalize('/' + urlPath));
  if (filePath !== WEB_DIR && !filePath.startsWith(WEB_DIR + path.sep)) {
    res.writeHead(403);
    return res.end('禁止访问');
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 页面不存在');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.html' ? 'no-store' : 'no-cache',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
  });
}

// ---------- 面板登录 / 会话辅助 ----------

function requirePanel(req, res, adminOnly = false) {
  const sess = getPanelSession(req);
  if (!sess) {
    sendJson(res, 401, { status: 'error', error: '未登录或会话已过期，请重新登录。', code: 'NO_SESSION' });
    return null;
  }
  if (adminOnly && sess.user.role !== 'admin') {
    sendJson(res, 403, { status: 'error', error: '仅管理员可执行此操作。', code: 'FORBIDDEN' });
    return null;
  }
  return sess;
}

async function handleAuthLogin(req, res) {
  let body;
  try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  if (!username || !password) return sendJson(res, 400, { status: 'error', error: '请输入用户名和密码。' });
  if (username.length > 64 || password.length > 256) return sendJson(res, 400, { status: 'error', error: '用户名或密码过长。' });

  const info = getClientInfo(req);
  const ua = String(req.headers['user-agent'] || '').slice(0, 300);
  const settings = authStore.settings;
  const user = findUserByUsername(username);
  const now = Date.now();
  const logName = user ? user.username : username.slice(0, 64);
  const log = (success, reason) => appendLoginLog({
    username: logName, ip: info.ip, directIp: info.directIp, proxied: info.proxied, success, reason, userAgent: ua,
  });

  if (user && user.lockUntil && user.lockUntil <= now) {
    user.lockUntil = 0; user.failedCount = 0; user.updatedAt = nowIso();
    saveAuthStore();
  }
  if (settings.errorVerifyEnabled && user && user.lockUntil > now) {
    const sec = Math.ceil((user.lockUntil - now) / 1000);
    log(false, '账户锁定中');
    return sendJson(res, 423, {
      status: 'error', error: `账户已临时锁定，请在 ${formatDuration(sec)} 后重试。`, locked: true, retryAfterSec: sec,
    });
  }

  const ipFails = getIpFailureCount(info.ip);
  const needCaptcha = settings.errorVerifyEnabled && (
    user ? ((user.failedCount || 0) >= settings.captchaAfter || ipFails >= settings.captchaAfter)
         : (ipFails >= settings.captchaAfter)
  );
  if (needCaptcha) {
    if (!verifyCaptcha(body.captchaId, body.captchaAnswer)) {
      if (user) {
        user.failedCount = (user.failedCount || 0) + 1;
        user.lastFailAt = nowIso(); user.lastFailIp = info.ip; user.updatedAt = nowIso();
      }
      bumpIpFailure(info.ip);
      let locked = false;
      let sec = 0;
      if (settings.errorVerifyEnabled && user && user.failedCount >= settings.maxFailures) {
        user.lockUntil = now + settings.lockMinutes * 60 * 1000;
        sec = settings.lockMinutes * 60;
        locked = true;
      }
      saveAuthStore();
      log(false, locked ? `验证码错误，触发账户锁定 ${settings.lockMinutes} 分钟` : '验证码错误');
      const payload = {
        status: 'error',
        error: locked ? `验证码错误，且错误次数过多，账户已锁定 ${settings.lockMinutes} 分钟。` : '验证码错误或已过期，请按新题目重新验证。',
        needCaptcha: true, ...issueCaptcha(),
      };
      if (locked) { payload.locked = true; payload.retryAfterSec = sec; }
      return sendJson(res, locked ? 423 : 400, payload);
    }
  }

  if (!user) {
    bumpIpFailure(info.ip);
    log(false, '用户名或密码错误');
    const payload = { status: 'error', error: '用户名或密码错误。' };
    if (settings.errorVerifyEnabled && getIpFailureCount(info.ip) >= settings.captchaAfter) {
      Object.assign(payload, { needCaptcha: true, ...issueCaptcha() });
    }
    return sendJson(res, 401, payload);
  }
  if (user.enabled === false) {
    log(false, '账户已停用');
    return sendJson(res, 403, { status: 'error', error: '账户已停用，请联系管理员。' });
  }

  if (!verifyPassword(password, user.passwordHash)) {
    user.failedCount = (user.failedCount || 0) + 1;
    user.lastFailAt = nowIso(); user.lastFailIp = info.ip; user.updatedAt = nowIso();
    bumpIpFailure(info.ip);
    let locked = false;
    if (settings.errorVerifyEnabled && user.failedCount >= settings.maxFailures) {
      user.lockUntil = now + settings.lockMinutes * 60 * 1000;
      locked = true;
    }
    saveAuthStore();
    log(false, locked ? `密码错误，触发账户锁定 ${settings.lockMinutes} 分钟` : '密码错误');
    if (locked) {
      return sendJson(res, 423, {
        status: 'error', error: `密码错误次数过多，账户已锁定 ${settings.lockMinutes} 分钟，请稍后重试。`,
        locked: true, retryAfterSec: settings.lockMinutes * 60,
      });
    }
    const payload = { status: 'error', error: '用户名或密码错误。' };
    if (settings.errorVerifyEnabled && (user.failedCount >= settings.captchaAfter || getIpFailureCount(info.ip) >= settings.captchaAfter)) {
      Object.assign(payload, { needCaptcha: true, ...issueCaptcha() });
    }
    return sendJson(res, 401, payload);
  }

  // 登录成功
  user.failedCount = 0;
  user.lockUntil = 0;
  user.lastLoginAt = nowIso();
  user.lastLoginIp = info.ip;
  user.lastLoginDirectIp = info.directIp;
  user.lastLoginUserAgent = ua;
  user.updatedAt = nowIso();
  saveAuthStore();
  clearIpFailure(info.ip);

  const remember = body.remember === true || body.remember === 'true' || body.remember === 1;
  const { sid } = createPanelSession(user);
  const cookies = [panelSessionCookie(req, sid)];
  if (remember) cookies.push(panelRememberCookie(req, encryptPanelRemember(user)));
  else cookies.push(clearCookie(req, PANEL_REMEMBER_COOKIE));
  log(true, '登录成功');
  return sendJson(res, 200, {
    status: 'ok', authenticated: true, user: publicUser(user), remember,
  }, { 'Set-Cookie': cookies });
}

// ---------- 路由 ----------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const clientInfo = getClientInfo(req);
  const clientIp = clientInfo.ip;

  try {
    // 健康检查（无需登录）
    if (url.pathname === '/api/health') {
      return sendJson(res, 200, { status: 'ok', node: process.version, time: new Date().toISOString() });
    }

    // 面板登录：本地账户验证（与博锐 AMT 账户完全独立）
    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      return await handleAuthLogin(req, res);
    }

    // 获取错误验证码
    if (url.pathname === '/api/auth/captcha' && (req.method === 'POST' || req.method === 'GET')) {
      return sendJson(res, 200, { status: 'ok', ...issueCaptcha() });
    }

    // 面板会话检查（轻量，不触发博锐主机自动连接；登录页使用）
    if (url.pathname === '/api/auth/session' && req.method === 'GET') {
      let sess = getPanelSession(req);
      let auto = false;
      const cookies = [];
      if (!sess) {
        const rem = rememberLogin(req);
        if (rem && rem.sid) {
          sess = { sid: rem.sid, s: rem.s, user: rem.user };
          auto = true;
          cookies.push(panelSessionCookie(req, rem.sid), panelRememberCookie(req, rem.token));
        } else {
          if (rem && rem.bad) cookies.push(clearCookie(req, PANEL_REMEMBER_COOKIE));
          return sendJson(res, 401, { status: 'error', authenticated: false }, cookies.length ? { 'Set-Cookie': cookies } : undefined);
        }
      }
      return sendJson(res, 200, {
        status: 'ok', authenticated: true, auto, user: publicUser(sess.user),
      }, cookies.length ? { 'Set-Cookie': cookies } : undefined);
    }

    // 面板退出登录（同时清除博锐主机连接与记住登录）
    if ((url.pathname === '/api/auth/logout' || url.pathname === '/api/logout') && req.method === 'POST') {
      const sess = getPanelSession(req, false);
      if (sess) {
        sessions.delete(sess.sid);
        try {
          const ctrl = activeKvm.get(sess.sid);
          if (ctrl && ctrl.active) ctrl.close('已退出登录。');
        } catch {}
      }
      return sendJson(res, 200, { status: 'ok' }, {
        'Set-Cookie': [
          clearCookie(req, PANEL_SESSION_COOKIE), clearCookie(req, PANEL_REMEMBER_COOKIE),
          clearCookie(req, AMT_REMEMBER_COOKIE), clearCookie(req, 'vpro_sid'), clearCookie(req, 'vpro_remember'),
        ],
      });
    }

    // 当前用户修改自己的密码
    if (url.pathname === '/api/auth/password' && req.method === 'POST') {
      const sess = requirePanel(req, res);
      if (!sess) return;
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      const oldPassword = String(body.oldPassword || '');
      const newPassword = String(body.newPassword || '');
      if (!verifyPassword(oldPassword, sess.user.passwordHash)) return sendJson(res, 400, { status: 'error', error: '当前密码不正确。' });
      if (newPassword.length < 8 || newPassword.length > 128) return sendJson(res, 400, { status: 'error', error: '新密码长度需为 8–128 位。' });
      if (newPassword === oldPassword) return sendJson(res, 400, { status: 'error', error: '新密码不能与当前密码相同。' });
      sess.user.passwordHash = hashPassword(newPassword);
      sess.user.tokenVersion = (sess.user.tokenVersion || 1) + 1;
      sess.user.mustChangePassword = false;
      sess.user.failedCount = 0;
      sess.user.lockUntil = 0;
      sess.user.updatedAt = nowIso();
      saveAuthStore();
      purgeUserSessions(sess.user.id, sess.sid);
      return sendJson(res, 200, { status: 'ok' }, { 'Set-Cookie': [clearCookie(req, PANEL_REMEMBER_COOKIE)] });
    }

    // 登录管理：面板账户列表 / 新增
    if (url.pathname === '/api/auth/users' && req.method === 'GET') {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      return sendJson(res, 200, {
        status: 'ok', currentUserId: sess.user.id,
        users: authStore.users.map(u => publicUser(u, true)),
      });
    }
    if (url.pathname === '/api/auth/users' && req.method === 'POST') {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      const uname = String(body.username || '').trim();
      if (!/^[A-Za-z0-9_.-]{3,32}$/.test(uname)) {
        return sendJson(res, 400, { status: 'error', error: '用户名需为 3–32 位字母、数字、点、下划线或短横线。' });
      }
      if (findUserByUsername(uname)) return sendJson(res, 409, { status: 'error', error: '用户名已存在。' });
      const pwd = String(body.password || '');
      if (pwd.length < 8 || pwd.length > 128) return sendJson(res, 400, { status: 'error', error: '密码长度需为 8–128 位。' });
      const role = body.role === 'admin' ? 'admin' : 'viewer';
      const enabled = !(body.enabled === false || body.enabled === 'false' || body.enabled === 0);
      const displayName = String(body.displayName || '').trim().slice(0, 40) || uname;
      const now = nowIso();
      const user = normalizeStoredUser({
        id: newId(), username: uname, displayName, role, enabled,
        passwordHash: hashPassword(pwd), tokenVersion: 1, mustChangePassword: false,
        createdAt: now, updatedAt: now,
      });
      authStore.users.push(user);
      saveAuthStore();
      return sendJson(res, 200, { status: 'ok', user: publicUser(user, true) });
    }

    // 登录管理：修改账户 / 重置密码 / 删除账户
    const userApiMatch = url.pathname.match(/^\/api\/auth\/users\/([^/]+)$/);
    if (userApiMatch && (req.method === 'PUT' || req.method === 'DELETE')) {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      const id = decodeURIComponent(userApiMatch[1]);
      const user = findUserById(id);
      if (!user) return sendJson(res, 404, { status: 'error', error: '账户不存在。' });
      const isSelf = sess.user.id === user.id;

      if (req.method === 'DELETE') {
        if (isSelf) return sendJson(res, 400, { status: 'error', error: '不能删除当前登录账户。' });
        if (user.role === 'admin' && user.enabled !== false && countEnabledAdmins(user.id) === 0) {
          return sendJson(res, 400, { status: 'error', error: '至少需要保留一个启用中的管理员账户。' });
        }
        authStore.users = authStore.users.filter(u => u.id !== id);
        saveAuthStore();
        purgeUserSessions(id, null);
        return sendJson(res, 200, { status: 'ok' });
      }

      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      const newEnabled = body.enabled === undefined ? user.enabled !== false
        : !(body.enabled === false || body.enabled === 'false' || body.enabled === 0);
      const newRole = body.role === undefined ? user.role : (body.role === 'admin' ? 'admin' : 'viewer');
      if (isSelf && !newEnabled) return sendJson(res, 400, { status: 'error', error: '不能停用当前登录账户。' });
      const wasEnabledAdmin = user.role === 'admin' && user.enabled !== false;
      if (wasEnabledAdmin && (newRole !== 'admin' || !newEnabled) && countEnabledAdmins(user.id) === 0) {
        return sendJson(res, 400, { status: 'error', error: '至少需要保留一个启用中的管理员账户。' });
      }
      const pwd = body.password === undefined ? '' : String(body.password || '');
      if (pwd && (pwd.length < 8 || pwd.length > 128)) return sendJson(res, 400, { status: 'error', error: '密码长度需为 8–128 位。' });
      if (body.displayName !== undefined) user.displayName = String(body.displayName || '').trim().slice(0, 40) || user.username;
      user.role = newRole;
      user.enabled = newEnabled;
      let changedPassword = false;
      if (pwd) {
        user.passwordHash = hashPassword(pwd);
        user.tokenVersion = (user.tokenVersion || 1) + 1;
        user.mustChangePassword = false;
        user.failedCount = 0;
        user.lockUntil = 0;
        changedPassword = true;
      }
      if (!newEnabled) { user.tokenVersion = (user.tokenVersion || 1) + 1; }
      user.updatedAt = nowIso();
      saveAuthStore();
      if (changedPassword || !newEnabled) purgeUserSessions(user.id, isSelf ? sess.sid : null);
      const cookies = [];
      if (isSelf && changedPassword) cookies.push(clearCookie(req, PANEL_REMEMBER_COOKIE));
      return sendJson(res, 200, { status: 'ok', user: publicUser(user, true) }, cookies.length ? { 'Set-Cookie': cookies } : undefined);
    }

    // 登录管理：错误验证设置
    if (url.pathname === '/api/auth/settings' && req.method === 'GET') {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      return sendJson(res, 200, { status: 'ok', settings: authStore.settings, defaults: DEFAULT_SETTINGS });
    }
    if (url.pathname === '/api/auth/settings' && req.method === 'PUT') {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      const cur = authStore.settings;
      const errorVerifyEnabled = body.errorVerifyEnabled === undefined
        ? cur.errorVerifyEnabled
        : Boolean(body.errorVerifyEnabled === true || body.errorVerifyEnabled === 'true' || body.errorVerifyEnabled === 1);
      const captchaAfter = parseInt(body.captchaAfter, 10);
      const maxFailures = parseInt(body.maxFailures, 10);
      const lockMinutes = parseInt(body.lockMinutes, 10);
      if (!Number.isFinite(captchaAfter) || captchaAfter < 1 || captchaAfter > 20) return sendJson(res, 400, { status: 'error', error: '验证码触发次数需为 1–20。' });
      if (!Number.isFinite(maxFailures) || maxFailures < 2 || maxFailures > 100) return sendJson(res, 400, { status: 'error', error: '最大错误次数需为 2–100。' });
      if (!Number.isFinite(lockMinutes) || lockMinutes < 1 || lockMinutes > 1440) return sendJson(res, 400, { status: 'error', error: '锁定时长需为 1–1440 分钟。' });
      authStore.settings = normalizeSettings({ errorVerifyEnabled, captchaAfter, maxFailures, lockMinutes });
      saveAuthStore();
      return sendJson(res, 200, { status: 'ok', settings: authStore.settings });
    }

    // 登录管理：登录记录（含来源 IP）
    if (url.pathname === '/api/auth/logs' && req.method === 'GET') {
      const sess = requirePanel(req, res, true);
      if (!sess) return;
      const limit = clampInt(url.searchParams.get('limit') || 200, 1, 500, 200);
      return sendJson(res, 200, {
        status: 'ok', total: loginAudit.length, limit, logs: loginAudit.slice(0, limit),
      });
    }

    // 控制台会话检查：面板会话 + 可选的博锐主机连接（支持记住的 AMT 凭据自动连接）
    if (url.pathname === '/api/session' && req.method === 'GET') {
      let sess = getPanelSession(req);
      let auto = false;
      const cookies = [];
      if (!sess) {
        const rem = rememberLogin(req);
        if (rem && rem.sid) {
          sess = { sid: rem.sid, s: rem.s, user: rem.user };
          auto = true;
          cookies.push(panelSessionCookie(req, rem.sid), panelRememberCookie(req, rem.token));
        } else {
          if (rem && rem.bad) cookies.push(clearCookie(req, PANEL_REMEMBER_COOKIE));
          return sendJson(res, 401, { status: 'error', authenticated: false }, cookies.length ? { 'Set-Cookie': cookies } : undefined);
        }
      }

      let autoError = '';
      if (!sess.s.conn) {
        const amtToken = parseCookies(req)[AMT_REMEMBER_COOKIE];
        if (amtToken) {
          const remAmt = decryptAmtRemember(amtToken);
          if (remAmt) {
            const conn = { host: remAmt.h, port: remAmt.p, tls: Boolean(remAmt.t), username: remAmt.u, password: remAmt.w };
            try {
              await verifyCredentials(conn);
              sess.s.conn = { ...conn, name: conn.host };
              cookies.push(amtRememberCookie(req, encryptAmtRemember(conn)));
            } catch (e) {
              if (e && e.code === 'AUTH') {
                cookies.push(clearCookie(req, AMT_REMEMBER_COOKIE));
                autoError = '已保存的博锐主机登录信息已失效，请重新填写主机密码连接。';
              } else {
                autoError = '已记住的博锐主机暂时不可达：' + (e && e.message ? e.message : '网络错误');
              }
            }
          } else {
            cookies.push(clearCookie(req, AMT_REMEMBER_COOKIE));
          }
        }
      }

      return sendJson(res, 200, {
        status: 'ok', authenticated: true, auto,
        user: publicUser(sess.user),
        conn: sess.s.conn ? publicConn(sess.s.conn) : null,
        autoError,
      }, cookies.length ? { 'Set-Cookie': cookies } : undefined);
    }

    // 控制台内连接博锐主机：TLS + HTTP Digest 验证 AMT 凭证
    if (url.pathname === '/api/vpro/connect' && req.method === 'POST') {
      const sess = requirePanel(req, res);
      if (!sess) return;
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      let conn;
      try {
        checkAmtThrottle(clientIp);
        conn = sanitizeConnInput(body);
      } catch (e) {
        return sendJson(res, 400, { status: 'error', error: e.message });
      }
      try {
        await verifyCredentials(conn);
      } catch (e) {
        noteAmtResult(clientIp, false);
        return sendJson(res, 401, { status: 'error', error: e.message });
      }
      noteAmtResult(clientIp, true);
      const old = activeKvm.get(sess.sid);
      if (old && old.active) { try { old.close('已切换博锐主机连接。'); } catch {} }
      sess.s.conn = {
        host: conn.host, port: conn.port, tls: conn.tls,
        user: conn.username, pass: conn.password, name: conn.host,
      };
      const remember = body.remember === true || body.remember === 'true' || body.remember === 1;
      const cookies = [];
      if (remember) cookies.push(amtRememberCookie(req, encryptAmtRemember(conn)));
      else cookies.push(clearCookie(req, AMT_REMEMBER_COOKIE));
      return sendJson(res, 200, {
        status: 'ok', conn: publicConn(sess.s.conn), remember,
      }, { 'Set-Cookie': cookies });
    }

    // 断开博锐主机（保留面板登录状态）
    if (url.pathname === '/api/vpro/disconnect' && req.method === 'POST') {
      const sess = requirePanel(req, res);
      if (!sess) return;
      const old = activeKvm.get(sess.sid);
      if (old && old.active) { try { old.close('已断开博锐主机连接。'); } catch {} }
      sess.s.conn = null;
      return sendJson(res, 200, { status: 'ok' }, { 'Set-Cookie': [clearCookie(req, AMT_REMEMBER_COOKIE)] });
    }

    // 设备扫描（需要先登录面板）
    if (url.pathname === '/api/scan' && req.method === 'GET') {
      const sess = requirePanel(req, res);
      if (!sess) return;
      const cidr = url.searchParams.get('cidr') || '192.168.2.0/24';
      const timeout = Math.max(100, Math.min(3000, Number(url.searchParams.get('timeout') || 700)));
      try {
        if (!parseCidr(cidr)) throw new Error('网段格式无效，示例：192.168.2.0/24');
        const found = await scanCidr(cidr, timeout);
        sendJson(res, 200, { status: 'ok', devices: found });
      } catch (e) {
        sendJson(res, 400, { status: 'error', error: e.message });
      }
      return;
    }

    // WSMAN 代理：必须已登录面板并连接博锐主机，强制使用服务端会话里的凭证与主机
    if (url.pathname === '/api/wsman' && req.method === 'POST') {
      const sess = requirePanel(req, res);
      if (!sess) return;
      const conn = sess.s.conn;
      if (!conn) {
        return sendJson(res, 401, { status: 'error', error: '尚未连接博锐主机，请先填写博锐主机地址与账户。', code: 'NO_VPRO_SESSION' });
      }
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      if (!body || typeof body.envelope !== 'string') return sendJson(res, 400, { status: 'error', error: '缺少 SOAP 报文' });
      try {
        const result = await forwardWsman({
          host: conn.host, port: conn.port, tls: conn.tls,
          username: conn.user, password: conn.pass,
          envelope: body.envelope,
        });
        sendJson(res, 200, result);
      } catch (e) {
        sendJson(res, 502, { status: 'error', error: e.message });
      }
      return;
    }

    if (url.pathname.startsWith('/api/')) {
      return sendJson(res, 404, { status: 'error', error: '接口不存在' });
    }

    serveStatic(req, res);
  } catch (e) {
    sendJson(res, 500, { status: 'error', error: e.message });
  }
});

// ---------- 远程桌面（KVM）WebSocket ----------

const activeKvm = new Map(); // sid -> kvm control

server.on('upgrade', (req, socket, head) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { socket.destroy(); return; }
  if (url.pathname !== '/ws/kvm') {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const sess = getPanelSession(req);
  if (!sess) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n未登录或会话已过期');
    socket.destroy();
    return;
  }
  const conn = sess.s.conn;
  if (!conn) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n尚未连接博锐主机');
    socket.destroy();
    return;
  }
  // 同一会话只保留一个远程桌面连接：先关闭旧连接，避免占用 AMT 唯一的 KVM 通道
  const old = activeKvm.get(sess.sid);
  if (old && old.active) {
    try { old.close('已建立新的远程桌面连接，本次连接已被替换。'); } catch {}
  }
  const ctrl = handleKvmUpgrade(req, socket, head, {
    host: conn.host, port: conn.port, tls: conn.tls,
    username: conn.user, password: conn.pass,
  });
  if (ctrl) {
    activeKvm.set(sess.sid, ctrl);
    const iv = setInterval(() => {
      if (!ctrl.active) { clearInterval(iv); if (activeKvm.get(sess.sid) === ctrl) activeKvm.delete(sess.sid); }
    }, 2000);
    iv.unref();
  }
});

server.listen(PORT, HOST, () => {
  console.log(`英特尔博锐网页管理台已启动: http://localhost:${PORT}`);
  console.log(`静态目录: ${WEB_DIR}`);
  console.log(`面板登录: /login.html（本地账户独立管理）  控制台: /index.html`);
  console.log(`博锐主机连接: /api/vpro/connect（TLS + HTTP Digest）  管理代理: /api/wsman  远程桌面: /ws/kvm`);
});

// 避免未捕获异常导致进程退出
process.on('uncaughtException', (e) => console.error('[uncaughtException]', e.message));
process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e));

module.exports = { forwardWsman, scanCidr, parseCidr, probePort, server };