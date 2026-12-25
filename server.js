/**
 * 英特尔博锐网页管理台 —— 本地后端（零依赖，Node >= 18）
 *
 * 功能：
 *  1. 两页式界面：登录页（login.html）+ 系统主页（index.html），会话由 HttpOnly Cookie 维持；
 *  2. 登录验证与 MeshCommander 客户端一致：对 AMT 的 16993 端口发起 TLS 连接，
 *     走 /wsman HTTP Digest（WS-Management over SOAP）完成身份校验；
 *     勾选“记住密码”后，把凭证用 AES-256-GCM 加密写入 HttpOnly Cookie，由服务端校验并自动登录；
 *  3. 浏览器到 AMT 的 WS-Management 代理（/api/wsman），只接受已登录会话，凭证保存在服务端；
 *  4. 远程桌面（KVM）：/ws/kvm WebSocket 桥接到 AMT 重定向端口（TLS 16995 / 明文 16994），
 *     服务端完成 AMT 重定向私有协议的 Digest 认证后，把 RFB 流双向转发给浏览器；
 *  5. 局域网 vPro 设备扫描（16992 / 16993）。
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

const SESSION_COOKIE = 'vpro_sid';
const REMEMBER_COOKIE = 'vpro_remember';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;       // 会话 12 小时
const REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 记住密码 30 天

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
const REMEMBER_KEY = crypto.createHash('sha256').update(SECRET).update('vpro-remember-v1').digest();

const sessions = new Map(); // sid -> { host, port, tls, user, pass, name, createdAt, lastSeen }

function publicConn(s) {
  return { host: s.host, port: s.port, tls: s.tls, user: s.user, name: s.name || s.host };
}

function createSession(conn) {
  const sid = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const user = conn.user !== undefined ? conn.user : (conn.username !== undefined ? conn.username : 'admin');
  const pass = conn.pass !== undefined ? conn.pass : (conn.password !== undefined ? conn.password : '');
  sessions.set(sid, {
    host: conn.host, port: conn.port, tls: conn.tls,
    user: user, pass: pass, name: conn.name || conn.host,
    createdAt: now, lastSeen: now,
  });
  return sid;
}

function getSession(req, touch = true) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  if (Date.now() - s.createdAt > SESSION_TTL_MS || Date.now() - s.lastSeen > SESSION_TTL_MS) {
    sessions.delete(sid);
    return null;
  }
  if (touch) s.lastSeen = Date.now();
  return { sid, ...s };
}

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    if (now - s.createdAt > SESSION_TTL_MS || now - s.lastSeen > SESSION_TTL_MS) sessions.delete(sid);
  }
}, 10 * 60 * 1000).unref();

function encryptRemember(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', REMEMBER_KEY, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64url');
}

function decryptRemember(token) {
  try {
    const buf = Buffer.from(String(token), 'base64url');
    if (buf.length < 29) return null;
    const iv = buf.subarray(0, 12), tag = buf.subarray(12, 28), ct = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', REMEMBER_KEY, iv);
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const o = JSON.parse(json);
    if (!o || !o.exp || Date.now() > o.exp || !o.h || !o.u || typeof o.w !== 'string' || !o.p) return null;
    return o;
  } catch {
    return null;
  }
}

function sessionCookie(sid, maxAgeSec) {
  return `${SESSION_COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}`;
}
function rememberCookie(token, maxAgeSec) {
  return `${REMEMBER_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}`;
}
function clearCookie(name) {
  return `${name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

// 登录失败限速（按来源 IP 计数，避免反复试错导致 AMT 账户被锁）
const loginFailures = new Map(); // ip -> { count, resetAt }
function checkLoginThrottle(ip) {
  const e = loginFailures.get(ip);
  if (e && Date.now() < e.resetAt && e.count >= 8) {
    throw new Error('登录尝试过于频繁，请稍后再试。');
  }
}
function noteLoginResult(ip, ok) {
  if (ok) { loginFailures.delete(ip); return; }
  const now = Date.now();
  const e = loginFailures.get(ip);
  if (!e || now >= e.resetAt) loginFailures.set(ip, { count: 1, resetAt: now + 5 * 60 * 1000 });
  else e.count += 1;
}

// ---------- WS-Management 代理 ----------

/**
 * AMT 固件（实测 16.x）在 /wsman 上提供 HTTP Digest 认证：
 * 未携带凭证或凭证不对时返回 401 + WWW-Authenticate: Digest realm="Digest:..."。
 * 这里按 RFC 2617 计算 Digest 响应头，并在进程内缓存 nonce 以便复用。
 */
const digestCache = new Map(); // key: host:port:tls:user -> { chal, nc }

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
      'Connection': 'close',
    }, authHeader ? { 'Authorization': authHeader } : {}),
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

// ---------- 静态文件 ----------

function serveStatic(req, res) {
  let urlPath;
  try { urlPath = decodeURIComponent(req.url.split('?')[0]); } catch { urlPath = '/'; }
  if (urlPath === '/') urlPath = '/login.html';
  const filePath = path.join(WEB_DIR, path.normalize(urlPath));
  if (!filePath.startsWith(WEB_DIR)) {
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

// ---------- 路由 ----------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const clientIp = (req.socket && req.socket.remoteAddress) || 'unknown';

  try {
    // 健康检查（无需登录）
    if (url.pathname === '/api/health') {
      return sendJson(res, 200, { status: 'ok', node: process.version, time: new Date().toISOString() });
    }

    // 登录：TLS + HTTP Digest 验证 AMT 凭证
    if (url.pathname === '/api/login' && req.method === 'POST') {
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      let conn;
      try {
        checkLoginThrottle(clientIp);
        conn = sanitizeConnInput(body);
      } catch (e) {
        return sendJson(res, 400, { status: 'error', error: e.message });
      }
      try {
        await verifyCredentials(conn);
      } catch (e) {
        noteLoginResult(clientIp, false);
        return sendJson(res, 401, { status: 'error', error: e.message });
      }
      noteLoginResult(clientIp, true);
      const remember = body.remember === true || body.remember === 'true' || body.remember === 1;
      const sid = createSession(conn);
      const cookies = [sessionCookie(sid, Math.floor(SESSION_TTL_MS / 1000))];
      if (remember) {
        const token = encryptRemember({
          h: conn.host, p: conn.port, t: conn.tls, u: conn.username, w: conn.password,
          exp: Date.now() + REMEMBER_TTL_MS,
        });
        cookies.push(rememberCookie(token, Math.floor(REMEMBER_TTL_MS / 1000)));
      } else {
        cookies.push(clearCookie(REMEMBER_COOKIE));
      }
      return sendJson(res, 200, {
        status: 'ok',
        authenticated: true,
        conn: publicConn({ host: conn.host, port: conn.port, tls: conn.tls, user: conn.username, name: conn.host }),
        remember,
      }, { 'Set-Cookie': cookies });
    }

    // 会话检查：有效会话直接返回；否则尝试用“记住密码”加密 Cookie 自动登录
    if (url.pathname === '/api/session' && req.method === 'GET') {
      const sess = getSession(req);
      if (sess) {
        return sendJson(res, 200, { status: 'ok', authenticated: true, conn: publicConn(sess), auto: false });
      }
      const cookies = parseCookies(req);
      const token = cookies[REMEMBER_COOKIE];
      if (token) {
        const rem = decryptRemember(token);
        if (rem) {
          const conn = { host: rem.h, port: rem.p, tls: Boolean(rem.t), username: rem.u, password: rem.w };
          try {
            await verifyCredentials(conn);
            const sid = createSession({ ...conn, name: conn.host });
            // 顺延记住密码有效期
            const newToken = encryptRemember({
              h: conn.host, p: conn.port, t: conn.tls, u: conn.username, w: conn.password,
              exp: Date.now() + REMEMBER_TTL_MS,
            });
            return sendJson(res, 200, {
              status: 'ok', authenticated: true, auto: true,
              conn: publicConn({ host: conn.host, port: conn.port, tls: conn.tls, user: conn.username, name: conn.host }),
            }, {
              'Set-Cookie': [
                sessionCookie(sid, Math.floor(SESSION_TTL_MS / 1000)),
                rememberCookie(newToken, Math.floor(REMEMBER_TTL_MS / 1000)),
              ],
            });
          } catch (e) {
            // 记住的凭证已失效：仅当主机明确拒绝认证（401）时清除 Cookie；
            // 若只是网络暂时不可达，保留 Cookie 供恢复后再次自动登录
            if (e && e.code === 'AUTH') {
              return sendJson(res, 401, {
                status: 'error', authenticated: false,
                error: '已保存的登录信息已失效（' + e.message + '），请重新输入密码登录。',
              }, { 'Set-Cookie': [clearCookie(REMEMBER_COOKIE)] });
            }
            return sendJson(res, 401, {
              status: 'error', authenticated: false,
              error: '自动登录暂未成功：' + (e && e.message ? e.message : '主机暂时不可达') + '。可稍后刷新重试，或直接输入密码登录。',
            });
          }
        }
        // 解密失败或已过期：清掉坏 Cookie
        return sendJson(res, 401, { status: 'error', authenticated: false }, { 'Set-Cookie': [clearCookie(REMEMBER_COOKIE)] });
      }
      return sendJson(res, 401, { status: 'error', authenticated: false });
    }

    // 退出登录：销毁会话并清除记住密码
    if (url.pathname === '/api/logout' && req.method === 'POST') {
      const sess = getSession(req, false);
      if (sess) sessions.delete(sess.sid);
      return sendJson(res, 200, { status: 'ok' }, {
        'Set-Cookie': [clearCookie(SESSION_COOKIE), clearCookie(REMEMBER_COOKIE)],
      });
    }

    // 设备扫描（登录页在未登录时也可使用）
    if (url.pathname === '/api/scan' && req.method === 'GET') {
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

    // WSMAN 代理：必须已登录，强制使用服务端会话里的凭证与主机
    if (url.pathname === '/api/wsman' && req.method === 'POST') {
      const sess = getSession(req);
      if (!sess) return sendJson(res, 401, { status: 'error', error: '未登录或会话已过期，请重新登录。', code: 'NO_SESSION' });
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { status: 'error', error: '请求格式错误' }); }
      if (!body || typeof body.envelope !== 'string') return sendJson(res, 400, { status: 'error', error: '缺少 SOAP 报文' });
      try {
        const result = await forwardWsman({
          host: sess.host, port: sess.port, tls: sess.tls,
          username: sess.user, password: sess.pass,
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
  const sess = getSession(req);
  if (!sess) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n未登录或会话已过期');
    socket.destroy();
    return;
  }
  // 同一会话只保留一个远程桌面连接：先关闭旧连接，避免占用 AMT 唯一的 KVM 通道
  const old = activeKvm.get(sess.sid);
  if (old && old.active) {
    try { old.close('已建立新的远程桌面连接，本次连接已被替换。'); } catch {}
  }
  const ctrl = handleKvmUpgrade(req, socket, head, {
    host: sess.host, port: sess.port, tls: sess.tls,
    username: sess.user, password: sess.pass,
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
  console.log(`登录校验: /api/login（TLS + HTTP Digest）`);
  console.log(`管理代理: /api/wsman  远程桌面: /ws/kvm`);
});

// 避免未捕获异常导致进程退出
process.on('uncaughtException', (e) => console.error('[uncaughtException]', e.message));
process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e));

module.exports = { forwardWsman, scanCidr, parseCidr, probePort, server };