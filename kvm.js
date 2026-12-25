/**
 * Intel AMT KVM（远程桌面）重定向桥 —— 零依赖
 *
 * 浏览器 WebSocket <-> 本模块 <-> AMT 重定向端口（TLS 16995 / 明文 16994）
 *
 * 协议流程与 MeshCommander 的 CreateAmtRedirect 完全一致：
 *   0x10 "KVMR" 启动重定向会话
 *   0x13 认证查询（选择 HTTP Digest，authType=4）
 *   0x13 提交 Digest 响应（URI=/RedirectionService）
 *   0x40 启动 KVM 重定向 -> 0x41 成功 -> 后续字节即 RFB 流（原样转发给浏览器）
 *
 * 浏览器侧只做 RFB 客户端（RGB332/RAW 渲染 + 键鼠输入），
 * 认证在服务端完成，浏览器永远拿不到 AMT 密码。
 */

'use strict';

const tls = require('tls');
const net = require('net');
const crypto = require('crypto');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const REDIR_URI = '/RedirectionService';
const MAX_WS_PAYLOAD = 1024 * 1024;

const md5hex = (s) => crypto.createHash('md5').update(s, 'latin1').digest('hex');
const latin1 = (s) => Buffer.from(String(s), 'latin1');
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; };

// ---------------- 极简 WebSocket（RFC 6455，仅服务端） ----------------

class WsConn {
  constructor(socket, head) {
    this.socket = socket;
    this.open = true;
    this.closedFired = false;
    this.inbuf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragments = [];
    this.onmessage = null;
    this.onclose = null;

    socket.on('data', (d) => {
      if (!this.open) return;
      this.inbuf = this.inbuf.length ? Buffer.concat([this.inbuf, d]) : d;
      this._parse();
    });
    socket.on('close', () => { this.open = false; this._fireClose(); });
    socket.on('error', () => { this.open = false; this._fireClose(); });
    socket.on('end', () => { this.open = false; this._fireClose(); });
    if (this.inbuf.length) setImmediate(() => this._parse());
  }

  _fireClose() {
    if (this.closedFired) return;
    this.closedFired = true;
    try { if (this.onclose) this.onclose(); } catch {}
  }

  _parse() {
    while (this.open && this.inbuf.length >= 2) {
      const b0 = this.inbuf[0], b1 = this.inbuf[1];
      const fin = Boolean(b0 & 0x80);
      const opcode = b0 & 0x0f;
      const masked = Boolean(b1 & 0x80);
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.inbuf.length < 4) return;
        len = this.inbuf.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        if (this.inbuf.length < 10) return;
        const hi = this.inbuf.readUInt32BE(2), lo = this.inbuf.readUInt32BE(6);
        if (hi > 0 || lo > MAX_WS_PAYLOAD) { this.close(1009, 'too large'); return; }
        len = lo; off = 10;
      }
      if (len > MAX_WS_PAYLOAD) { this.close(1009, 'too large'); return; }
      let mask = null;
      if (masked) {
        if (this.inbuf.length < off + 4) return;
        mask = this.inbuf.subarray(off, off + 4); off += 4;
      }
      if (this.inbuf.length < off + len) return;
      let payload = this.inbuf.subarray(off, off + len);
      if (masked) {
        const p = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) p[i] = payload[i] ^ mask[i & 3];
        payload = p;
      } else {
        payload = Buffer.from(payload);
      }
      this.inbuf = this.inbuf.subarray(off + len);
      this._frame(fin, opcode, payload);
    }
  }

  _frame(fin, opcode, payload) {
    if (opcode === 0x8) { // close
      this.open = false;
      try { this._writeFrame(0x8, payload.subarray(0, 2)); } catch {}
      try { this.socket.end(); } catch {}
      this._fireClose();
      return;
    }
    if (opcode === 0x9) { this._writeFrame(0xA, payload); return; } // ping -> pong
    if (opcode === 0xA) return; // pong
    if (opcode === 0x2) {
      if (fin) { this._deliver(payload); }
      else { this.fragOpcode = 2; this.fragments = [payload]; }
      return;
    }
    if (opcode === 0x0) {
      if (!this.fragOpcode) return;
      this.fragments.push(payload);
      const total = this.fragments.reduce((a, b) => a + b.length, 0);
      if (total > MAX_WS_PAYLOAD) { this.close(1009, 'too large'); return; }
      if (fin) {
        const all = Buffer.concat(this.fragments);
        this.fragments = []; this.fragOpcode = 0;
        this._deliver(all);
      }
      return;
    }
    // 文本帧忽略（输入全部走二进制帧）
  }

  _deliver(payload) {
    if (!this.open || !payload.length) return;
    try { if (this.onmessage) this.onmessage(payload); } catch {}
  }

  _writeFrame(opcode, payload) {
    if (!this.open || this.socket.destroyed) return;
    const len = payload.length;
    let head;
    if (len < 126) {
      head = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
      head = Buffer.allocUnsafe(4);
      head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2);
    } else {
      head = Buffer.allocUnsafe(10);
      head[0] = 0x80 | opcode; head[1] = 127;
      head.writeUInt32BE(0, 2); head.writeUInt32BE(len, 6);
    }
    try {
      this.socket.write(len < 4096 ? Buffer.concat([head, payload]) : head);
      if (len >= 4096) this.socket.write(payload);
    } catch { /* socket 已断开 */ }
  }

  sendBinary(buf) { this._writeFrame(0x2, Buffer.isBuffer(buf) ? buf : Buffer.from(buf)); }
  sendText(str) { this._writeFrame(0x1, Buffer.from(String(str), 'utf8')); }
  sendJson(obj) { this.sendText(JSON.stringify(obj)); }

  close(code = 1000) {
    if (!this.open) return;
    const b = Buffer.alloc(2); b.writeUInt16BE(code || 1000, 0);
    try { this._writeFrame(0x8, b); } catch {}
    try { this.socket.end(); } catch {}
    this.open = false;
    this._fireClose();
  }
}

function acceptWebSocket(req, socket, head) {
  const key = req.headers['sec-websocket-key'];
  if (!key) return null;
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  return new WsConn(socket, head);
}

// ---------------- AMT 重定向 + RFB 透传 ----------------

/**
 * @param {IncomingMessage} req
 * @param {net.Socket} socket
 * @param {Buffer} head
 * @param {{host:string, port:number|string, tls:boolean, username:string, password:string}} info
 * @returns {{close:(reason?:string)=>void}|null}
 */
function handleKvmUpgrade(req, socket, head, info) {
  const ws = acceptWebSocket(req, socket, head);
  if (!ws) { try { socket.destroy(); } catch {} return null; }

  const host = info.host;
  const useTls = Boolean(info.tls);
  const targetPort = useTls ? 16995 : 16994;
  const USER = info.username || 'admin';
  const PASS = info.password || '';

  let amt = null;
  let closed = false;
  let rawMode = false;
  let phase = 'connect';
  let acc = Buffer.alloc(0);
  let timer = null;
  let lastDataAt = Date.now();

  const note = (state, text) => { try { ws.sendJson({ type: 'status', state, text }); } catch {} };
  const fail = (message) => {
    if (closed) return;
    closed = true;
    if (timer) clearTimeout(timer);
    try { ws.sendJson({ type: 'error', message }); } catch {}
    try { ws.close(1011); } catch {}
    if (amt) { try { amt.destroy(); } catch {} }
  };

  note('connecting', '正在建立到远端主机的加密重定向通道…');

  const connectOpts = { host, port: targetPort };
  if (useTls) {
    connectOpts.rejectUnauthorized = false; // AMT 出厂自签证书
    if (!net.isIP(host)) connectOpts.servername = host;
    amt = tls.connect(connectOpts, onConnected);
  } else {
    amt = net.connect(connectOpts, onConnected);
  }
  if (amt.setNoDelay) amt.setNoDelay(true);

  timer = setTimeout(() => {
    if (!closed && !rawMode) {
      const stageMap = {
        connect: '建立连接', start_reply: '启动重定向会话', auth_query: '认证能力查询',
        auth_challenge: '摘要认证挑战', auth_result: '摘要认证校验', kvm_start: '启动远程桌面通道'
      };
      fail(`远端重定向握手超时（阶段：${stageMap[phase] || phase}）。请确认主机已启用远程桌面重定向且 16994/16995 端口可达。`);
    }
  }, 15000);

  function onConnected() {
    if (closed) return;
    phase = 'start_reply';
    amt.write(Buffer.from([0x10, 0x01, 0x00, 0x00, 0x4b, 0x56, 0x4d, 0x52])); // 0x10 + "KVMR"
  }

  function sendAuthPayload(authType, body) {
    const head = Buffer.from([0x13, 0, 0, 0, authType]);
    amt.write(Buffer.concat([head, u32le(body.length), body]));
  }

  function pump() {
    while (!closed && !rawMode && acc.length) {
      if (phase === 'start_reply') {
        if (acc.length < 13) return;
        const status = acc[1];
        const oemLen = acc[12];
        const total = 13 + oemLen;
        if (acc.length < total) return;
        acc = acc.subarray(total);
        if (status !== 0) {
          const map = {
            1: '远端主机拒绝启动重定向会话（状态码 1）。',
            2: '远程桌面重定向通道已被占用（已有 MeshCommander 或其它客户端连接），请关闭其它远程桌面会话后重试。',
            3: '远端固件或配置不允许启动该重定向会话（状态码 3）。'
          };
          fail(map[status] || `启动重定向会话失败（状态码 ${status}）。`);
          return;
        }
        phase = 'auth_query';
        amt.write(Buffer.from([0x13, 0, 0, 0, 0, 0, 0, 0, 0]));
      } else if (phase === 'auth_query') {
        if (acc.length < 9) return;
        const status = acc[1], authType = acc[4], len = acc.readUInt32LE(5);
        if (acc.length < 9 + len) return;
        const data = acc.subarray(9, 9 + len);
        acc = acc.subarray(9 + len);
        if (status !== 0) { fail(`查询重定向认证方式失败（状态码 ${status}）。`); return; }
        // authType=0 表示服务端返回可用认证方式列表
        if (authType === 0 && !data.includes(4)) {
          fail('远端重定向通道未提供摘要认证方式，无法完成安全登录。');
          return;
        }
        const u = latin1(USER), uri = latin1(REDIR_URI);
        const body = Buffer.concat([
          Buffer.from([u.length]), u,
          Buffer.from([0, 0]),
          Buffer.from([uri.length]), uri,
          Buffer.from([0, 0, 0, 0]),
        ]);
        sendAuthPayload(4, body);
        phase = 'auth_challenge';
      } else if (phase === 'auth_challenge') {
        if (acc.length < 9) return;
        const status = acc[1], authType = acc[4], len = acc.readUInt32LE(5);
        if (acc.length < 9 + len) return;
        const data = acc.subarray(9, 9 + len);
        acc = acc.subarray(9 + len);
        if (status !== 1 || (authType !== 3 && authType !== 4)) {
          fail(`重定向认证协商失败（状态码 ${status}，认证类型 ${authType}）。`);
          return;
        }
        let p = 0;
        const rl = data[p++] || 0; const realm = data.subarray(p, p + rl).toString('latin1'); p += rl;
        const nl = data[p++] || 0; const nonce = data.subarray(p, p + nl).toString('latin1'); p += nl;
        let qop = null;
        if (authType === 4) { const ql = data[p++] || 0; qop = data.subarray(p, p + ql).toString('latin1'); p += ql; }
        const cnonce = crypto.randomBytes(16).toString('hex');
        const snc = '00000002';
        const extra = qop ? `${snc}:${cnonce}:${qop}:` : '';
        const digest = md5hex(`${md5hex(`${USER}:${realm}:${PASS}`)}:${nonce}:${extra}${md5hex(`POST:${REDIR_URI}`)}`);
        const parts = [
          Buffer.from([USER.length]), latin1(USER),
          Buffer.from([realm.length]), latin1(realm),
          Buffer.from([nonce.length]), latin1(nonce),
          Buffer.from([REDIR_URI.length]), latin1(REDIR_URI),
          Buffer.from([cnonce.length]), latin1(cnonce),
          Buffer.from([snc.length]), latin1(snc),
          Buffer.from([digest.length]), latin1(digest),
        ];
        if (qop) parts.push(Buffer.from([qop.length]), latin1(qop));
        sendAuthPayload(authType, Buffer.concat(parts));
        phase = 'auth_result';
      } else if (phase === 'auth_result') {
        if (acc.length < 9) return;
        const status = acc[1], len = acc.readUInt32LE(5);
        if (acc.length < 9 + len) return;
        acc = acc.subarray(9 + len);
        if (status !== 0) {
          fail('重定向通道摘要认证未通过：远程桌面通道的用户名或密码与当前登录凭证不一致。');
          return;
        }
        amt.write(Buffer.from([0x40, 0, 0, 0, 0, 0, 0, 0]));
        phase = 'kvm_start';
      } else if (phase === 'kvm_start') {
        if (acc.length < 8) return;
        if (acc[0] === 0x41) {
          acc = acc.subarray(8);
          if (timer) { clearTimeout(timer); timer = null; }
          phase = 'raw';
          rawMode = true;
          note('ready', '安全重定向通道已建立，正在协商远程桌面协议…');
          if (acc.length) ws.sendBinary(acc);
          acc = Buffer.alloc(0);
          return;
        }
        if (acc[0] === 0x2b) { // keepalive，8 字节
          acc = acc.subarray(8);
          continue;
        }
        if (acc[0] === 0xf0) { // 录音通道，1 字节头
          acc = acc.subarray(1);
          continue;
        }
        fail(`启动远程桌面通道失败：远端返回未知指令 0x${acc[0].toString(16)}。`);
        return;
      } else {
        return;
      }
    }
  }

  amt.on('data', (d) => {
    lastDataAt = Date.now();
    if (closed) return;
    if (rawMode) { ws.sendBinary(d); return; }
    acc = acc.length ? Buffer.concat([acc, d]) : d;
    pump();
  });

  amt.on('error', (err) => {
    if (closed) return;
    if (rawMode) {
      if (timer) clearTimeout(timer);
      closed = true;
      try { ws.sendJson({ type: 'closed', message: '远端主机断开了远程桌面连接（' + (err.code || err.message) + '）。' }); } catch {}
      try { ws.close(1000); } catch {}
      return;
    }
    const code = err.code || '';
    const map = {
      ECONNREFUSED: `远端主机拒绝连接（端口 ${targetPort} 未开放）。请确认已在远端主机固件中启用远程桌面重定向。`,
      EHOSTUNREACH: '无法到达远端主机，请检查网络连通性。',
      ENETUNREACH: '网络不可达，请检查网络配置。',
      ETIMEDOUT: '连接远端主机超时。',
      ECONNRESET: '远端主机重置了连接（可能远程桌面服务未开启或会话被占用）。',
    };
    fail(map[code] || ('连接远端重定向通道失败：' + (code ? code + ' ' : '') + err.message));
  });

  amt.on('close', () => {
    if (closed) return;
    if (rawMode) {
      closed = true;
      try { ws.sendJson({ type: 'closed', message: '远端主机已结束远程桌面会话。' }); } catch {}
      try { ws.close(1000); } catch {}
    } else {
      fail('远端主机在握手完成前关闭了重定向通道。');
    }
  });

  ws.onmessage = (payload) => {
    if (closed || !rawMode || !amt) return;
    try { amt.write(payload); } catch {}
  };

  ws.onclose = () => {
    if (closed) { if (amt) { try { amt.destroy(); } catch {} } return; }
    closed = true;
    if (timer) { clearTimeout(timer); timer = null; }
    if (amt) { try { amt.destroy(); } catch {} }
  };

  return {
    close(reason) {
      if (closed) return;
      if (reason) { try { ws.sendJson({ type: 'closed', message: reason }); } catch {} }
      closed = true;
      if (timer) { clearTimeout(timer); timer = null; }
      try { ws.close(1000); } catch {}
      if (amt) { try { amt.destroy(); } catch {} }
    },
    get active() { return !closed; },
    get lastDataAt() { return lastDataAt; }
  };
}

module.exports = { handleKvmUpgrade, WsConn };