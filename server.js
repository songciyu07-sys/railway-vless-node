'use strict';
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');

const PORT = 8080;
const UUID = (process.env.UUID || '3cabac80-7982-408f-a1ee-cd021069256d').toLowerCase();
// Filled in after the two Railway domains exist (step 4). Empty = derive from Host header.
const NODES = [
  // { host: 'xxx.up.railway.app', remark: '美国加利福尼亚机房' },
  // { host: 'yyy.up.railway.app', remark: '新加坡机房' },
];

function vlessLink(host, remark) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    fp: 'chrome',
    type: 'ws',
    host: host,
    path: '/ws',
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(remark)}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    let links;
    if (NODES.length) {
      links = NODES.map((n) => vlessLink(n.host, n.remark));
    } else {
      const host = (req.headers.host || 'localhost').split(':')[0];
      links = [vlessLink(host, '节点')];
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(Buffer.from(links.join('\n'), 'utf8').toString('base64'));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

// ---- Minimal WebSocket (RFC 6455) server, binary frames ----
function acceptKey(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function encodeFrame(data, opcode = 0x2) {
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, data]);
}

class WSConn {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.fragOpcode = null;
    this.fragParts = [];
    this.onmessage = null;
    this.onclose = null;
    this.closed = false;
    socket.on('data', (chunk) => this.feed(chunk));
    socket.on('close', () => this.emitClose());
    socket.on('error', () => this.emitClose());
  }
  emitClose() {
    if (this.closed) return;
    this.closed = true;
    if (this.onclose) this.onclose();
  }
  send(data) {
    if (!this.closed && this.socket.writable) this.socket.write(encodeFrame(data));
  }
  close() {
    if (this.closed) return;
    try { this.socket.write(encodeFrame(Buffer.alloc(0), 0x8)); } catch {}
    this.socket.end();
    this.emitClose();
  }
  feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (this.buf.length < offset + 2) return;
        len = this.buf.readUInt16BE(offset); offset += 2;
      } else if (len === 127) {
        if (this.buf.length < offset + 8) return;
        len = Number(this.buf.readBigUInt64BE(offset)); offset += 8;
      }
      let mask = null;
      if (masked) {
        if (this.buf.length < offset + 4) return;
        mask = this.buf.subarray(offset, offset + 4); offset += 4;
      }
      if (this.buf.length < offset + len) return;
      let payload = Buffer.from(this.buf.subarray(offset, offset + len));
      this.buf = this.buf.subarray(offset + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];

      if (opcode === 0x8) { this.close(); return; }
      if (opcode === 0x9) { // ping -> pong
        if (!this.closed && this.socket.writable) this.socket.write(encodeFrame(payload, 0xA));
        continue;
      }
      if (opcode === 0xA) continue;
      if (opcode === 0x0) { // continuation
        this.fragParts.push(payload);
        if (fin) {
          const full = Buffer.concat(this.fragParts);
          this.fragParts = []; this.fragOpcode = null;
          if (this.onmessage) this.onmessage(full);
        }
        continue;
      }
      // text (0x1) or binary (0x2)
      if (!fin) { this.fragOpcode = opcode; this.fragParts = [payload]; continue; }
      if (this.onmessage) this.onmessage(payload);
    }
  }
}

// ---- VLESS over WebSocket ----
function uuidToBytes(uuid) {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

function parseVlessHeader(buf) {
  if (buf.length < 1 + 16 + 1) return null; // need more data (caller buffers)
  if (buf[0] !== 0) throw new Error('bad version');
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  const addonLen = buf[17];
  let offset = 18 + addonLen;
  if (buf.length < offset + 1 + 2 + 1) return null;
  const command = buf[offset]; offset += 1; // 1=TCP 2=UDP
  const port = buf.readUInt16BE(offset); offset += 2;
  const addrType = buf[offset]; offset += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < offset + 4) return null;
    host = [...buf.subarray(offset, offset + 4)].join('.'); offset += 4;
  } else if (addrType === 2) {
    if (buf.length < offset + 1) return null;
    const l = buf[offset]; offset += 1;
    if (buf.length < offset + l) return null;
    host = buf.subarray(offset, offset + l).toString('utf8'); offset += l;
  } else if (addrType === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(offset + i).toString(16));
    host = parts.join(':'); offset += 16;
  } else {
    throw new Error('bad addr type');
  }
  return { command, port, host, payload: buf.subarray(offset) };
}

function handleVless(ws, earlyData) {
  let headerBuf = earlyData && earlyData.length ? Buffer.from(earlyData) : Buffer.alloc(0);
  let established = false;
  let tcpSocket = null;
  let udpSocket = null;
  let udpTarget = null;
  let udpRemainder = Buffer.alloc(0);

  function tryEstablish() {
    let info;
    try { info = parseVlessHeader(headerBuf); } catch { ws.close(); return; }
    if (!info) return; // wait for more
    established = true;
    ws.send(Buffer.from([0, 0])); // VLESS response header
    if (info.command === 1) {
      tcpSocket = net.connect(info.port, info.host, () => {
        if (info.payload.length) tcpSocket.write(info.payload);
      });
      tcpSocket.on('data', (d) => ws.send(d));
      tcpSocket.on('close', () => ws.close());
      tcpSocket.on('error', () => ws.close());
    } else if (info.command === 2) {
      udpTarget = { port: info.port, host: info.host };
      udpSocket = dgram.createSocket(net.isIPv6(info.host) ? 'udp6' : 'udp4');
      udpSocket.on('message', (msg) => {
        const head = Buffer.alloc(2); head.writeUInt16BE(msg.length, 0);
        ws.send(Buffer.concat([head, msg]));
      });
      udpSocket.on('error', () => ws.close());
      if (info.payload.length) forwardUdp(info.payload);
    } else {
      ws.close();
    }
  }
  function forwardUdp(data) {
    udpRemainder = Buffer.concat([udpRemainder, data]);
    for (;;) {
      if (udpRemainder.length < 2) return;
      const l = udpRemainder.readUInt16BE(0);
      if (udpRemainder.length < 2 + l) return;
      const packet = udpRemainder.subarray(2, 2 + l);
      udpRemainder = udpRemainder.subarray(2 + l);
      udpSocket.send(packet, udpTarget.port, udpTarget.host, () => {});
    }
  }

  ws.onmessage = (data) => {
    if (!established) {
      headerBuf = Buffer.concat([headerBuf, data]);
      tryEstablish();
      return;
    }
    if (tcpSocket) { if (tcpSocket.writable) tcpSocket.write(data); }
    else if (udpSocket) forwardUdp(data);
  };
  ws.onclose = () => {
    if (tcpSocket) tcpSocket.destroy();
    if (udpSocket) { try { udpSocket.close(); } catch {} }
  };
  if (headerBuf.length) tryEstablish();
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws' || !req.headers['sec-websocket-key']) {
    socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
    socket.destroy();
    return;
  }
  const protocol = req.headers['sec-websocket-protocol'];
  let earlyData = null;
  const headers = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(req.headers['sec-websocket-key'])}`,
  ];
  if (protocol) {
    // Clients may send VLESS early data base64url-encoded as the subprotocol.
    const first = String(protocol).split(',')[0].trim();
    try {
      const decoded = Buffer.from(first.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      if (decoded.length && decoded[0] === 0) earlyData = decoded;
    } catch {}
    headers.push(`Sec-WebSocket-Protocol: ${first}`);
  }
  socket.write(headers.join('\r\n') + '\r\n\r\n');
  socket.setNoDelay(true);
  const ws = new WSConn(socket);
  handleVless(ws, earlyData);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
