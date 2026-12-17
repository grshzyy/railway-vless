const http = require('http');
const net = require('net');
const crypto = require('crypto');
const dns = require('dns');

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/ws';

function uuidBytes(u) {
  return Buffer.from(u.replace(/-/g, ''), 'hex');
}

function nodeLink(host, name) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    type: 'ws',
    host: host,
    path: WS_PATH,
    sni: host,
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(name)}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    const us = process.env.NODE_US_HOST;
    const sg = process.env.NODE_SG_HOST;
    let lines;
    if (us && sg) {
      lines = [nodeLink(us, '美国加利福尼亚机房'), nodeLink(sg, '新加坡机房')];
    } else {
      const host = req.headers.host;
      lines = [nodeLink(host, '节点')];
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(Buffer.from(lines.join('\n'), 'utf8').toString('base64'));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
});

// --- WebSocket (RFC6455, server side, no dependencies) ---
function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
}

function wsFrame(payload, opcode = 0x2) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== WS_PATH || !req.headers['sec-websocket-key']) {
    socket.destroy();
    return;
  }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAccept(req.headers['sec-websocket-key'])}\r\n\r\n`
  );
  socket.setNoDelay(true);

  let buf = Buffer.alloc(0);
  let frag = [];
  let remote = null;
  let vlessDone = false;
  let pending = [];

  function send(payload) {
    if (!socket.destroyed) socket.write(wsFrame(payload));
  }

  function handleVless(data) {
    // VLESS request: ver(1) uuid(16) addonsLen(1) addons cmd(1) port(2) addrType(1) addr payload
    if (data.length < 24) return false;
    if (data[0] !== 0) return false;
    if (!data.subarray(1, 17).equals(uuidBytes(UUID))) return false;
    let off = 17;
    const addonsLen = data[off]; off += 1 + addonsLen;
    const cmd = data[off]; off += 1;
    if (cmd !== 1) return false; // TCP only
    const port = data.readUInt16BE(off); off += 2;
    const addrType = data[off]; off += 1;
    let host;
    if (addrType === 1) {
      host = [...data.subarray(off, off + 4)].join('.'); off += 4;
    } else if (addrType === 2) {
      const l = data[off]; off += 1;
      host = data.subarray(off, off + l).toString('utf8'); off += l;
    } else if (addrType === 3) {
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(data.readUInt16BE(off + i * 2).toString(16));
      host = parts.join(':'); off += 16;
    } else return false;
    const payload = data.subarray(off);

    const connect = (targetHost) => {
      remote = net.connect(port, targetHost, () => {
        send(Buffer.from([0, 0])); // VLESS response: version + addons len 0
        if (payload.length) remote.write(payload);
        for (const p of pending) remote.write(p);
        pending = [];
      });
      remote.setNoDelay(true);
      remote.on('data', (chunk) => send(chunk));
      remote.on('error', () => socket.destroy());
      remote.on('close', () => socket.end());
    };

    if (net.isIP(host)) connect(host);
    else dns.lookup(host, (err, addr) => { if (err) socket.destroy(); else connect(addr); });
    return true;
  }

  function onMessage(data) {
    if (!vlessDone) {
      vlessDone = true;
      if (!handleVless(data)) socket.destroy();
    } else if (remote && remote.writable) {
      remote.write(data);
    } else {
      pending.push(data);
    }
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < off + 2) return;
        len = buf.readUInt16BE(off); off += 2;
      } else if (len === 127) {
        if (buf.length < off + 8) return;
        len = Number(buf.readBigUInt64BE(off)); off += 8;
      }
      let mask = null;
      if (masked) {
        if (buf.length < off + 4) return;
        mask = buf.subarray(off, off + 4); off += 4;
      }
      if (buf.length < off + len) return;
      let payload = Buffer.from(buf.subarray(off, off + len));
      buf = buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];

      if (opcode === 0x8) { socket.end(); return; }
      if (opcode === 0x9) { if (!socket.destroyed) socket.write(wsFrame(payload, 0xA)); continue; }
      if (opcode === 0xA) continue;
      if (opcode === 0x0) {
        frag.push(payload);
        if (fin) { onMessage(Buffer.concat(frag)); frag = []; }
      } else {
        if (fin) onMessage(payload);
        else frag = [payload];
      }
    }
  });

  socket.on('error', () => { if (remote) remote.destroy(); });
  socket.on('close', () => { if (remote) remote.destroy(); });
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));
