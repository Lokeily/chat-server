'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { setTimeout: wait } = require('node:timers/promises');
// Socket.IO uses this locked transport implementation.
const WebSocket = require('ws');

test('session lifetime and destinations are enforced at real network entry points', { timeout: 30000 }, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chat-session-test-'));
  const listener = net.createServer();
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  const base = 'http://127.0.0.1:' + port;
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.resolve(__dirname, '..'),
    env: { ...process.env, CHAT_DATA_DIR: dir, HOST: '127.0.0.1', PORT: String(port),
      CHAT_SECRET: 'test-only-' + crypto.randomUUID(),
      ADMIN_PASSWORD: crypto.randomUUID(), BCRYPT_ROUNDS: '4',
      GEO_GUARD: 'off', GEO_LOOKUP: '0', GEO_TEST_IP: '', FORCE_HTTPS: '0' },
    stdio: 'ignore'
  });
  const sockets = [];
  t.after(async () => {
    for (const ws of sockets) ws.terminate();
    if (child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'exit');
      child.kill('SIGTERM');
      await closed;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  let ready = false;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) break;
    try {
      if ((await fetch(base + '/')).ok) { ready = true; break; }
    } catch (_) {}
    await wait(100);
  }
  assert.ok(ready);
  const db = new DatabaseSync(path.join(dir, 'chat.db'));
  t.after(() => db.close());
  const adminId = db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").get().id;
  for (const [id, role] of [[101, 'member'], [102, 'member'], [103, 'admin'], [104, 'member']]) {
    db.prepare('INSERT INTO users (id,username,password_hash,nickname,role,created_at) VALUES (?,?,?,?,?,?)')
      .run(id, 'test'+id, 'unused-test-hash', 'test'+id, role, Date.now());
  }
  function session(id, life = 600000) {
    const token = crypto.randomBytes(24).toString('hex');
    db.prepare('INSERT INTO sessions (token,user_id,created_at,expires_at) VALUES (?,?,?,?)')
      .run(token,id,Date.now(),Date.now()+life);
    return token;
  }
  function request(token, url, options = {}) {
    return fetch(base + url, { ...options, headers: { ...options.headers, Cookie: 'chat_session=' + token } });
  }
  async function post(token, url, data = {}) {
    return request(token, url, { method:'POST', headers:{'Content-Type':'application/json'},body:JSON.stringify(data) });
  }
  function waitPacket(ws, predicate) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { cleanup(); reject(new Error('packet timeout')); },5000);
      function cleanup(){ clearTimeout(timer); ws.off('message', onData); ws.off('close', onClose); }
      function onClose(){ cleanup(); reject(new Error('connection closed before expected packet')); }
      function onData(data){ const message = String(data); if (predicate(message)) { cleanup(); resolve(message); } }
      ws.on('message',onData);
      ws.once('close',onClose);
    });
  }
  async function connect(token) {
    const ws = new WebSocket('ws://127.0.0.1:' + port + '/socket.io/?EIO=4&transport=websocket', {
      headers:{ Cookie:'chat_session='+token }
    });
    sockets.push(ws);
    await waitPacket(ws,p => p.startsWith('0'));
    const connected = waitPacket(ws,p => p.startsWith('40'));
    ws.send('40');
    await connected;
    return ws;
  }
  async function send(ws, payload) {
    const ack = waitPacket(ws,p => p.startsWith('430'));
    ws.send('420'+JSON.stringify(['chat:send',payload]));
    return JSON.parse((await ack).slice(3))[0];
  }
  async function verifyRevocation(ws, action) {
    const event = waitPacket(ws,p => p.includes('session:invalidated'));
    const closed = once(ws,'close');
    await action();
    await event;
    await closed;
    assert.equal(ws.readyState,WebSocket.CLOSED);
  }
  const first = session(101);
  const second = session(101);
  const other = session(102);
  const admin = session(adminId);
  const secondaryAdmin = session(103);
  const a = await connect(first);
  const b = await connect(second);
  assert.equal((await send(a,{body:'before revoke'})).ok,true);
  await verifyRevocation(b, async () => {
    assert.equal((await post(first,'/api/sessions/'+second+'/revoke')).status,200);
  });
  assert.equal((await request(second,'/api/messages')).status,401);
  assert.equal((await send(a,{body:'still connected'})).ok,true);

  const third = session(101);
  const extra = await connect(third);
  await verifyRevocation(extra,async () => {
    assert.equal((await post(first,'/api/sessions/revoke-others')).status,200);
  });
  assert.equal((await send(a,{body:'current device kept'})).ok,true);

  const externallyRemoved = session(101);
  const external = await connect(externallyRemoved);
  db.prepare('DELETE FROM sessions WHERE token = ?').run(externallyRemoved);
  await verifyRevocation(external,async () => {
    external.send('420'+JSON.stringify(['chat:send',{body:'rejected after session removal'}]));
  });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM messages WHERE user_id=101").get().count,3);

  const countBefore = db.prepare('SELECT COUNT(*) AS count FROM messages').get().count;
  assert.equal((await send(a,{body:'not sent',peer:-1})).ok,false);
  assert.equal((await send(a,{body:'not sent',peer:999})).ok,false);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM messages').get().count,countBefore);

  const filesBefore = db.prepare('SELECT COUNT(*) AS c FROM files').get().c;
  const namesBefore = fs.readdirSync(path.join(dir,'uploads')).sort();
  for (const peer of ['999','-1','101']) {
    const form = new FormData();
    form.append('peer',peer);
    form.append('file',new Blob(['fixture']),'fixture.txt');
    const result = await request(first,'/api/upload',{method:'POST',body:form});
    assert.equal(result.status,400);
  }
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM files').get().c,filesBefore);
  assert.deepEqual(fs.readdirSync(path.join(dir,'uploads')).sort(),namesBefore);

  const malformed = new FormData();
  for (let i = 0; i < 9; i++) malformed.append('extra' + i, 'fixture');
  malformed.append('file',new Blob(['fixture']),'fixture.txt');
  assert.equal((await request(first,'/api/upload',{method:'POST',body:malformed})).status,400);

  // Controlled DB failure: no orphan encrypted file or metadata.
  db.exec("CREATE TRIGGER reject_fixture BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'test failure'); END");
  const failure = new FormData();
  failure.append('file',new Blob(['fixture']),'fixture.txt');
  assert.equal((await request(first,'/api/upload',{method:'POST',body:failure})).status,500);
  db.exec('DROP TRIGGER reject_fixture');
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM files').get().c,filesBefore);
  assert.deepEqual(fs.readdirSync(path.join(dir,'uploads')).sort(),namesBefore);
  assert.equal((await request(first,'/api/messages')).status,200);

  const c = await connect(other);
  await verifyRevocation(c,async () => {
    assert.equal((await post(admin,'/api/admin/users/102/password',{password:'new-test-password'})).status,200);
  });
  const d = await connect(secondaryAdmin);
  await verifyRevocation(d,async () => {
    const response = await request(admin,'/api/admin/users/103',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:'member'})});
    assert.equal(response.status,200);
  });
  assert.equal((await request(secondaryAdmin,'/api/admin/users')).status,401);
  const disableToken = session(102);
  const disabled = await connect(disableToken);
  await verifyRevocation(disabled,async () => {
    const response = await request(admin,'/api/admin/users/102',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({disabled:true})});
    assert.equal(response.status,200);
  });
  const deletedToken = session(103);
  const deleted = await connect(deletedToken);
  await verifyRevocation(deleted,async () => {
    assert.equal((await request(admin,'/api/admin/users/103',{method:'DELETE'})).status,200);
  });
  const deadline = session(104,1500);
  const e = await connect(deadline);
  await verifyRevocation(e,async () => {});
  assert.equal((await request(deadline,'/api/messages')).status,401);
  await verifyRevocation(a,async () => {
    assert.equal((await post(first,'/api/logout')).status,200);
  });
});
