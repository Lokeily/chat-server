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

async function getPort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

test('real HTTP server protects persisted quotes and forwarded files', { timeout: 30000 }, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chat-access-test-'));
  const port = await getPort();
  const base = 'http://127.0.0.1:' + port;
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.resolve(__dirname, '..'),
    env: { ...process.env, CHAT_DATA_DIR: dir, HOST: '127.0.0.1', PORT: String(port),
      CHAT_SECRET: 'test-only-' + crypto.randomUUID(),
      ADMIN_PASSWORD: crypto.randomUUID(), BCRYPT_ROUNDS: '4',
      GEO_GUARD: 'off', GEO_LOOKUP: '0', GEO_TEST_IP: '', FORCE_HTTPS: '0' },
    stdio: 'ignore'
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
      await once(child, 'exit');
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  let ready = false;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) break;
    try {
      if ((await fetch(base + '/')).ok) { ready = true; break; }
    } catch (_) { /* wait for listener */ }
    await wait(100);
  }
  assert.equal(ready, true, 'server started');

  // Test fixture: logged-in members with isolated temporary DB and disposable tokens.
  // This intentionally tests authorization after login, never touches production data.
  const db = new DatabaseSync(path.join(dir, 'chat.db'));
  t.after(() => db.close());
  const users = [101, 102, 103, 104];
  const tokens = Object.fromEntries(users.map(id => [id, crypto.randomBytes(24).toString('hex')]));
  for (const id of users) {
    db.prepare('INSERT INTO users (id,username,password_hash,nickname,role,created_at) VALUES (?,?,?,?,?,?)')
      .run(id, 'test'+id, 'unused-test-hash', 'test'+id, 'member', Date.now());
    db.prepare('INSERT INTO sessions (token,user_id,created_at,expires_at) VALUES (?,?,?,?)')
      .run(tokens[id], id, Date.now(), Date.now() + 600000);
  }
  function request(id, url, options = {}) {
    return fetch(base + url, { ...options, headers: { ...options.headers, Cookie: 'chat_session=' + tokens[id] } });
  }
  async function post(id, url, data) {
    const res = await request(id, url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
    assert.equal(res.status, 200);
    return res.json();
  }
  async function upload(id, options) {
    const form = new FormData();
    for (const [key,val] of Object.entries(options)) form.append(key, String(val));
    form.append('file', new Blob(['authorized test content'], { type: 'text/plain' }), 'fixture.txt');
    const res = await request(id, '/api/upload', { method: 'POST', body: form });
    assert.equal(res.status, 200);
    return (await res.json()).message;
  }
  const add = db.prepare('INSERT INTO messages (user_id,kind,body,created_at,peer_id,reply_to) VALUES (?,?,?,?,?,?)');
  const privateId = Number(add.run(101,'text','private-test-fixture',Date.now(),102,null).lastInsertRowid);
  const oldQuote = Number(add.run(101,'text','old public quote',Date.now(),0,privateId).lastInsertRowid);
  const publicId = (await post(101, '/api/messages', { body: 'public fixture' })).message.id;
  assert.equal((await post(101, '/api/messages', { body: 'cross-room', replyTo: privateId })).message.reply, undefined);
  assert.equal((await post(101, '/api/messages', { body: 'public reply', replyTo: publicId })).message.reply.id, publicId);

  const publicHistory = await (await request(104, '/api/messages')).json();
  assert.equal(publicHistory.messages.find(m => m.id === oldQuote).reply, undefined);
  assert.ok(!JSON.stringify(publicHistory).includes('private-test-fixture'));
  const sameRoom = await upload(102, { peer: 101, replyTo: privateId });
  assert.equal(sameRoom.reply.id, privateId);
  assert.equal(sameRoom.reply.text, 'private-test-fixture');
  assert.equal((await upload(101, { peer: 103, replyTo: privateId })).reply, undefined);
  assert.equal((await upload(101, { replyTo: privateId })).reply, undefined);

  // Mirror the actual multi-target forwarding storage model (same file_id).
  db.prepare('INSERT INTO messages (user_id,kind,file_id,created_at,peer_id) VALUES (?,?,?,?,?)')
    .run(102,'file',sameRoom.file.id,Date.now(),103);
  const url = '/api/files/' + sameRoom.file.id;
  for (const id of [101,102,103]) {
    const res = await request(id, url);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'authorized test content');
  }
  assert.equal((await request(104,url)).status,404);

  // Real-time Socket.IO polling transport, with standard Engine.IO v4 frames.
  const endpoint = '/socket.io/?EIO=4&transport=polling';
  const handshake = await request(101, endpoint);
  assert.equal(handshake.status, 200);
  const open = await handshake.text();
  assert.ok(open.startsWith('0'));
  const socketUrl = endpoint + '&sid=' + JSON.parse(open.slice(1)).sid;
  const push = async payload => {
    const res = await request(101, socketUrl, { method: 'POST', body: payload, headers: { 'Content-Type': 'text/plain;charset=UTF-8' } });
    assert.equal(res.status, 200);
  };
  const poll = async () => (await request(101, socketUrl)).text();
  await push('40');
  assert.ok((await poll()).split('\x1e').some(p => p.startsWith('40')));
  await push('420' + JSON.stringify(['chat:send', { body: 'same room realtime', peer: 102, replyTo: privateId }]));
  const packets = (await poll()).split('\x1e');
  assert.ok(packets.some(p => p.startsWith('430') && JSON.parse(p.slice(3))[0].ok));
  const privateHistory = await (await request(102, '/api/messages?peer=101')).json();
  assert.equal(privateHistory.messages.find(m => m.body === 'same room realtime').reply.id, privateId);
  await push('1');
});
