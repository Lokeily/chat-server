'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { canAccessFile, resolveReplyTo } = require('../lib/access');

function fixture(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE messages (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, peer_id INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0, file_id INTEGER
  );
  INSERT INTO messages VALUES (1, 1, 2, 0, 10), (2, 2, 3, 0, 10),
    (3, 1, 0, 0, 11), (4, 1, 2, 1, 12), (5, 1, 2, 0, 11);`);
  return db;
}

test('private quotes stay in the same conversation in either direction', t => {
  const db = fixture(t);
  assert.equal(resolveReplyTo(db, 1, 1, 2), 1);
  assert.equal(resolveReplyTo(db, 2, 1, 1), 1);
  assert.equal(resolveReplyTo(db, 1, 1, 0), 0);
  assert.equal(resolveReplyTo(db, 2, 1, 3), 0);
  assert.equal(resolveReplyTo(db, 3, 1, 1), 0);
  assert.equal(resolveReplyTo(db, 3, 3), 3);
  assert.equal(resolveReplyTo(db, 1, 4, 2), 0);
  assert.equal(resolveReplyTo(db, 1, 999, 2), 0);
});

test('forwarded files retain all legitimate recipients and hide from outsiders', t => {
  const db = fixture(t);
  const f = { id: 10, user_id: 1 };
  assert.equal(canAccessFile(db, f, { id: 1 }), true);
  assert.equal(canAccessFile(db, f, { id: 2 }), true);
  assert.equal(canAccessFile(db, f, { id: 3 }), true);
  assert.equal(canAccessFile(db, f, { id: 4 }), false);
  assert.equal(canAccessFile(db, f, { id: 4, role: 'admin' }), true);
  assert.equal(canAccessFile(db, { id: 11, user_id: 1 }, { id: 4 }), true);
  assert.equal(canAccessFile(db, { id: 12, user_id: 1 }, { id: 2 }), false);
  assert.equal(canAccessFile(db, { id: 999, user_id: 1 }, { id: 2 }), false);
  db.exec('UPDATE messages SET revoked=1 WHERE id=2');
  assert.equal(canAccessFile(db, f, { id: 3 }), false);
});

test('checks fail closed when database queries fail', () => {
  const db = { prepare() { throw new Error('unavailable'); } };
  assert.equal(canAccessFile(db, { id: 10, user_id: 1 }, { id: 2 }), false);
  assert.equal(resolveReplyTo(db, 1, 1, 2), 0);
});
