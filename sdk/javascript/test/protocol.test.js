'use strict';
/** The pure functions, where the vectors do not reach: traps of JavaScript. */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { test } = require('node:test');
const p = require('../lib/protocol');
const { IntegrityError } = require('../index.js');
const { rawPublic } = require('./fake');

test('whole numbers: 5.0, 5e0, "5", true and numbers over 2^53 are not 5', () => {
  const read = (text) => p.jsonObject(Buffer.from(`{"n":${text}}`)).n;
  assert.equal(p.isInt(read('5'), 1, 9), true);
  for (const bad of ['5.0', '5e0', '50e-1', '"5"', 'true', 'null', '[5]', '4.99999999999999999999']) assert.equal(p.isInt(read(bad), 1, 9), false, bad);
  assert.equal(p.isInt(read('9007199254740991'), 1, Number.MAX_SAFE_INTEGER), true);
  for (const bad of ['9007199254740992', '9007199254740993', '1e400']) assert.equal(p.isInt(read(bad), 1, Infinity), false, bad);
});

test('JSON: __proto__, inherited names, double fields, deep nesting, bytes that are no UTF-8, a byte order mark', () => {
  const evil = p.jsonObject(Buffer.from('{"__proto__":{"ok":true},"a":1,"a":2}'));
  assert.equal(p.own(evil, 'ok'), undefined);
  assert.equal(p.own(evil, 'toString'), undefined);
  assert.equal({}.ok, undefined);
  assert.equal(evil.a, 2, 'the last one counts, as in the other SDKs');
  for (const bad of ['['.repeat(200_000), `{"a":${'['.repeat(200_000)}${']'.repeat(200_000)}}`, '[]', '5', 'null', '', '{', '\ufeff{}']) {
    assert.throws(() => p.jsonObject(Buffer.from(bad)));
  }
  assert.throws(() => p.jsonObject(Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])));
});

test('names that every object has are no keys', () => {
  const none = { publicKeys: new Map(), appId: 'a', hwid: 'b' };
  const answer = { pass: 'AAAA', sig: 'A'.repeat(86), kid: 'constructor' };
  assert.equal(p.openPass(answer, none).reason, 'unknown_key');
  assert.equal(p.openPass({ ...answer, kid: '__proto__' }, none).reason, 'unknown_key');
});

test('a counter over 2^53 keeps every digit', async () => {
  const [key, session] = [Buffer.alloc(32, 7), Buffer.alloc(32, 8)];
  const [a, b] = await Promise.all([2n ** 53n, 2n ** 53n + 1n].map((n) => p.encodeRequest(key, session, n, Buffer.from('x'))));
  assert.equal(a.readBigUInt64BE(33), 2n ** 53n);
  assert.equal(b.readBigUInt64BE(33), 2n ** 53n + 1n);
});

/** An answer the way a server makes it. */
function answerOf(plain, counter) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const [s2c, sessionId, count] = [crypto.randomBytes(32), crypto.randomBytes(32), Buffer.alloc(8)];
  count.writeBigUInt64BE(counter);
  const c = crypto.createCipheriv('chacha20-poly1305', s2c, Buffer.concat([Buffer.alloc(4), count]), { authTagLength: 16 });
  c.setAAD(Buffer.concat([Buffer.of(2), sessionId, count]), { plaintextLength: plain.length });
  const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const label = Buffer.from('wardfix/v1/rpc-resp');
  const signature = crypto.sign(null, Buffer.concat([Buffer.of(0, 0, 0, label.length), label, sessionId, count, sealed]), privateKey);
  return [Buffer.concat([Buffer.of(1), count, sealed, signature]), { s2c, sessionId, counter, publicKey: rawPublic(privateKey) }];
}

test('large answers: both ways of checking a signature and both ciphers refuse a changed byte', async () => {
  const plain = crypto.randomBytes(p.PIECE * 2 + 5);
  const [frame, keys] = answerOf(plain, 3n);
  for (const name of ['direct', 'web']) {
    p.useCipher(name);
    try {
      assert.ok((await p.decodeResponse(frame, keys)).equals(plain));
      for (const at of [1, 9, p.PIECE + 50, frame.length - 1]) {
        const bad = Buffer.from(frame);
        bad[at] ^= 1;
        await assert.rejects(p.decodeResponse(bad, keys), IntegrityError);
      }
    } finally {
      p.useCipher('direct');
    }
  }
  assert.equal(await p.cipherWorks(), true);
});

test('a payload longer than a string may be is cut out of the JSON', () => {
  const payload = crypto.randomBytes(3000);
  const plain = Buffer.from(JSON.stringify({ ok: true, message: 'a "quote" and a \\', data: { name: 'x', data: payload.toString('base64') } }));
  const { result, take } = p.answerObject(plain, 1000);
  assert.notEqual(result.data.data.length, 4000);
  assert.ok(p.base64Decode(take(result.data.data)).equals(payload));
  assert.equal(take('something else'), 'something else');
  const small = p.answerObject(plain);
  assert.ok(p.base64Decode(small.take(small.result.data.data)).equals(payload));
  for (const bad of ['AA', 'AA==\n', 'A-_A', 'AB==']) assert.throws(() => p.base64Decode(bad), undefined, bad);
});

test('text to show has no control and no direction characters', () => {
  assert.equal(p.plainText('a\x1b[31m\u202eb\tc\nd\u2066'), 'a[31mb\tc\nd');
  assert.equal(p.plainText({ toString: () => 'x' }), '');
});
