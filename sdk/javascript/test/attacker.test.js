'use strict';
/** The whole client against somebody who controls the server, the network, the state file or the file server. */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { sdk, p, setup, cut, rawPublic, KEY, CONTENT, DAY } = require('./fake');

const updateError = (code) => ({ name: 'UpdateError', code });
const newKey = () => crypto.generateKeyPairSync('ed25519').privateKey;
const saved = (folder) => fs.readdirSync(folder, { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name !== 'wardfix-download.lock');

test('the server offers an update the company did not sign', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  const genuine = fake.releaseKey;
  const id = p.keyId(rawPublic(genuine));
  fake.releaseKey = newKey();
  await assert.rejects(c.checkUpdate(), updateError('WRONG_KEY'));
  fake.manifest = { key_id: id };
  fake.answers['release.latest'] = () => ({ release: { ...fake.offer(), key_id: id }, key_changes: [] });
  await assert.rejects(c.checkUpdate(), updateError('BAD_SIGNATURE'));
  fake.releaseKey = genuine;
  assert.equal((await c.checkUpdate()).version, '1.0.1', 'the same document with the right signature is fine');
});

test('the server offers a release that is older than the installed one', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.reportUpdate(await c.checkUpdate(), 'installed');
  fake.manifest = { sequence: 6 };
  await assert.rejects(c.checkUpdate(), updateError('OLDER_VERSION'));
  await assert.rejects((await open()).checkUpdate(), updateError('OLDER_VERSION'), 'also after the next start');
  fake.manifest = { sequence: 8, version: '0.9.9' };
  await assert.rejects(c.checkUpdate(), updateError('OLDER_VERSION'));
});

test('the server goes on showing a release whose signature has run out', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  for (const version of ['1.0.1', '1.0.0']) {
    fake.manifest = { version, expires_at: fake.now() - 1 };
    await assert.rejects(c.checkUpdate(), updateError('EXPIRED_MANIFEST'), version);
  }
});

test('the file server sends another file of the same size', async (t) => {
  const { fake, open, folder } = await setup(t);
  const [c, d] = [await open(), path.join(folder, 'd')];
  const update = await c.checkUpdate();
  const other = Buffer.from(CONTENT);
  other[other.length - 1] ^= 1;
  fake.download = (_q, a) => a.end(other);
  await assert.rejects(c.downloadUpdate(update, { folder: d }), updateError('WRONG_HASH'));
  assert.deepEqual(saved(d), []);
  assert.deepEqual(fake.named('update.result').map((q) => [q.state, q.detail]), [['failed', 'WRONG_HASH']]);
  fake.download = null;
  const file = await c.downloadUpdate(update, { folder: d });
  await c.verifyFile(file, update);
  fs.writeFileSync(file, other);
  await assert.rejects(c.verifyFile(file, update), updateError('WRONG_HASH'));
  assert.ok(fs.readFileSync(await c.downloadUpdate(update, { folder: d })).equals(CONTENT), 'a changed file is not taken as the finished one');
});

test('a server key that makes the shared secret zero', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  for (const point of ['00'.repeat(32), `01${'00'.repeat(31)}`, 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800']) {
    fake.init = (body) => {
      const answer = Buffer.from(JSON.stringify({ ok: true, session_id: p.b64u(crypto.randomBytes(32)), server_pub: p.b64u(Buffer.from(point, 'hex')),
        server_nonce: p.b64u(crypto.randomBytes(32)), server_time: fake.now(), app: {} }));
      const nonce = p.b64uDecode(JSON.parse(body).client_nonce);
      const lp = (data) => { const n = Buffer.alloc(4); n.writeUInt32BE(data.length); return Buffer.concat([n, data]); };
      const sig = crypto.sign(null, Buffer.concat([Buffer.from('wardfix/v1/init-resp'), nonce, answer].map(lp)), fake.key);
      return [200, Buffer.from(JSON.stringify({ v: 1, kid: 'k1', body: p.b64u(answer), sig: p.b64u(sig) }))];
    };
    await assert.rejects(c.license(KEY), { name: 'IntegrityError', message: 'the key of the server is not usable' }, point);
  }
  assert.deepEqual([fake.calls, c.authenticated], [[], false]);
});

test('an impostor with another key gets no license key, and the offline pass does not help after that', async (t) => {
  const { fake, open } = await setup(t);
  await (await open()).license(KEY);
  const c = await open();
  assert.ok(c.offlineStatus().usable);
  fake.key = newKey();
  const before = fake.calls.length;
  await assert.rejects(c.license(KEY), sdk.IntegrityError);
  assert.deepEqual([fake.calls.length, c.authenticated], [before, false]);
});

test('an answer with a signature of somebody else ends the access', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  // Right in every other way: somebody who knows the keys of the session, but not the key of the server.
  fake.after = (data) => Buffer.concat([data.subarray(0, -64), crypto.sign(null, data.subarray(0, -64), newKey())]);
  await assert.rejects(c.check(), sdk.IntegrityError);
  assert.equal(c.authenticated, false);
});

test('a pass in the state file that the user improved', async (t) => {
  const { fake, open, stateFile, stored } = await setup(t);
  await (await open()).license(KEY);
  fake.before = cut;
  assert.ok((await (await open()).license(KEY)).offline, 'the genuine one works');
  const state = stored();
  const document = JSON.parse(p.b64uDecode(state.offline_pass.pass));
  const better = Buffer.from(JSON.stringify({ ...document, valid_until: document.valid_until + 1000 * DAY }));
  for (const sig of [state.offline_pass.sig, p.b64u(crypto.sign(null, p.signedMessage('offline', better), newKey()))]) {
    fs.writeFileSync(stateFile, JSON.stringify({ ...state, offline_pass: { ...state.offline_pass, pass: p.b64u(better), sig } }));
    await assert.rejects((await open()).license(KEY), { name: 'NetworkError', offline: 'no_pass' });
  }
});
