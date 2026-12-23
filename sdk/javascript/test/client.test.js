'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { inspect } = require('node:util');
const { test } = require('node:test');
const clock = require('../lib/clock');
const { sdk, setup, until, cut, refusal, DAY, KEY, TOKEN } = require('./fake');

const moveClock = (t, seconds) => { t.after(() => { clock.offset = 0; }); clock.offset = seconds; };

// --- sign-in and calls ------------------------------------------------------------------------------------------------

test('sign-in, values, a payload, a proxy call', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  assert.equal(c.user, null);
  const user = await c.license(KEY);
  assert.deepEqual([user.username, user.level, user.offline, user.hasLevel(2), user.hasLevel(3), user.tier('Pro').active, user.tier('x')], ['Muster', 2, false, true, false, true, undefined]);
  assert.ok(c.authenticated && c.user === user && c.app.name === 'Muster' && c.noticesWaiting === 1 && Math.abs(c.serverTime - Date.now() / 1000) < 5);
  assert.deepEqual(fake.named('license'), [{ key: KEY, platform: 'windows-x64' }]);
  fake.answers['var.get'] = () => ({ value: 'hello' });
  fake.answers['payload.get'] = () => ({ data: Buffer.from('payload').toString('base64') });
  fake.answers['proxy.call'] = (q) => ({ status: 201, content_type: 'application/json', body: Buffer.from(JSON.stringify(q.params)).toString('base64') });
  assert.equal(await c.getVar('motd'), 'hello');
  assert.equal((await c.getPayload('core')).toString(), 'payload');
  const answer = await c.call('quote', { symbol: 'ACME' });
  assert.deepEqual([answer.status, answer.json()], [201, { symbol: 'ACME' }]);
  fake.answers['payload.get'] = () => ({ data: 'not base64!' });
  await assert.rejects(c.getPayload('core'), sdk.IntegrityError);
});

test('a payload larger than one piece arrives complete', async (t) => {
  const { fake, open } = await setup(t);
  const big = Buffer.alloc(5 * 1024 * 1024 + 1, 'abc');
  fake.answers['payload.get'] = () => ({ data: big.toString('base64') });
  const c = await open({ timeoutMs: 10_000 });
  await c.license(KEY);
  assert.ok((await c.getPayload('big')).equals(big));
});

test('many calls at once never use a number twice', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  fake.answers['var.get'] = async (q) => { await new Promise((r) => { setTimeout(r, Math.random() * 5); }); return { value: q.name }; };
  const names = Array.from({ length: 20 }, (_, i) => `v${i}`);
  assert.deepEqual(await Promise.all(names.map((n) => c.getVar(n))), names);
  assert.deepEqual([...fake.sessions.values()][0].counters, Array.from({ length: 21 }, (_, i) => BigInt(i + 1)));
});

test('the number also grows after an error, and an answer for another number is refused', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  let broken = 1;
  fake.before = (q, a) => { if (broken-- > 0) { a.writeHead(500).end(); return true; } return false; };
  await assert.rejects(c.log('x'), sdk.NetworkError);
  await c.log('y');
  assert.deepEqual([...fake.sessions.values()][0].counters, [1n, 3n]);
  let first = null;
  fake.after = (data) => (first ??= data);
  await c.check();
  await assert.rejects(c.check(), sdk.IntegrityError);
  assert.equal(c.authenticated, false);
});

test('a session that is over is renewed once with the same details', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.login('Muster', 'password');
  fake.sessions.clear();
  await c.log('x');
  assert.equal(fake.named('login').length, 2);
  assert.ok(c.authenticated);
  fake.before = (q, a) => { if (q.url.endsWith('rpc')) { a.writeHead(401).end(); return true; } return false; };
  await assert.rejects(c.log('x'), sdk.SessionExpiredError);
});

test('a slow typist: the session without a sign-in is gone, so there is a new one', async (t) => {
  const { fake, open } = await setup(t);
  fake.answers.license = refusal('INVALID_KEY');
  const c = await open();
  await assert.rejects(c.license(KEY), { name: 'AuthError', code: 'INVALID_KEY', message: 'no' });
  fake.answers.license = () => ({ ok: false, code: 'INVALID_KEY', message: 'no\u001b[2J\u202e!', data: {} }); // a terminal would obey this
  await assert.rejects(c.license(KEY), { code: 'INVALID_KEY', message: 'no[2J!' });
  fake.sessions.clear();
  fake.answers.license = (_, s) => fake.signIn(s);
  assert.equal((await c.license(KEY)).level, 2);
});

test('a second person who mistypes does not leave the first one signed in', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open({ heartbeatMs: 40 });
  await c.license(KEY);
  fake.sessions.clear();
  fake.answers.login = refusal('INVALID_CREDENTIALS');
  fake.answers.check = refusal('BUSY');
  await assert.rejects(c.login('other', 'wrong'), sdk.AuthError);
  await new Promise((r) => { setTimeout(r, 150); });
  assert.equal(c.authenticated, false);
  assert.equal(fake.named('license').length, 1);
});

test('a copy of the process does not use the session', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  const real = Object.getOwnPropertyDescriptor(process, 'pid');
  Object.defineProperty(process, 'pid', { value: process.pid + 1, configurable: true });
  t.after(() => Object.defineProperty(process, 'pid', real));
  await c.log('x');
  assert.deepEqual([...fake.sessions.values()].map((s) => s.counters.length), [1, 2]);
});

// --- offline ---------------------------------------------------------------------------------------------------------------

test('the pass carries the program over a restart', async (t) => {
  const { fake, open } = await setup(t);
  await (await open()).license(KEY);
  fake.before = cut;
  const c = await open();
  const user = await c.license(KEY);
  assert.ok(user.offline && c.offline && c.authenticated && user.hasLevel(2) && user.tier('Pro').active);
  const status = c.offlineStatus();
  assert.ok(status.usable && status.reason === 'valid' && status.secondsLeft > 13 * DAY && status.secondsLeft <= 14 * DAY && status.level === 2);
  // Another call needs the server. That it fails does not end the offline access.
  await assert.rejects(c.getVar('x'), sdk.NetworkError);
  assert.ok(c.authenticated && c.offline);
});

test('without a connection a wrong name is refused, but a password cannot be checked', async (t) => {
  const { fake, open } = await setup(t);
  await (await open()).login('Muster', 'right');
  fake.before = cut;
  assert.ok((await (await open()).login('muster', 'wrong')).offline); // SPEC.md says so openly
  await assert.rejects((await open()).login('somebody', 'right'), { name: 'NetworkError', offline: 'other_user' });
  await assert.rejects((await open()).register('Muster', 'password', KEY), sdk.NetworkError);
});

test('BUSY is no verdict, a refusal is one', async (t) => {
  const { fake, open, stored } = await setup(t);
  const c = await open();
  await c.license(KEY);
  fake.answers.check = refusal('BUSY');
  assert.ok((await c.check()).offline);
  fake.answers.check = refusal('USER_BANNED');
  await assert.rejects(c.check(), { code: 'USER_BANNED' });
  assert.ok(!c.authenticated && c.offlineStatus().reason === 'no_pass' && !('offline_pass' in stored()));
});

test('a company that switches offline use off takes the pass back', async (t) => {
  const { fake, open, stored } = await setup(t);
  const c = await open();
  await c.license(KEY);
  fake.offlineDays = 0;
  await c.check();
  assert.ok(c.offlineStatus().reason === 'no_pass' && !('offline_pass' in stored()));
});

test('a clock that ran ahead is put right by the server', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  fake.before = cut;
  moveClock(t, 5 * DAY);
  assert.ok((await c.check()).offline);
  clock.offset = 0;
  assert.equal(c.offlineStatus().reason, 'clock_turned_back');
  fake.before = () => false;
  await c.check();
  assert.equal(c.offlineStatus().reason, 'valid');
});

test('the connection breaks between handshake and sign-in: the pass helps, and the next check signs in', async (t) => {
  const { fake, open } = await setup(t);
  await (await open()).license(KEY);
  fake.before = (q) => q.url.endsWith('rpc') && cut(q);
  const c = await open();
  assert.ok((await c.license(KEY)).offline);
  fake.before = () => false;
  assert.equal((await c.check()).offline, false);
  fake.answers.check = refusal('NOT_AUTHENTICATED');
  await assert.rejects(c.check(), { code: 'NOT_AUTHENTICATED' });
  assert.equal(c.offlineStatus().reason, 'valid', 'this answer says nothing about the customer');
});

test('the answer to a sign-in gets lost: the next attempt has a new session', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  fake.answers.license = (_, s) => (s.in ? { ok: false, code: 'ALREADY_AUTHENTICATED' } : fake.signIn(s));
  let lost = 1;
  fake.after = (data) => (lost-- > 0 ? Buffer.alloc(5 * 1024 * 1024) : data);
  await assert.rejects(c.license(KEY), sdk.NetworkError);
  assert.equal((await c.license(KEY)).level, 2);
});

test('forget removes what belongs to a person; logout keeps the pass', async (t) => {
  const { open, stored } = await setup(t);
  const c = await open();
  await c.license(KEY);
  await c.logout();
  assert.ok(!c.authenticated && 'offline_pass' in stored());
  await c.forget();
  assert.ok(!('offline_pass' in stored()) && !('installation' in stored()));
});

// --- heartbeat ------------------------------------------------------------------------------------------------------------------

test('the heartbeat ends access once, and survives a handler that fails', async (t) => {
  const { fake, open } = await setup(t);
  const [reasons, warnings] = [[], []];
  const listen = (w) => warnings.push(w.message);
  process.on('warning', listen);
  t.after(() => process.off('warning', listen));
  const c = await open({ heartbeatMs: 30, onInvalid: async (reason) => { reasons.push(reason); throw new RangeError(`a mistake with ${KEY}`); } });
  await c.license(KEY);
  await until(() => fake.named('check').length > 2);
  assert.deepEqual(reasons, []);
  fake.answers.check = refusal('KEY_BANNED');
  await until(() => warnings.length);
  const seen = fake.named('check').length;
  await new Promise((r) => { setTimeout(r, 150); });
  assert.deepEqual([reasons, warnings, c.authenticated, fake.named('check').length], [['KEY_BANNED'], ['onInvalid failed: RangeError'], false, seen]);
});

test('three failures in a row without a pass end access; RATE_LIMITED never does', async (t) => {
  const { fake, open } = await setup(t);
  fake.offlineDays = 0;
  const reasons = [];
  const c = await open({ heartbeatMs: 20, onInvalid: (r) => reasons.push(r) });
  await c.license(KEY);
  fake.answers.check = refusal('RATE_LIMITED', { retry_after: 5 });
  await until(() => fake.named('check').length > 5);
  assert.deepEqual(reasons, []);
  let tries = 0;
  fake.before = (q) => { tries += 1; return cut(q); };
  await until(() => reasons.length);
  assert.deepEqual([reasons, tries], [['NETWORK'], 3]);
});

test('failures from before the computer slept do not count', async (t) => {
  const { fake, open } = await setup(t);
  fake.offlineDays = 0;
  const reasons = [];
  const c = await open({ heartbeatMs: 100, onInvalid: (r) => reasons.push(r) });
  await c.license(KEY);
  let tries = 0;
  t.after(() => { clock.offset = 0; });
  fake.before = (q) => {
    tries += 1;
    if (tries === 2) setTimeout(() => { clock.offset = 100_000; }, 40); // after this check has failed, before the next one
    return tries <= 4 && cut(q);
  };
  // Two failures, a long sleep, two failures, a good answer: nobody is thrown out.
  await until(() => fake.named('check').length > 0);
  assert.deepEqual(reasons, []);
});

test('no heartbeat goes on after logout, and close can be called twice', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open({ heartbeatMs: 20 });
  await c.license(KEY);
  await c.logout();
  const calls = fake.calls.length;
  await new Promise((r) => { setTimeout(r, 100); });
  assert.equal(fake.calls.length, calls);
  assert.equal(c.close(), c.close());
  await c.close();
  await assert.rejects(c.license(KEY), { name: 'SDKError' });
});

// --- the end of the process -----------------------------------------------------------------------------------------------------

/** Runs `code` in a process of its own. `client` and `KEY` are there. */
async function program(fake, folder, code, options = '') {
  const child = spawn(process.execPath, ['-e', `
    const { Client } = require(${JSON.stringify(path.join(__dirname, '..'))});
    const KEY = ${JSON.stringify(KEY)};
    (async () => {
      const client = await Client.open({ config: ${JSON.stringify(fake.config())}, version: '1.0.0', stateDir: ${JSON.stringify(folder)}, fingerprint: 'x', clientHash: null, ${options} });
      ${code}
    })();`]);
  let said = '';
  child.stdout.on('data', (d) => { said += d; });
  child.stderr.on('data', (d) => { said += d; });
  const started = performance.now();
  const status = await new Promise((resolve) => { child.on('close', resolve); });
  return { status, said, ms: performance.now() - started };
}

test('a program that has nothing left to do ends, in spite of the heartbeat, and signs out', async (t) => {
  const { fake, folder } = await setup(t);
  const { status, said, ms } = await program(fake, folder, 'await client.license(KEY); console.log("done");');
  assert.deepEqual([status, said], [0, 'done\n']);
  assert.ok(ms < 8000);
  assert.equal(fake.named('logout').length, 1);
});

test('a program waits for a call it made, and ends soon after a silent server', async (t) => {
  const { fake, folder } = await setup(t);
  fake.before = () => true; // accepts and never answers
  const { status, said, ms } = await program(fake, folder, 'await client.license(KEY).catch((e) => console.log(e.name, e.offline));', 'timeoutMs: 500');
  assert.deepEqual([status, said], [0, 'NetworkError no_pass\n']);
  assert.ok(ms < 8000);
});

test('without a handler the end of access ends the process with status 1', async (t) => {
  const { fake, folder } = await setup(t);
  fake.answers.check = refusal('USER_BANNED');
  const { status } = await program(fake, folder, 'await client.license(KEY); setInterval(() => {}, 1000);', 'heartbeatMs: 50');
  assert.equal(status, 1);
});

test('close does not wait for a call that hangs', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open({ timeoutMs: 60_000 });
  await c.license(KEY);
  let arrived = false;
  fake.before = () => { arrived = true; return true; };
  const hanging = assert.rejects(c.log('x'), sdk.NetworkError);
  await until(() => arrived);
  const started = performance.now();
  await c.close();
  await hanging;
  assert.ok(performance.now() - started < 9000);
});

// --- what must never be said ------------------------------------------------------------------------------------------------------

test('no secret in errors, objects, JSON or the debug log of Node', async (t) => {
  const { fake, open, folder } = await setup(t);
  const said = [];
  const note = (thing) => said.push(inspect(thing, { depth: 9, showHidden: true }), String(thing?.stack ?? thing), JSON.stringify(thing) ?? '', JSON.stringify({ ...thing }));
  const attempt = async (action) => note(await Promise.resolve().then(action).catch((error) => error));
  const c = await open();
  await attempt(() => c.license(KEY));
  await attempt(() => c.login('Muster', 'my-password'));
  await attempt(() => c.login('Muster', { oops: 'my-password' }));
  const update = await c.checkUpdate();
  note(update);
  note(c);
  fake.download = (q, a) => { a.writeHead(500).end(); };
  await attempt(() => c.downloadUpdate(update, { folder: path.join(folder, 'd') }));
  await attempt(() => c.downloadUpdate({ ...update }));
  fake.answers.license = refusal('SUBSCRIPTION_EXPIRED', { installation: { id: 'd'.repeat(26), token: TOKEN }, notices: 1, security_release: fake.offer() });
  await attempt(async () => (await open()).license(KEY));
  fake.before = cut;
  await attempt(async () => (await open({ stateDir: null })).license(KEY));
  await attempt(() => c.downloadUpdate(update, { folder: path.join(folder, 'd') }));
  await attempt(() => open({ proxy: 'socks5://me:my-password@proxy' }));
  fake.before = () => false;
  fake.download = null;
  fake.answers.license = (_, s) => fake.signIn(s);
  const child = spawn(process.execPath, ['-e', `
    const { Client } = require(${JSON.stringify(path.join(__dirname, '..'))});
    (async () => {
      const client = await Client.open({ config: ${JSON.stringify(fake.config())}, version: '1.0.0', stateDir: ${JSON.stringify(path.join(folder, 'other'))}, fingerprint: 'x' });
      await client.license(process.env.THE_KEY);
      await client.downloadUpdate(await client.checkUpdate());
      await client.close();
      console.log('all done');
    })();`], { env: { ...process.env, THE_KEY: KEY, NODE_DEBUG: 'http,https,net,tls,stream,fetch,undici,timer', NODE_DEBUG_NATIVE: '' } });
  let log = '';
  child.stdout.on('data', (d) => { log += d; });
  child.stderr.on('data', (d) => { log += d; });
  await new Promise((resolve) => { child.on('close', resolve); });
  assert.match(log, /all done/);
  assert.match(log, /HTTP \d+:/, 'the debug log is on');
  const all = said.join('\n') + log;
  assert.ok(said.length > 30);
  for (const secret of [KEY, 'my-password', TOKEN, 'secret-link']) assert.equal(all.includes(secret), false, secret);
});

// --- settings -------------------------------------------------------------------------------------------------------------------------

test('wrong settings are an SDKError before anything is sent', async (t) => {
  const { fake, open } = await setup(t);
  for (const config of [
    { server_url: 'http://license.example.com' }, { server_url: 'https:///x' }, { server_url: 'https://user:pass@example.com' }, { server_url: 5 }, { app_id: '../../x' }, { owner_id: '' },
    { public_keys: [] }, { public_keys: [{ kid: 'k1', key: 'AAAA' }] }, { public_keys: [null] }, { release_public_key: 'AAAA' }, { release_public_key: 'not base64!' },
    { channel: 'nightly' }, { protocol: 2 }, { protocol: '1' }]) {
    await assert.rejects(open({ config }), { name: 'SDKError' }, JSON.stringify(config));
  }
  for (const version of [undefined, '', '1.0 beta', '1.0\n', 'x'.repeat(33), '1.0/2', 'é', 1]) await assert.rejects(open({ version }), { name: 'SDKError' });
  for (const options of [{ heartbeatMs: 2 ** 31 }, { heartbeatMs: -1 }, { heartbeatMs: NaN }, { timeoutMs: 0 }, { timeoutMs: '5' }, { platform: 'a b' }, { onInvalid: 1 }, { onInvalidd: () => {} },
    { stateDir: '' }, { clientHash: 'x' }, { caFile: 'missing.pem' }, { proxy: 'ftp://x' }, { fingerprint: 5 }]) {
    await assert.rejects(open(options), { name: 'SDKError' }, JSON.stringify(options));
  }
  await assert.rejects(sdk.Client.open({ config: 'missing.json', version: '1' }), { name: 'SDKError' });
  assert.throws(() => new sdk.Client(), TypeError);
  assert.equal(fake.calls.length + fake.sessions.size, 0);
});

test('a configuration from a file; WARDFIX_DOMAIN names another server', async (t) => {
  const { fake, open, folder } = await setup(t);
  const file = path.join(folder, 'sdk-config.json');
  const { release_public_key: _key, channel: _channel, ...config } = fake.config({ server_url: 'https://license.example.com' });
  fs.writeFileSync(file, JSON.stringify(config));
  process.env.WARDFIX_DOMAIN = `localhost:${fake.port}`;
  t.after(() => { delete process.env.WARDFIX_DOMAIN; });
  const c = await sdk.Client.open({ config: file, version: '1.0.0', stateDir: null, heartbeatMs: 0, fingerprint: 'x', clientHash: null });
  assert.equal((await c.license(KEY)).level, 2);
  assert.equal(c.channel, 'stable');
  await assert.rejects(c.checkUpdate(), { name: 'UpdateError', code: 'NO_RELEASE_KEY' });
  await c.close();
  assert.ok((await open({ config: { domain: `127.0.0.1:${fake.port}`, server_url: undefined } })).hwid);
});
