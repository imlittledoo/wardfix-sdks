'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { test } = require('node:test');
const { State, defaultFolder, lock } = require('../lib/state');
const { detectPlatform, rawFingerprint, windows } = require('../lib/device');
const { setup, APP_ID, KEY, TOKEN } = require('./fake');

test('what is on the disk', async (t) => {
  const { open, stateFile, stored } = await setup(t);
  const c = await open();
  await c.license(KEY);
  const text = fs.readFileSync(stateFile, 'utf8');
  assert.ok(text.includes(TOKEN) && !text.includes(KEY));
  assert.deepEqual(Object.keys(stored()).sort(), ['app_id', 'format', 'hwid', 'installation', 'latest_seen', 'offline_pass']);
  assert.deepEqual(fs.readdirSync(path.dirname(stateFile)).filter((n) => n !== 'state.lock'), ['state.json']);
  assert.equal(c.stateError, '');
});

test('only the user may read it: 0600 and 0700, created exclusively', async (t) => {
  const { open, folder } = await setup(t);
  const [modes, { open: realOpen, mkdir }] = [[], fs.promises];
  t.mock.method(fs.promises, 'open', (file, flags, mode) => { if (path.extname(file) === '.tmp') modes.push([flags, mode]); return realOpen(file, flags, mode); });
  t.mock.method(fs.promises, 'mkdir', (dir, options) => { modes.push(options.mode); return mkdir(dir, options); });
  await (await open()).license(KEY);
  assert.ok(modes.length >= 2);
  for (const mode of modes) assert.deepEqual(mode, Array.isArray(mode) ? ['wx', 0o600] : 0o700);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(folder, 'state', APP_ID, 'state.json')).mode & 0o77, 0);
});

test('a disk that is full while writing leaves the old file, and the program goes on from memory', async (t) => {
  const { folder } = await setup(t);
  const state = await new State(folder, APP_ID, 'aa').load();
  await state.change((d) => { d.installed_sequence = 5; });
  const before = fs.readFileSync(state.file, 'utf8');
  const rename = t.mock.method(fs.promises, 'rename', async () => { throw Object.assign(new Error('no space'), { code: 'ENOSPC' }); });
  await state.change((d) => { d.installed_sequence = 9; });
  assert.deepEqual([state.error, state.data.installed_sequence, fs.readFileSync(state.file, 'utf8')], ['ENOSPC', 9, before]);
  assert.equal(fs.readdirSync(state.folder).some((n) => n.endsWith('.tmp')), false);
  rename.mock.restore();
  await state.change(() => {});
  assert.deepEqual([state.error, JSON.parse(fs.readFileSync(state.file)).installed_sequence], ['', 9]);
});

test('the number of the installed release never goes down', async (t) => {
  const { folder } = await setup(t);
  const [a, b] = await Promise.all([1, 2].map(() => new State(folder, APP_ID, 'aa').load()));
  await a.change((d) => { d.installed_sequence = 9; });
  await b.change((d) => { d.latest_seen = 4; });
  assert.equal(b.data.installed_sequence, 9);
});

test('the version installed never becomes older, and one of the wrong kind is not read', async (t) => {
  const { folder } = await setup(t);
  const [a, b] = await Promise.all([1, 2].map(() => new State(folder, APP_ID, 'aa').load()));
  await a.change((d) => { d.installed_version = '1.2.0'; });
  await b.change((d) => { d.latest_seen = 4; });
  assert.equal(b.data.installed_version, '1.2.0');
  const good = { format: 'wardfix/state/v1', app_id: APP_ID, hwid: 'aa' };
  for (const wrong of [5, '', 'not a version', 'x'.repeat(33)]) {
    fs.writeFileSync(a.file, JSON.stringify({ ...good, installed_version: wrong }));
    assert.deepEqual((await new State(folder, APP_ID, 'aa').load()).data, {}, String(wrong));
  }
});

test('a change of the release key that could not be written is not forgotten', async (t) => {
  const { folder } = await setup(t);
  const state = await new State(folder, APP_ID, 'aa').load();
  await state.change((d) => { d.latest_seen = 5; });
  const changes = [{ statement: 'a', signature: 'b' }];
  const rename = t.mock.method(fs.promises, 'rename', async () => { throw Object.assign(new Error('no space'), { code: 'ENOSPC' }); });
  await state.change((d) => { d.key_changes = changes; });
  rename.mock.restore();
  await state.change(() => {});
  assert.deepEqual([state.data.key_changes, JSON.parse(fs.readFileSync(state.file)).key_changes], [changes, changes]);
  await state.change((d) => { d.key_changes = []; }); // the ones on the disk were not genuine
  assert.deepEqual(state.data.key_changes, []);
});

test('three programs write at the same time', async (t) => {
  const { folder } = await setup(t);
  const code = `
    const { State } = require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'state'))});
    (async () => {
      const state = await new State(${JSON.stringify(folder)}, ${JSON.stringify(APP_ID)}, 'aa').load();
      for (let i = 0; i < 25; i += 1) {
        await state.change((d) => { d.latest_seen = (d.latest_seen ?? 0) + 1; });
        if (state.error) { console.log(state.error); process.exit(1); }
      }
    })();`;
  const results = await Promise.all([1, 2, 3].map(() => new Promise((resolve) => {
    const child = spawn(process.execPath, ['-e', code]);
    let said = '';
    child.stdout.on('data', (d) => { said += d; });
    child.stderr.on('data', (d) => { said += d; });
    child.on('close', (status) => resolve([status, said]));
  })));
  assert.deepEqual(results, [[0, ''], [0, ''], [0, '']]);
  const state = await new State(folder, APP_ID, 'aa').load();
  assert.equal(state.data.latest_seen, 75, 'without a lock some of them would be lost');
});

test('the lock keeps others out and ends with the process that holds it', async (t) => {
  const { folder } = await setup(t);
  const file = path.join(folder, 'x.lock');
  const release = await lock(file, 0);
  assert.equal(await lock(file, 50), null);
  await release();
  const child = spawn(process.execPath, ['-e', `
    require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'state'))}).lock(${JSON.stringify(file)}, 0).then(() => { console.log('held'); setInterval(() => {}, 1000); });`]);
  await new Promise((resolve) => { child.stdout.once('data', resolve); });
  assert.equal(await lock(file, 50), null);
  child.kill('SIGKILL');
  await new Promise((resolve) => { child.on('close', resolve); });
  const again = await lock(file, 1000);
  assert.notEqual(again, null);
  await again();
});

test('a lock that nobody gives back is no reason to stop', async (t) => {
  const { folder } = await setup(t);
  const state = await new State(folder, APP_ID, 'aa').load();
  await state.change((d) => { d.latest_seen = 1; });
  const release = await lock(path.join(state.folder, 'state.lock'), 0);
  const started = performance.now();
  await state.change((d) => { d.latest_seen = 2; });
  assert.ok(performance.now() - started < 4000);
  assert.deepEqual([state.error, JSON.parse(fs.readFileSync(state.file)).latest_seen], ['', 2]);
  await release();
});

test('a file that is too large or holds the wrong things is no reason to stop', async (t) => {
  const { folder } = await setup(t);
  const good = { format: 'wardfix/state/v1', app_id: APP_ID, hwid: 'aa', latest_seen: 5 };
  const file = path.join(folder, APP_ID, 'state.json');
  fs.mkdirSync(path.dirname(file));
  const read = async (text) => { fs.writeFileSync(file, text); return (await new State(folder, APP_ID, 'aa').load()).data; };
  assert.deepEqual(await read(JSON.stringify(good)), { latest_seen: 5 });
  assert.deepEqual(await read(JSON.stringify({ ...good, more: 'x'.repeat(2 ** 20) })), {});
  const changes = [{ statement: 'a', signature: 'b' }];
  assert.deepEqual(await read(JSON.stringify({ ...good, hwid: 'bb', installed_sequence: 5, key_changes: changes })), { key_changes: changes });
  const real = fs.promises.open;
  fs.writeFileSync(file, JSON.stringify(good));
  const open = t.mock.method(fs.promises, 'open', async (...args) => {
    const handle = await real(...args);
    handle.stat = async () => ({ isFile: () => false, size: 0 }); // a link to a device
    return handle;
  });
  assert.deepEqual((await new State(folder, APP_ID, 'aa').load()).data, {});
  open.mock.restore();
  assert.deepEqual(await read('{"format":"wardfix/state/v1","app_id":"' + APP_ID + '","hwid":"aa","latest_seen":5.0,"__proto__":{"installed_sequence":3}}'), {});
});

test('the usual folder of each system', () => {
  const home = { win32: 'C:\\Users\\ann', darwin: '/Users/ann', linux: '/home/ann' };
  const of = (system, env = {}) => defaultFolder(system, env, home[system]);
  assert.equal(of('win32'), 'C:\\Users\\ann\\AppData\\Local\\Wardfix');
  assert.equal(of('win32', { LOCALAPPDATA: 'D:\\Local' }), 'D:\\Local\\Wardfix');
  assert.equal(of('darwin'), '/Users/ann/Library/Application Support/Wardfix');
  assert.equal(of('linux'), '/home/ann/.local/state/wardfix');
  assert.equal(of('linux', { XDG_STATE_HOME: '/data' }), '/data/wardfix');
  assert.equal(of('linux', { XDG_STATE_HOME: 'relative' }), '/home/ann/.local/state/wardfix');
  assert.equal(of('linux', { WARDFIX_STATE_DIR: ' elsewhere ' }), 'elsewhere');
  assert.equal(defaultFolder('linux', {}, ''), null);
});

test('the name of the system and the fingerprint', async () => {
  assert.deepEqual([['win32', 'x64'], ['win32', 'ia32'], ['linux', 'arm64'], ['linux', 'ia32'], ['darwin', 'arm64'], ['freebsd', 'x64']].map((a) => detectPlatform(...a)),
    ['windows-x64', 'windows-x86', 'linux-arm64', 'other', 'macos-arm64', 'other']);
  const [a, b] = [await rawFingerprint(), await rawFingerprint()];
  assert.ok(a.equals(b) && a.length > 10);
  if (process.platform === 'win32') assert.match(a.toString(), /^guid:[0-9a-f-]{36}\|cpu:Identifier:[^|]+\|cpu:ProcessorNameString:[^|]+\|vol:[0-9a-f]{8}$/i);
  const without = async (...missing) => (await windows(async (key, name) => (missing.includes(name) ? '' : name))).filter((part) => !part.startsWith('vol:'));
  assert.deepEqual(await without(), ['guid:MachineGuid', 'cpu:Identifier:Identifier', 'cpu:ProcessorNameString:ProcessorNameString']);
  assert.deepEqual(await without('Identifier'), ['guid:MachineGuid', 'cpu:ProcessorNameString:ProcessorNameString']);
  assert.deepEqual(await without('MachineGuid'), []);
});
