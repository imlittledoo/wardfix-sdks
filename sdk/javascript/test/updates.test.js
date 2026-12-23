'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { monitorEventLoopDelay } = require('node:perf_hooks');
const { test } = require('node:test');
const { limits } = require('../lib/download');
const { hashFile } = require('../lib/device');
const { sdk, setup, until, cut, refusal, APP_ID, KEY, TOKEN, CONTENT, DAY } = require('./fake');

const files = (folder) => (fs.existsSync(folder) ? fs.readdirSync(folder, { recursive: true, withFileTypes: true }) : [])
  .filter((e) => e.isFile() && e.name !== 'wardfix-download.lock').map((e) => e.name).sort();
const updateError = (code) => ({ name: 'UpdateError', code });

test('from the check to the report of the next version', async (t) => {
  const { fake, open, folder, stored } = await setup(t);
  const c = await open();
  await c.license(KEY);
  const update = await c.checkUpdate();
  assert.deepEqual([update.version, update.security, update.canDownload, update.notes, update.fileName], ['1.0.1', true, true, 'ab', 'setup.exe']);
  const seen = [];
  const file = await c.downloadUpdate(update, { onProgress: (done, total) => seen.push([done, total]) });
  assert.ok(fs.readFileSync(file).equals(CONTENT) && path.basename(file) === 'setup.exe' && file.startsWith(path.join(folder, 'state', APP_ID, 'downloads')));
  assert.deepEqual(seen.at(-1), [CONTENT.length, CONTENT.length]);
  await c.verifyFile(file, update);
  assert.equal(await c.downloadUpdate(update), file);
  assert.equal(fake.ranges.length, 1, 'a good file is not fetched again');
  await c.close();
  const next = await open({ version: '1.0.1' });
  await next.license(KEY);
  assert.equal(fake.named('update.result').at(-1).state, 'installed');
  assert.equal(await next.checkUpdate(), null);
  assert.equal(stored().installed_sequence, 7);
});

test('a report that cannot be delivered is sent at the next contact', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  await c.license(KEY);
  const update = await c.checkUpdate();
  fake.before = cut;
  assert.equal(await c.reportUpdate(update, 'failed', 'x'.repeat(500)), false);
  fake.before = () => false;
  await (await open()).license(KEY);
  assert.deepEqual(fake.named('update.result'), [{ release_id: 'e'.repeat(26), state: 'failed', detail: 'x'.repeat(200) }]);
  await assert.rejects(c.reportUpdate(update, 'exploded'), TypeError);
});

test('without a sign-in: a session of its own, and the token once there is one', async (t) => {
  const { fake, open } = await setup(t);
  await (await open()).checkUpdate();
  assert.equal('installation' in fake.named('release.latest')[0], false);
  assert.equal([...fake.sessions.values()][0].update, true);
  await (await open()).license(KEY);
  await (await open()).checkUpdate('ANOTHER');
  assert.deepEqual(fake.named('release.latest').at(-1), { platform: 'windows-x64', channel: 'stable', key: 'ANOTHER', installation: TOKEN });
});

test('a token the server does not know is thrown away', async (t) => {
  const { fake, open, stored } = await setup(t);
  await (await open()).license(KEY);
  fake.answers['notice.list'] = refusal('INSTALLATION_UNKNOWN');
  await assert.rejects((await open()).notices(), { code: 'INSTALLATION_UNKNOWN' });
  assert.equal('installation' in stored(), false);
});

test('after the license ran out the update named in the refusal is offered, and the error holds no token', async (t) => {
  const { fake, open } = await setup(t);
  const fix = fake.offer();
  fake.answers.license = refusal('SUBSCRIPTION_EXPIRED', { installation: { id: 'd'.repeat(26), token: TOKEN }, notices: 2, security_release: fix });
  fake.answers['release.latest'] = () => {
    fake.manifest = { version: '1.1.0', sequence: 9 };
    return { release: { ...fake.offer(), download: null, download_refused: 'LICENSE_EXPIRED' }, key_changes: [], server_time: fake.now() };
  };
  const c = await open();
  await assert.rejects(c.license(KEY), (e) => e.code === 'SUBSCRIPTION_EXPIRED' && !('installation' in e.data) && !('security_release' in e.data));
  assert.equal(c.noticesWaiting, 2);
  const update = await c.checkUpdate();
  assert.deepEqual([update.version, update.canDownload], ['1.0.1', true]);
});

test('no space before and during the download', async (t) => {
  const { open, folder } = await setup(t);
  const [c, d] = [await open(), path.join(folder, 'd')];
  const update = await c.checkUpdate();
  const statfs = t.mock.method(fs.promises, 'statfs', async () => ({ bavail: 10n, bsize: 100n }));
  await assert.rejects(c.downloadUpdate(update, { folder: d }), updateError('DISK_FULL'));
  statfs.mock.restore();
  const { open: realOpen } = fs.promises;
  const failing = (code) => t.mock.method(fs.promises, 'open', async (file, ...rest) => {
    const handle = await realOpen(file, ...rest);
    if (file.endsWith('.part')) handle.sync = async () => { throw Object.assign(new Error('x'), { code }); };
    return handle;
  });
  let broken = failing('ENOSPC');
  await assert.rejects(c.downloadUpdate(update, { folder: d }), updateError('DISK_FULL'));
  assert.deepEqual(files(d), []);
  broken.mock.restore();
  broken = failing('EIO');
  await assert.rejects(c.downloadUpdate(update, { folder: d }), updateError('CANNOT_WRITE'));
  broken.mock.restore();
  fs.writeFileSync(path.join(folder, 'file'), 'in the way');
  await assert.rejects(c.downloadUpdate(update, { folder: path.join(folder, 'file', 'below') }), updateError('CANNOT_WRITE'));
});

test('two downloads at once', async (t) => {
  const { fake, open, folder } = await setup(t);
  const [first, second, d] = [await open(), await open(), path.join(folder, 'd')];
  const [update, other] = [await first.checkUpdate(), await second.checkUpdate()];
  let goOn;
  fake.download = (_q, a) => { goOn = () => a.end(CONTENT); };
  const running = first.downloadUpdate(update, { folder: d });
  await until(() => goOn);
  await assert.rejects(second.downloadUpdate(other, { folder: d }), updateError('DOWNLOAD_BUSY'));
  await first.license(KEY); // a download does not hold up other calls
  goOn();
  assert.ok(fs.readFileSync(await running).equals(CONTENT));
});

/** A file server that can continue. */
const ranges = (q, a) => {
  const start = Number(/^bytes=(\d+)-$/.exec(q.headers.range ?? 'bytes=0-')[1]);
  a.writeHead(start ? 206 : 200, { 'Content-Length': CONTENT.length - start, ...(start ? { 'Content-Range': `bytes ${start}-${CONTENT.length - 1}/${CONTENT.length}` } : {}) });
  a.end(CONTENT.subarray(start));
};

test('a download can be stopped from its progress function, by a signal and by close, and goes on later', async (t) => {
  const { fake, open, folder } = await setup(t);
  fake.download = ranges;
  const [c, d] = [await open(), path.join(folder, 'd')];
  const update = await c.checkUpdate();
  class Stop extends Error {}
  for (const onProgress of [() => { throw new Stop(); }, async () => { throw new Stop(); }]) {
    await assert.rejects(c.downloadUpdate(update, { folder: d, onProgress }), Stop);
    assert.equal(files(d).length, 1);
    assert.match(files(d)[0], /\.part$/, 'until it is checked it has a name nobody would run');
  }
  const stop = new AbortController();
  await assert.rejects(c.downloadUpdate(update, { folder: d, onProgress: () => stop.abort(new Stop()), signal: stop.signal }), Stop);
  await assert.rejects(c.downloadUpdate(update, { folder: d, signal: AbortSignal.abort(new Stop()) }), Stop);
  assert.ok(fs.readFileSync(await c.downloadUpdate(update, { folder: d })).equals(CONTENT));
  assert.match(fake.ranges.at(-1), /^bytes=[1-9]\d*-$/);
  fake.download = (_q, a) => { a.writeHead(200); a.write(CONTENT.subarray(0, 1000)); };
  const hanging = c.downloadUpdate(update, { folder: path.join(folder, 'e') });
  const refused = assert.rejects(hanging, sdk.NetworkError);
  await until(() => files(path.join(folder, 'e')).length);
  await c.close();
  await refused;
});

test('odd answers to a download', async (t) => {
  const { fake, open, folder } = await setup(t);
  const [c, d] = [await open(), path.join(folder, 'd')];
  const update = await c.checkUpdate();
  for (const [status, headers, error] of [
    [206, { 'Content-Range': 'bytes 0-9/200000' }, { name: 'NetworkError' }], [206, {}, { name: 'NetworkError' }], [416, {}, { name: 'NetworkError' }], [500, {}, { name: 'NetworkError' }],
    [101, { Upgrade: 'x', Connection: 'Upgrade' }, { name: 'NetworkError' }], [429, { 'Retry-After': '77' }, { name: 'RateLimitedError', retryAfter: 77 }],
    [429, { 'Retry-After': 'soon' }, { name: 'RateLimitedError', retryAfter: 0 }], [404, {}, updateError('LINK_EXPIRED')], [302, {}, updateError('BAD_LINK')],
    [302, { Location: 'https://elsewhere.example/x' }, updateError('BAD_LINK')], [200, {}, updateError('WRONG_SIZE')]]) {
    fake.download = (_q, a) => { a.writeHead(status, { ...(status === 101 ? {} : { 'Content-Length': 10 }), ...headers }); a.end(status === 101 ? '' : '0123456789'); };
    await assert.rejects(c.downloadUpdate(update, { folder: d }), error, `HTTP ${status}`);
  }
  assert.deepEqual(files(d), []);
});

test('a download that is too slow, or brings nothing, is stopped', async (t) => {
  const { fake, open, folder } = await setup(t);
  const [c, before] = [await open({ timeoutMs: 1000 }), { ...limits }];
  t.after(() => Object.assign(limits, before));
  const update = await c.checkUpdate();
  Object.assign(limits, { grace: 60, slowest: 1e9 });
  fake.download = (q, a) => { a.writeHead(200); const timer = setInterval(() => a.write('x'), 20); q.socket.on('close', () => clearInterval(timer)); };
  await assert.rejects(c.downloadUpdate(update, { folder: path.join(folder, 'd') }), updateError('DOWNLOAD_TOO_SLOW'));
  Object.assign(limits, before, { stall: 100 });
  fake.download = (_q, a) => { a.writeHead(200); a.write('x'); };
  await assert.rejects(c.downloadUpdate(update, { folder: path.join(folder, 'e') }), sdk.NetworkError);
});

test('what earlier updates left behind is removed, and nothing else', async (t) => {
  const { open, folder } = await setup(t);
  const [c, d] = [await open(), path.join(folder, 'd')];
  fs.mkdirSync(path.join(d, `3-${'0'.repeat(16)}`), { recursive: true });
  fs.writeFileSync(path.join(d, `3-${'0'.repeat(16)}`, 'old.exe'), 'old');
  fs.writeFileSync(path.join(d, `4-${'0'.repeat(16)}.part`), 'old');
  fs.writeFileSync(path.join(d, 'holiday.jpg'), 'not ours');
  await c.downloadUpdate(await c.checkUpdate(), { folder: d });
  assert.deepEqual(files(d), ['holiday.jpg', 'setup.exe']);
});

test('an update with an unsafe name, or a changed copy of one, never reaches the disk', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  fake.manifest = { file_name: '../setup.exe' };
  await assert.rejects(c.checkUpdate(), updateError('BAD_FILE_NAME'));
  fake.manifest = {};
  const update = await c.checkUpdate();
  await assert.rejects(c.downloadUpdate({ ...update }), TypeError, 'a copy could have been changed');
  assert.throws(() => { 'use strict'; update.sha256 = 'x'; }, TypeError);
  assert.deepEqual(fake.ranges, []);
});

test('time passes between check and download', async (t) => {
  const { fake, open, folder } = await setup(t);
  const c = await open();
  fake.manifest = { expires_at: fake.now() + DAY };
  const update = await c.checkUpdate();
  fake.offset = 2 * DAY;
  await c.license(KEY); // the signed time of the server says what day it is
  await assert.rejects(c.downloadUpdate(update, { folder: path.join(folder, 'd') }), updateError('EXPIRED_MANIFEST'));
});

test('hashing a large file leaves the event loop free', async (t) => {
  const { folder } = await setup(t);
  const file = path.join(folder, 'large');
  const block = Buffer.alloc(1024 * 1024, 7);
  for (let i = 0; i < 100; i += 1) fs.appendFileSync(file, block);
  const delay = monitorEventLoopDelay({ resolution: 5 });
  delay.enable();
  const { sha256 } = await hashFile(file);
  delay.disable();
  const wanted = crypto.createHash('sha256');
  for (let i = 0; i < 100; i += 1) wanted.update(block);
  assert.equal(sha256, wanted.digest('hex'));
  assert.ok(delay.max / 1e6 < 200, `the longest pause was ${delay.max / 1e6} ms`);
});

test('notices', async (t) => {
  const { fake, open } = await setup(t);
  const good = {
    id: 'f'.repeat(26), created_at: 5, severity: 'high', exploited: true, subject: 'Update\x1b[31m now', body: 'Line 1\nLine 2\u202e', versions: ['1.0.0'], fixed_in: '1.0.1',
    release_id: 'e'.repeat(26), new_field: 1,
  };
  fake.answers['notice.list'] = () => ({ notices: [good, 'nonsense', null, { id: '../x' }, { id: 'g'.repeat(26), versions: 5 }] });
  const c = await open();
  await c.license(KEY);
  const [first, second, ...more] = await c.notices('fr');
  assert.deepEqual([first.subject, first.body, first.exploited, first.versions, first.fixedIn], ['Update[31m now', 'Line 1\nLine 2', true, ['1.0.0'], '1.0.1']);
  assert.deepEqual([second.subject, second.versions, second.exploited, more.length], ['', [], false, 0]);
  await c.noticeShown(first);
  assert.deepEqual([fake.named('notice.list'), fake.named('notice.shown'), c.noticesWaiting], [[{ language: 'fr' }], [{ id: 'f'.repeat(26) }], 0]);
});

test('the version decides, not the number; an equally old version only against a known number', async (t) => {
  const { fake, open, stored } = await setup(t);
  const c = await open();
  fake.manifest = { version: '1.0.0+1', sequence: 9 };
  await assert.rejects(c.checkUpdate(), updateError('OLDER_VERSION'), 'a build of 1.0.0 before the number installed is known');
  fake.manifest = { version: '1.0.0', sequence: 5 };
  assert.equal(await c.checkUpdate(), null, 'its own release');
  assert.deepEqual([stored().installed_sequence, stored().installed_version], [5, '1.0.0']);
  fake.manifest = { version: '1.0.0+1', sequence: 4 };
  await assert.rejects(c.checkUpdate(), updateError('OLDER_VERSION'), 'equally old with a lower number');
  fake.manifest = { version: '1.0.0+1', sequence: 5 };
  assert.equal((await c.checkUpdate()).version, '1.0.0+1', 'equally old, and the number is not below');
  fake.manifest = { version: '1.0.2', sequence: 1 };
  const newer = await c.checkUpdate();
  assert.equal(newer.version, '1.0.2', 'a newer version with a lower number');
  await c.reportUpdate(newer, 'installed');
  assert.deepEqual([stored().installed_sequence, stored().installed_version], [5, '1.0.2'], 'neither goes down');

  const putBack = await open(); // the old program 1.0.0 put back on this computer
  for (const [version, sequence] of [['1.0.1', 50], ['1.0.2', 4], ['0.9', 99]]) {
    fake.manifest = { version, sequence };
    await assert.rejects(putBack.checkUpdate(), updateError('OLDER_VERSION'), `${version} #${sequence}`);
  }
  fake.manifest = { version: '1.0.2', sequence: 5 };
  assert.equal((await putBack.checkUpdate()).version, '1.0.2', 'what was installed last, with a number that is not below');
  fake.manifest = { version: '1.1', sequence: 1 };
  assert.equal((await putBack.checkUpdate()).version, '1.1');
});

test('the next start of the new version remembers its version as installed', async (t) => {
  const { open, stored } = await setup(t);
  const c = await open();
  const update = await c.checkUpdate();
  await c.downloadUpdate(update);
  await c.close();
  await (await open({ version: '1.0.1' })).license(KEY);
  assert.deepEqual([stored().installed_sequence, stored().installed_version, 'update' in stored()], [7, '1.0.1', false]);
});
