'use strict';
/** The outside of the package: both ways to load it, the vectors, and no way to the inside. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');

const ROOT = path.join(__dirname, '..');
const { setup } = require('./fake');

test('import and require give the same objects; the inside cannot be reached; web pages get a clear error', async (t) => {
  const { folder } = await setup(t);
  const modules = path.join(folder, 'node_modules');
  fs.mkdirSync(modules);
  fs.cpSync(ROOT, path.join(modules, 'wardfix-sdk'), { recursive: true, filter: (f) => !['node_modules', 'test'].includes(path.basename(f)) });
  const run = (code, ...options) => {
    const { stdout, stderr } = spawnSync(process.execPath, [...options, '--input-type=module', '-e', code], { cwd: folder, encoding: 'utf8' });
    return stdout + stderr;
  };
  assert.equal(run(`
    import * as a from 'wardfix-sdk';
    import { createRequire } from 'node:module';
    const b = createRequire(process.cwd() + '/x.js')('wardfix-sdk');
    console.log(Object.keys(b).every((name) => a[name] === b[name]), Object.keys(a).length === Object.keys(b).length);
    for (const inside of ['lib/clock.js', 'lib/protocol.js', 'conformance-driver.js']) {
      try { await import('wardfix-sdk/' + inside); console.log('reached', inside); } catch (e) { console.log(e.code); }
    }`), 'true true\nERR_PACKAGE_PATH_NOT_EXPORTED\nERR_PACKAGE_PATH_NOT_EXPORTED\nERR_PACKAGE_PATH_NOT_EXPORTED\n');
  assert.match(run("import 'wardfix-sdk'", '--conditions=browser'), /does not run in a web page/);
  assert.match(run("process.type = 'renderer'; import { Client } from 'wardfix-sdk'; Client.open().catch((e) => console.log(e.name, e.message))"), /^SDKError .*main process/);
});

test('index.d.ts names exactly what is there', async (t) => {
  const { open } = await setup(t);
  const sdk = require('../index.js');
  const types = fs.readFileSync(path.join(ROOT, 'index.d.ts'), 'utf8');
  const exported = [...types.matchAll(/^export class (\w+)/gm)].map((m) => m[1]);
  assert.deepEqual(exported.sort(), Object.keys(sdk).sort());
  const body = /^export class Client \{([^]*?)^\}/m.exec(types)[1].replace(/\/\*[^]*?\*\//g, '');
  const said = [...body.matchAll(/^ {2}(?:readonly )?(\w+)[(:]/gm)].map((m) => m[1]).filter((name) => name !== 'constructor');
  const there = Object.getOwnPropertyNames(sdk.Client.prototype).filter((name) => name !== 'constructor');
  assert.deepEqual([...new Set(said)].sort(), there.sort());
  assert.equal(typeof (await open())[Symbol.asyncDispose], 'function');
});

test('no dependencies', () => {
  const about = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json')));
  for (const kind of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) assert.equal(about[kind], undefined);
});

const VECTORS = path.join(ROOT, '..', 'conformance', 'vectors.json');
for (const options of [[], ['--web-crypto']]) {
  test(`all shared vectors ${options.join(' ')}`, { skip: !fs.existsSync(VECTORS) && 'only in the Wardfix repository' }, () => {
    const cases = Object.entries(JSON.parse(fs.readFileSync(VECTORS)).groups).flatMap(([group, list]) => list.map((c) => ({ group, ...c })));
    const input = cases.map((c, id) => JSON.stringify({ id, cmd: 'vector', group: c.group, case: c.in })).join('\n');
    const { stdout } = spawnSync(process.execPath, [path.join(ROOT, 'conformance-driver.js'), ...options], { input, encoding: 'utf8', maxBuffer: 2 ** 26 });
    const answers = stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.ok(cases.length >= 276 && answers.length === cases.length);
    cases.forEach((c, i) => assert.deepEqual(answers[i].result, c.expect, c.id));
  });
}
