'use strict';
const assert = require('node:assert/strict');
const dns = require('node:dns');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { test } = require('node:test');
const proxies = require('../lib/proxy');
const { sdk, setup, KEY } = require('./fake');
const { certificates } = require('./certificate');

test('answers that are cut short, too large, or no HTTP', async (t) => {
  const { fake, open } = await setup(t);
  const c = await open();
  for (const [name, bad] of Object.entries({
    cut: (_q, a) => { a.writeHead(200, { 'Content-Length': 900 }); a.write('x'.repeat(10)); setTimeout(() => a.destroy(), 20); },
    chunks: (_q, a) => { a.writeHead(200); a.write('x'.repeat(10)); setTimeout(() => a.destroy(), 20); },
    large: (_q, a) => { a.writeHead(200); a.end(Buffer.alloc(4 * 1024 * 1024 + 1)); },
    noise: (q) => { q.socket.end('SSH-2.0-OpenSSH_9.6\r\n'); },
    upgrade: (q) => { q.socket.write('HTTP/1.1 101 Switching\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n'); },
    headers: (q) => { q.socket.write(`HTTP/1.1 200 OK\r\nX: ${'x'.repeat(100_000)}\r\n\r\n`); },
    redirect: (_q, a) => { a.writeHead(307, { Location: `${fake.url}/api/v1/init` }).end(); },
  })) {
    let posts = 0;
    fake.before = (q, a) => { posts += 1; bad(q, a); return true; };
    await assert.rejects(c.license(KEY), { name: 'NetworkError', offline: 'no_pass' }, name);
    assert.equal(posts, 1, `${name}: sent once`);
  }
});

test('a name lookup that hangs, and a server that sends one byte now and then', async (t) => {
  const { fake, open } = await setup(t);
  t.mock.method(dns, 'lookup', () => {});
  let c = await open({ timeoutMs: 150, config: { server_url: 'https://license.test' } });
  let started = performance.now();
  await assert.rejects(c.license(KEY), sdk.NetworkError);
  assert.equal(dns.lookup.mock.callCount(), 1);
  assert.ok(performance.now() - started < 2000);
  dns.lookup.mock.restore();
  fake.before = (q, a) => {
    a.writeHead(200);
    const timer = setInterval(() => a.write('x'), 50);
    q.socket.on('close', () => clearInterval(timer));
    return true;
  };
  c = await open({ timeoutMs: 150 });
  started = performance.now();
  await assert.rejects(c.license(KEY), sdk.NetworkError);
  assert.ok(performance.now() - started < 2000);
});

const onlyHere = { version: '1.0.0', stateDir: null, heartbeatMs: 0, timeoutMs: 3000, fingerprint: 'x', clientHash: null };

test('certificates: an unknown authority is refused, caFile adds one, and nothing in the environment turns the check off', async (t) => {
  const { ca, tls } = certificates();
  const { fake, folder } = await setup(t, tls);
  const config = fake.config({ server_url: `https://localhost:${fake.port}` });
  const caFile = path.join(folder, 'ca.pem');
  fs.writeFileSync(caFile, `a comment\n${ca}`);
  const open = async (options) => { const c = await sdk.Client.open({ ...onlyHere, config, ...options }); t.after(() => c.close()); return c; };
  await assert.rejects((await open()).license(KEY), sdk.NetworkError);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  try {
    await assert.rejects((await open()).license(KEY), sdk.NetworkError);
  } finally {
    delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  }
  assert.equal(fake.sessions.size, 0);
  assert.equal((await (await open({ caFile })).license(KEY)).level, 2);
  // The right authority, but a certificate for another name.
  const other = await open({ caFile, config: { ...config, server_url: `https://127.0.0.1:${fake.port}` } });
  await assert.rejects(other.license(KEY), sdk.NetworkError);
  fs.writeFileSync(caFile, 'no certificate');
  await assert.rejects(open({ caFile }), { name: 'SDKError' });
});

/** Answers CONNECT and leads every name to one port on this computer. */
async function startProxy(t, port, answer = 'HTTP/1.1 200 OK\r\n\r\n') {
  const asked = [];
  const sockets = new Set();
  const server = net.createServer((near) => {
    sockets.add(near);
    near.on('error', () => {});
    near.once('data', (data) => {
      asked.push(data.toString());
      const far = net.connect(port, '127.0.0.1');
      sockets.add(far);
      far.on('error', () => {});
      near.write(answer);
      near.pipe(far).pipe(near);
    });
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
  return { asked, address: `127.0.0.1:${server.address().port}` };
}

test('a proxy: named by the program or by the system, with a password, never for this computer', async (t) => {
  const { ca, tls } = certificates();
  const { fake, folder } = await setup(t, tls);
  const caFile = path.join(folder, 'ca.pem');
  fs.writeFileSync(caFile, ca);
  const names = ['https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY', 'no_proxy', 'NO_PROXY'];
  const before = names.map((n) => [n, process.env[n]]);
  for (const n of names) delete process.env[n];
  t.after(() => { for (const [n, v] of before) if (v === undefined) delete process.env[n]; else process.env[n] = v; });
  const proxy = await startProxy(t, fake.port);
  const open = async (options, server_url = 'https://license.test') => {
    const c = await sdk.Client.open({ ...onlyHere, caFile, config: fake.config({ server_url }), ...options });
    t.after(() => c.close());
    return c;
  };
  assert.equal((await (await open({ proxy: `http://me:p%40ss@${proxy.address}` })).license(KEY)).level, 2);
  assert.match(proxy.asked[0], /^CONNECT license\.test:443 HTTP\/1\.1\r\n/);
  assert.ok(proxy.asked[0].includes(`Proxy-Authorization: Basic ${Buffer.from('me:p@ss').toString('base64')}\r\n`));
  proxy.asked.length = 0;
  process.env.https_proxy = proxy.address;
  assert.equal((await (await open()).license(KEY)).level, 2);
  assert.ok(proxy.asked.length > 0 && !proxy.asked[0].includes('Proxy-Authorization'));
  proxy.asked.length = 0;
  assert.equal((await (await open({}, `https://localhost:${fake.port}`)).license(KEY)).level, 2);
  assert.equal((await (await open({ proxy: `http://${proxy.address}` }, `https://localhost:${fake.port}`)).license(KEY)).level, 2);
  assert.deepEqual(proxy.asked, []);
  // A proxy that opens TLS with a certificate nobody trusts.
  await assert.rejects((await open({ caFile: undefined })).license(KEY), sdk.NetworkError);
  process.env.https_proxy = 'socks5://127.0.0.1:1';
  await assert.rejects((await open()).license(KEY), /not supported/);
  const strict = await startProxy(t, fake.port, 'HTTP/1.1 407 Who are you\r\nContent-Length: 0\r\n\r\n');
  await assert.rejects((await open({ proxy: `http://${strict.address}` })).license(KEY), /asks for a sign-in/);
});

test('the lists of exceptions and the settings of Windows and macOS', () => {
  const check = (host, list, port = 443) => proxies.excepted(host, port, list.split(','));
  assert.deepEqual([check('a.example.com', 'example.com'), check('a.example.com', '.example.com'), check('a.example.com', '*.example.com'), check('example.com', 'example.com'),
    check('10.1.2.3', '10.0.0.0/8'), check('x.y', '*'), check('a.b', ' a.b:443 '), check('fd00::1', 'fd00::1'), check('192.168.1.5', '192.168.*'), check('::1', '[::1]:443'), check('169.254.7.7', '169.254/16')], Array(11).fill(true));
  assert.deepEqual([check('badexample.com', 'example.com'), check('11.1.2.3', '10.0.0.0/8'), check('a.b', 'a.b:8443'), check('a.b', ''), check('a.b', 'x,,y'), check('1.2.3.4', '3.4'),
    check('a.b', '10.0.0.0/99')], Array(7).fill(false));
  const registry = (server, on = '0x1') => `\r\nHKEY_CURRENT_USER\\Software\r\n    ProxyEnable    REG_DWORD    ${on}\r\n    ProxyServer    REG_SZ    ${server}\r\n    ProxyOverride    REG_SZ    *.local;<local>\r\n\r\n`;
  assert.deepEqual(proxies.fromRegistry(registry('proxy:8080')), { proxy: 'proxy:8080', except: ['*.local', '<local>'] });
  assert.equal(proxies.fromRegistry(registry('http=a:1;https=b:2;ftp=c:3')).proxy, 'b:2');
  assert.equal(proxies.fromRegistry(registry('http=a:1')), null);
  assert.equal(proxies.fromRegistry(registry('proxy:8080', '0x0')), null);
  assert.equal(proxies.fromRegistry(''), null);
  const mac = '<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  HTTPSEnable : 1\n  HTTPSPort : 3128\n  HTTPSProxy : proxy.example\n}\n';
  assert.deepEqual(proxies.fromScutil(mac), { proxy: 'proxy.example:3128', except: ['*.local', '169.254/16'] });
  assert.equal(proxies.fromScutil(mac.replace('HTTPSEnable : 1', 'HTTPSEnable : 0')), null);
  assert.deepEqual(proxies.fromEnvironment({ HTTPS_PROXY: 'x', NO_PROXY: 'a,b' }), { proxy: 'x', except: ['a', 'b'] });
  assert.equal(proxies.fromEnvironment({ HTTP_PROXY: 'x' }), null);
});
