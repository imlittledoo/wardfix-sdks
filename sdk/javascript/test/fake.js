'use strict';
/** A license server reduced to what a test needs. `answers` holds one function per method. Only on 127.0.0.1. */
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const sdk = require('../index.js');
const p = require('../lib/protocol');

const DAY = 86400;
const APP_ID = 'b'.repeat(26);
const OWNER = 'c'.repeat(26);
const KEY = 'MUSTER-AAAA-BBBB-CCCC';
const TOKEN = `${'d'.repeat(26)}.token-that-nobody-may-see`;
const CONTENT = crypto.randomBytes(200_000);

const lp = (data) => { const b = Buffer.from(data); const n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
const rawPublic = (key) => (key.type === 'public' ? key : crypto.createPublicKey(key)).export({ format: 'der', type: 'spki' }).subarray(-32);
const x25519 = (raw) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), raw]), format: 'der', type: 'spki' });
const refusal = (code, data = {}) => () => ({ ok: false, code, message: 'no', data });

class Fake {
  constructor(tls) {
    this.key = crypto.generateKeyPairSync('ed25519').privateKey;
    this.releaseKey = crypto.generateKeyPairSync('ed25519').privateKey;
    this.sessions = new Map();
    this.calls = [];
    this.ranges = [];
    this.hosts = [];
    this.offset = 0;
    this.offlineDays = 14;
    this.before = () => false; // true: it answered (or not) by itself
    this.after = (data) => data; // changes the bytes of an answer
    this.download = null;
    this.manifest = {};
    this.answers = {
      license: (_, s) => this.signIn(s), login: (_, s) => this.signIn(s), register: (_, s) => this.signIn(s),
      check: (_, s) => (s.in ? this.signedIn(s) : { ok: false, code: 'NOT_AUTHENTICATED' }), logout: () => ({}),
      'release.latest': () => ({ release: this.offer(), key_changes: [], server_time: this.now() }),
      'update.result': () => ({}), 'notice.shown': () => ({}), 'notice.list': () => ({ notices: [] }), log: () => ({}),
    };
    const handler = (request, response) => {
      const parts = [];
      request.on('error', () => {});
      request.on('data', (d) => parts.push(d));
      request.on('end', async () => {
        this.hosts.push(request.headers.host);
        if (request.method === 'GET') {
          this.ranges.push(request.headers.range);
          if (this.download) this.download(request, response);
          else response.end(CONTENT);
          return;
        }
        if (await this.before(request, response)) return;
        const body = Buffer.concat(parts);
        const [status, data] = request.url === '/api/v1/init' ? this.init(body) : await this.rpc(body);
        response.writeHead(status, { 'Content-Length': data.length }).end(data);
      });
    };
    this.http = tls ? https.createServer(tls, handler) : http.createServer(handler);
    this.http.on('clientError', (_e, socket) => socket.destroy());
    this.http.on('tlsClientError', () => {});
  }

  async listen() {
    await new Promise((resolve) => { this.http.listen(0, '127.0.0.1', resolve); });
    this.port = this.http.address().port;
    this.url = `http://127.0.0.1:${this.port}`;
    return this;
  }

  close() {
    this.http.closeAllConnections();
    return new Promise((resolve) => { this.http.close(resolve); });
  }

  now() { return Math.floor(Date.now() / 1000) + this.offset; }

  config(more = {}) {
    return {
      server_url: this.url, owner_id: OWNER, app_id: APP_ID, protocol: 1, public_keys: [{ kid: 'k1', key: p.b64u(rawPublic(this.key)) }],
      release_public_key: p.b64u(rawPublic(this.releaseKey)), channel: 'stable', ...more,
    };
  }

  init(body) {
    const q = JSON.parse(body);
    const mine = crypto.generateKeyPairSync('x25519').privateKey;
    const [id, nonce] = [crypto.randomBytes(32), crypto.randomBytes(32)];
    const [pub, clientNonce, hwid] = [q.client_pub, q.client_nonce, q.hwid].map(p.b64uDecode);
    const th = p.sha256(...['wardfix/v1/init', OWNER, APP_ID, q.version, hwid, pub, clientNonce, rawPublic(mine), nonce, id].map(lp));
    const okm = Buffer.from(crypto.hkdfSync('sha256', crypto.diffieHellman({ privateKey: mine, publicKey: x25519(pub) }), Buffer.concat([clientNonce, nonce]),
      Buffer.concat([Buffer.from('wardfix/v1/keys'), th]), 64));
    this.sessions.set(id.toString('hex'), { c2s: okm.subarray(0, 32), s2c: okm.subarray(32), hwid: hwid.toString('hex'), update: q.update === true, counters: [] });
    const answer = Buffer.from(JSON.stringify({
      ok: true, session_id: p.b64u(id), server_pub: p.b64u(rawPublic(mine)), server_nonce: p.b64u(nonce), server_time: this.now(), app: { name: 'Muster', status: 'active' },
    }));
    const sig = crypto.sign(null, Buffer.concat([lp('wardfix/v1/init-resp'), lp(clientNonce), lp(answer)]), this.key);
    return [200, Buffer.from(JSON.stringify({ v: 1, kid: 'k1', body: p.b64u(answer), sig: p.b64u(sig) }))];
  }

  async rpc(frame) {
    const [sid, counter] = [frame.subarray(1, 33), frame.subarray(33, 41)];
    const session = this.sessions.get(sid.toString('hex'));
    if (!session) return [401, Buffer.alloc(0)];
    const number = counter.readBigUInt64BE();
    if (session.counters.includes(number)) throw new Error('the same number was used twice');
    session.counters.push(number);
    const nonce = Buffer.concat([Buffer.alloc(4), counter]);
    const d = crypto.createDecipheriv('chacha20-poly1305', session.c2s, nonce, { authTagLength: 16 });
    d.setAAD(Buffer.concat([Buffer.of(1), sid, counter]), { plaintextLength: frame.length - 57 });
    d.setAuthTag(frame.subarray(-16));
    const call = JSON.parse(Buffer.concat([d.update(frame.subarray(41, -16)), d.final()]));
    this.calls.push([call.m, call.p]);
    const answer = await this.answers[call.m](call.p, session);
    const plain = Buffer.isBuffer(answer) ? answer : Buffer.from(JSON.stringify('ok' in answer ? answer : { ok: true, data: answer }));
    const c = crypto.createCipheriv('chacha20-poly1305', session.s2c, nonce, { authTagLength: 16 });
    c.setAAD(Buffer.concat([Buffer.of(2), sid, counter]), { plaintextLength: plain.length });
    const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
    const sig = crypto.sign(null, Buffer.concat([lp('wardfix/v1/rpc-resp'), sid, counter, sealed]), this.key);
    return [200, this.after(Buffer.concat([Buffer.of(1), counter, sealed, sig]))];
  }

  signed(key, kind, document) {
    const raw = Buffer.from(JSON.stringify(document));
    return [p.b64u(raw), p.b64u(crypto.sign(null, p.signedMessage(kind, raw), key))];
  }

  signIn(session) {
    session.in = true;
    return this.signedIn(session);
  }

  signedIn(session) {
    const now = this.now();
    let pass = null;
    if (this.offlineDays) {
      const [body, sig] = this.signed(this.key, 'offline', {
        type: 'wardfix/offline/v1', app_id: APP_ID, installation: 'd'.repeat(26), user: 'Muster', hwid: session.hwid, level: 2,
        tiers: [{ name: 'Pro', level: 2, expires_at: null }], version: '1.0.0', issued_at: now, valid_until: now + this.offlineDays * DAY,
      });
      pass = { pass: body, sig, kid: 'k1' };
    }
    return {
      user: { username: 'Muster', level: 2, tiers: [{ name: 'Pro', level: 2, expires_at: null, active: true }] }, server_time: now,
      installation: { id: 'd'.repeat(26), token: TOKEN }, offline_pass: pass, notices: 1, latest: null,
    };
  }

  offer(url = '/api/v1/download/secret-link') {
    const kid = p.keyId(rawPublic(this.releaseKey));
    const manifest = {
      type: 'wardfix/release/v1', app_id: APP_ID, key_id: kid, version: '1.0.1', sequence: 7, channel: 'stable', platform: 'any', file_name: 'setup.exe', size: CONTENT.length,
      sha256: p.sha256(CONTENT).toString('hex'), security: true, created_at: 1, expires_at: this.now() + 100 * DAY, ...this.manifest,
    };
    const [body, signature] = this.signed(this.releaseKey, 'release', manifest);
    return { id: 'e'.repeat(26), version: manifest.version, sequence: 7, notes: 'a\u202eb', manifest: body, signature, key_id: kid, download: { url, expires_at: null }, download_refused: '' };
  }

  named(method) { return this.calls.filter(([m]) => m === method).map(([, params]) => params); }
}

/** The network breaks: nobody answers any more. */
const cut = (request) => { request.socket.destroy(); return true; };

/** A server, a folder and clients that disappear after the test. */
async function setup(t, tls) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'wardfix-test-'));
  const fake = await new Fake(tls).listen();
  const clients = [];
  t.after(async () => {
    for (const client of clients) await client.close();
    await fake.close();
    fs.rmSync(folder, { recursive: true, force: true, maxRetries: 5 });
  });
  const open = async ({ config, ...options } = {}) => {
    const client = await sdk.Client.open({
      config: fake.config(config), version: '1.0.0', fingerprint: 'device', stateDir: path.join(folder, 'state'), heartbeatMs: 0, timeoutMs: 2000, clientHash: null,
      platform: 'windows-x64', proxy: null, onInvalid: () => {}, ...options,
    });
    clients.push(client);
    return client;
  };
  const file = path.join(folder, 'state', APP_ID, 'state.json');
  return { fake, open, folder, stateFile: file, stored: () => JSON.parse(fs.readFileSync(file, 'utf8')) };
}

async function until(condition, seconds = 10) {
  const giveUp = performance.now() + seconds * 1000;
  while (!condition()) {
    if (performance.now() > giveUp) throw new Error('it did not happen in time');
    await new Promise((resolve) => { setTimeout(resolve, 10); });
  }
}

module.exports = { sdk, p, setup, until, cut, refusal, rawPublic, Fake, DAY, APP_ID, KEY, TOKEN, CONTENT };
