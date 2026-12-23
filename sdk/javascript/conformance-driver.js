'use strict';
/**
 * The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
 * One JSON object per line in, one per line out. Only for tests: it moves the clock of the SDK and speaks about its insides.
 *
 *     node conformance-driver.js                normal
 *     node conformance-driver.js --web-crypto   ChaCha20-Poly1305 through Web Crypto, the way it works in Electron
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const sdk = require('./index.js');
const clock = require('./lib/clock');
const p = require('./lib/protocol');
const { detectPlatform } = require('./lib/device');
const { fileProblem } = require('./lib/download');
const { version } = require('./package.json');

if (process.argv.includes('--web-crypto')) p.useCipher('web');
const hex = (text) => Buffer.from(text, 'hex');
const pinned = (keys) => new Map(Object.entries(keys).map(([kid, key]) => [kid, p.b64uDecode(key)]));

// --- vectors -----------------------------------------------------------------------------------------------

const vectors = {
  base64url({ text }) {
    try {
      return { hex: p.b64uDecode(text).toString('hex') };
    } catch {
      return { error: 'INVALID' };
    }
  },
  device_id: (c) => ({ hwid: p.computeHwid(c.app_id, hex(c.raw_fingerprint_hex)).toString('hex') }),
  version_order: ({ a, b }) => ({ older: p.versionOlder(a, b) }),
  file_name: ({ name }) => ({ allowed: p.safeFileName(name) }),
  download_address: (c) => p.downloadAddress(c.server_url, c.url),
  async file(c) {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'wardfix-vector-'));
    try {
      const file = path.join(folder, 'file');
      fs.writeFileSync(file, p.b64uDecode(c.content_b64u));
      return { result: await fileProblem(file, c) ?? 'ok' };
    } finally {
      fs.rmSync(folder, { recursive: true, force: true });
    }
  },
  handshake(c) {
    const pkcs8 = Buffer.concat([hex('302e020100300506032b656e04220420'), hex(c.client_private)]);
    const { session, body } = p.finishHandshake(Buffer.from(c.answer_utf8), {
      publicKeys: pinned(c.public_keys), ownerId: c.owner_id, appId: c.app_id, version: c.version, hwid: hex(c.hwid), clientNonce: hex(c.client_nonce),
      privateKey: crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }),
    });
    if (session === null) return { ok: false, code: body.code ?? 'ERROR' };
    return { ok: true, k_c2s: session.c2s.toString('hex'), k_s2c: session.s2c.toString('hex'), session_id: session.id.toString('hex'), server_time: body.server_time };
  },
  async call_request(c) {
    return { frame: (await p.encodeRequest(hex(c.k_c2s), hex(c.session_id), c.counter, Buffer.from(c.plaintext_utf8))).toString('hex') };
  },
  async call_answer(c) {
    const plain = await p.decodeResponse(hex(c.frame), { s2c: hex(c.k_s2c), publicKey: p.b64uDecode(c.public_key), sessionId: hex(c.session_id), counter: c.counter });
    return { plaintext_utf8: plain.toString('utf8') };
  },
  key_changes: (c) => ({ key_id: p.keyId(p.followKeyChanges(c.app_id, p.b64uDecode(c.built_in), c.changes).key) }),
  release(c) {
    const { key } = p.currentReleaseKey(c.app_id, p.b64uDecode(c.built_in), [], c.answer.key_changes);
    if (c.answer.release === null) return { result: 'none' };
    return { result: p.checkRelease(c.answer.release, {
      releaseKey: key, appId: c.app_id, platform: c.platform, channel: c.channel, version: c.version, highestInstalled: c.highest_installed,
      installedVersion: c.installed_version ?? '', now: c.now,
    }).result };
  },
  offline_pass(c) {
    const { reason, doc } = p.openPass(c.answer, { publicKeys: pinned(c.public_keys), appId: c.app_id, hwid: c.hwid });
    return doc ? p.judgePass(doc, c.now, c.latest_seen) : { reason, level: 0 };
  },
};

// --- the live part --------------------------------------------------------------------------------------------

/** `download`, `verify_file` or `report` without an update from `check_update`. */
class NoUpdate extends sdk.SDKError {}
NoUpdate.prototype.name = 'NoUpdate';

let client = null;
let update = null;
let notices = new Map();
let invalid = [];

const aboutUser = ({ username, level, offline }) => ({ username, level, offline });
const theUpdate = () => { if (update === null) throw new NoUpdate(); return update; };

const commands = {
  hello: () => ({ sdk: 'javascript', sdk_version: version, language: `Node.js ${process.versions.node}`, platform: detectPlatform(), missing: [] }),
  async vector({ group, case: input }) {
    if (!Object.hasOwn(vectors, group)) return { error: 'UNSUPPORTED' };
    try {
      return await vectors[group](input);
    } catch (error) {
      if (!(error instanceof sdk.SDKError)) throw error;
      return { error: error instanceof sdk.UpdateError ? error.code : error.name };
    }
  },
  async start(a) {
    await commands.close();
    commands.clock({ offset: a.clock_offset ?? 0 });
    [update, notices] = [null, new Map()];
    const reasons = [];
    invalid = reasons;
    client = await sdk.Client.open({
      config: a.config, version: a.version, stateDir: a.state_dir, fingerprint: hex(a.fingerprint_hex), platform: a.platform ?? 'windows-x64', channel: a.channel ?? undefined,
      timeoutMs: (a.timeout ?? 5) * 1000, heartbeatMs: (a.heartbeat ?? 0) * 1000, onInvalid: (reason) => { reasons.push(reason); }, clientHash: null,
    });
    return { hwid: client.hwid };
  },
  clock({ offset }) { clock.offset = offset; return {}; },
  license: async ({ key }) => aboutUser(await client.license(key)),
  login: async ({ username, password }) => aboutUser(await client.login(username, password)),
  register: async ({ username, password, key }) => aboutUser(await client.register(username, password, key ?? undefined)),
  check: async () => aboutUser(await client.check()),
  status() {
    const pass = client.offlineStatus();
    return {
      authenticated: client.authenticated, offline: client.offline, notices_waiting: client.noticesWaiting, latest: client.latest, invalid, state_ok: client.stateError === '',
      pass: { usable: pass.usable, reason: pass.reason, seconds_left: pass.secondsLeft, level: pass.level },
    };
  },
  async check_update({ key }) {
    update = null;
    update = await client.checkUpdate(key ?? undefined);
    return { update: update && {
      id: update.id, version: update.version, sequence: update.sequence, security: update.security, file_name: update.fileName, size: update.size, sha256: update.sha256,
      download_refused: update.downloadRefused,
    } };
  },
  download: async ({ folder }) => ({ path: await client.downloadUpdate(theUpdate(), { folder: folder ?? undefined }) }),
  async verify_file({ path: file }) { await client.verifyFile(file, theUpdate()); return {}; },
  report: async ({ state, detail }) => ({ delivered: await client.reportUpdate(theUpdate(), state, detail ?? '') }),
  async list_notices({ language }) {
    const found = await client.notices(language ?? 'en');
    notices = new Map(found.map((n) => [n.id, n]));
    return { notices: found.map((n) => ({
      id: n.id, created_at: n.createdAt, severity: n.severity, exploited: n.exploited, subject: n.subject, body: n.body, versions: n.versions, fixed_in: n.fixedIn, release_id: n.releaseId,
    })) };
  },
  async notice_shown({ notice }) { await client.noticeShown(notices.get(notice)); return {}; },
  async forget() { await client.forget(); return {}; },
  async logout() { await client.logout(); return {}; },
  async close() { await client?.close(); client = null; return {}; },
};

async function answer(line) {
  const { id, cmd, ...given } = JSON.parse(line);
  if (!Object.hasOwn(commands, cmd)) return { id, ok: false, error: { name: 'UnknownCommand' } };
  try {
    return { id, ok: true, result: await commands[cmd](given) };
  } catch (error) {
    if (!(error instanceof sdk.SDKError)) return { id, ok: false, error: { name: `Unexpected ${error?.name}` } };
    return { id, ok: false, error: {
      name: error.name, ...(error.code ? { code: error.code } : {}), ...(error.offline ? { offline: error.offline } : {}), ...(error.retryAfter ? { retry_after: error.retryAfter } : {}),
    } };
  }
}

async function main() {
  for await (const line of readline.createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    if (line.trim()) process.stdout.write(`${JSON.stringify(await answer(line))}\n`);
  }
}

main();
