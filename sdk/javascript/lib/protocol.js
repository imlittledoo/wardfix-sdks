'use strict';
/**
 * The pure part: bytes in, a judgement out. No network, no disk, no clock.
 * Rules and order of the checks: sdk/SPEC.md. Vectors: sdk/conformance/vectors.json.
 * All cryptography is done by node:crypto.
 */
const crypto = require('node:crypto');
const { IntegrityError, UpdateError } = require('./errors');

const PROTO = 'wardfix/v1';
const VERSION = /^[0-9A-Za-z.+-]{1,32}$/;
const PLATFORM = /^[0-9A-Za-z._-]{1,32}$/;
const CHANNELS = ['stable', 'beta'];
const MAX_SIGNED = 4096; // bytes of a manifest or a key change
const MAX_PASS = 65536;
const MAX_KEY_CHANGES = 100;
const MAX_SEQUENCE = 2_000_000_000;
const MAX_TIME = 2 ** 40;
const CLOCK_TOLERANCE = 300; // seconds the clock may be behind without counting as turned back
const PIECE = 4 * 1024 * 1024; // larger work is done in pieces, so that the event loop goes on

// --- bytes ---------------------------------------------------------------------------------------------

const b64u = (data) => Buffer.from(data).toString('base64url');

/** Strict: no padding, no other characters, no bits left over. */
function b64uDecode(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new RangeError('invalid base64url');
  const data = Buffer.from(text, 'base64url');
  if (data.toString('base64url') !== text) throw new RangeError('invalid base64url');
  return data;
}

function lp(data) {
  const body = Buffer.from(data);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(body.length);
  return Buffer.concat([length, body]);
}

/** `value` is a BigInt or a safe whole number. */
function u64(value) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value));
  return out;
}

const sha256 = (...parts) => {
  const hash = crypto.createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
};

// --- JSON ------------------------------------------------------------------------------------------------

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const isInt = (value, low, high) => Number.isSafeInteger(value) && value >= low && value <= high;
const isText = (value, pattern) => typeof value === 'string' && pattern.test(value);
/** Only what the document itself says: "constructor" or "toString" of every object do not count. */
const own = (object, name) => (Object.hasOwn(object, name) ? object[name] : undefined);

/** JSON.parse turns 5.0 and 5e0 into 5. They are no whole numbers here, so they become NaN, which no check accepts. */
const exact = (_key, value, context) => (typeof value === 'number' && !/^-?\d+$/.test(context.source) ? NaN : value);

/** The JSON object in `raw`. Throws for everything else, also for input nested so deeply that it would exhaust the stack. */
function jsonObject(raw) {
  const data = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw), exact);
  if (!isObject(data)) throw new SyntaxError('not an object');
  return data;
}

// --- signatures and keys -----------------------------------------------------------------------------------

// The fixed beginning of a public key in the usual form (RFC 8410). The 32 bytes of the key follow.
const SPKI = { ed25519: '302a300506032b6570032100', x25519: '302a300506032b656e032100' };
const publicKey = (type, raw) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from(SPKI[type], 'hex'), raw]), format: 'der', type: 'spki' });

function verified(key, signature, message) {
  if (key.length !== 32 || signature.length !== 64) return false;
  try {
    return crypto.verify(null, message, publicKey('ed25519', key), signature);
  } catch {
    return false;
  }
}

/** The bytes that are signed outside a session: a label for the purpose, then exactly the document. */
const signedMessage = (kind, body) => Buffer.concat([lp(`${PROTO}/${kind}`), lp(body)]);

const keyId = (key) => b64u(sha256(key)).slice(0, 16);

function signedPair(body, signature, limit) {
  const raw = b64uDecode(body);
  const sig = b64uDecode(signature);
  if (raw.length < 1 || raw.length > limit || sig.length !== 64) throw new RangeError('wrong length');
  return [raw, sig];
}

const computeHwid = (appId, rawFingerprint) => sha256(lp(`${PROTO}/hwid`), lp(appId), lp(rawFingerprint));

// --- ChaCha20-Poly1305 ----------------------------------------------------------------------------------------

const NAME = 'chacha20-poly1305';
const TAG = 16;

/**
 * node:crypto has two doors to the same algorithm. `createCipheriv` is the usual one. Electron is built with BoringSSL, whose
 * list of ciphers does not contain this one; there only the Web Crypto part of node:crypto offers it.
 */
const direct = {
  async seal(key, nonce, aad, plain) {
    const cipher = crypto.createCipheriv(NAME, key, nonce, { authTagLength: TAG });
    cipher.setAAD(aad, { plaintextLength: plain.length });
    return Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  },
  async open(key, nonce, aad, sealed) {
    const size = sealed.length - TAG;
    const decipher = crypto.createDecipheriv(NAME, key, nonce, { authTagLength: TAG });
    decipher.setAAD(aad, { plaintextLength: size });
    decipher.setAuthTag(sealed.subarray(size));
    const parts = [];
    for (let at = 0; at < size; at += PIECE) {
      if (at) await new Promise(setImmediate);
      parts.push(decipher.update(sealed.subarray(at, Math.min(at + PIECE, size))));
    }
    parts.push(decipher.final()); // throws when the tag is wrong
    return Buffer.concat(parts);
  },
};
const web = {
  async run(what, key, nonce, aad, data) {
    const { subtle } = crypto.webcrypto;
    const handle = await subtle.importKey('raw-secret', key, { name: 'ChaCha20-Poly1305' }, false, [what]);
    return Buffer.from(await subtle[what]({ name: 'ChaCha20-Poly1305', iv: nonce, additionalData: aad, tagLength: TAG * 8 }, handle, data));
  },
  seal: (key, nonce, aad, plain) => web.run('encrypt', key, nonce, aad, plain),
  open: (key, nonce, aad, sealed) => web.run('decrypt', key, nonce, aad, sealed),
};
const ciphers = { direct, web };
let cipher = crypto.getCiphers().includes(NAME) ? direct : web;

/** Does this runtime have the algorithm at all? Resolves to false in an Electron that is too old. */
async function cipherWorks() {
  try {
    const [key, nonce, aad] = [Buffer.alloc(32, 1), Buffer.alloc(12), Buffer.from('a')];
    return (await cipher.open(key, nonce, aad, await cipher.seal(key, nonce, aad, Buffer.from('b')))).toString() === 'b';
  } catch {
    return false;
  }
}

/** For the tests: use one of the two on purpose. */
const useCipher = (name) => { cipher = ciphers[name]; };

// --- handshake and calls -----------------------------------------------------------------------------------------

const nonceOf = (counter) => Buffer.concat([Buffer.alloc(4), u64(counter)]);

/**
 * `{ session, body }` for the answer to a handshake. `session` is null when the server refused, and signed that.
 * The body is read only after its signature was checked. IntegrityError for everything that is not genuine.
 */
function finishHandshake(content, { publicKeys, ownerId, appId, version, hwid, privateKey, clientNonce }) {
  let kid; let body; let sig;
  try {
    const envelope = jsonObject(content);
    if (own(envelope, 'v') !== 1) throw new RangeError('version');
    kid = own(envelope, 'kid');
    body = b64uDecode(own(envelope, 'body'));
    sig = b64uDecode(own(envelope, 'sig'));
  } catch {
    throw new IntegrityError('the answer to the handshake has the wrong form');
  }
  const pinned = publicKeys.get(kid);
  if (pinned === undefined) throw new IntegrityError('the answer to the handshake is signed with an unknown key');
  if (!verified(pinned, sig, Buffer.concat([lp(`${PROTO}/init-resp`), lp(clientNonce), lp(body)]))) {
    throw new IntegrityError('the signature of the handshake is not genuine');
  }
  let data; let sessionId; let serverPub; let serverNonce;
  try {
    data = jsonObject(body);
    if (own(data, 'ok') !== true) return { session: null, body: data };
    [sessionId, serverPub, serverNonce] = ['session_id', 'server_pub', 'server_nonce'].map((name) => {
      const value = b64uDecode(own(data, name));
      if (value.length !== 32) throw new RangeError('wrong length');
      return value;
    });
    if (!isObject(own(data, 'app'))) throw new RangeError('app');
  } catch {
    throw new IntegrityError('the handshake has the wrong form');
  }
  let shared;
  try {
    shared = crypto.diffieHellman({ privateKey, publicKey: publicKey('x25519', serverPub) });
  } catch { /* OpenSSL refuses the keys that lead to zero by itself */ }
  if (shared === undefined || crypto.timingSafeEqual(shared, Buffer.alloc(32))) throw new IntegrityError('the key of the server is not usable');
  const clientPub = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
  const transcript = sha256(...[`${PROTO}/init`, ownerId, appId, version, hwid, clientPub, clientNonce, serverPub, serverNonce, sessionId].map(lp));
  const keys = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.concat([clientNonce, serverNonce]),
    Buffer.concat([Buffer.from(`${PROTO}/keys`), transcript]), 64));
  return { session: { id: sessionId, c2s: keys.subarray(0, 32), s2c: keys.subarray(32), counter: 0n, publicKey: pinned }, body: data };
}

async function encodeRequest(c2s, sessionId, counter, plaintext) {
  const head = Buffer.concat([Buffer.of(1), sessionId, u64(counter)]);
  return Buffer.concat([head, await cipher.seal(c2s, nonceOf(counter), head, plaintext)]);
}

/** Checks counter and signature, then decrypts. IntegrityError on any failure. */
async function decodeResponse(frame, { s2c, publicKey: key, sessionId, counter }) {
  if (frame.length < 1 + 8 + TAG + 64 || frame[0] !== 1) throw new IntegrityError('the answer has the wrong form');
  const count = frame.subarray(1, 9);
  if (!count.equals(u64(counter))) throw new IntegrityError('the answer belongs to another request');
  const sealed = frame.subarray(9, -64);
  const message = Buffer.concat([lp(`${PROTO}/rpc-resp`), sessionId, count, sealed]);
  const signature = frame.subarray(-64);
  // A large answer is checked outside the event loop.
  const genuine = message.length <= PIECE ? verified(key, signature, message)
    : await new Promise((resolve) => { crypto.verify(null, message, publicKey('ed25519', key), signature, (error, good) => resolve(!error && good)); });
  if (genuine !== true) throw new IntegrityError('the signature of the answer is not genuine');
  try {
    return await cipher.open(s2c, nonceOf(counter), Buffer.concat([Buffer.of(2), sessionId, count]), sealed);
  } catch {
    throw new IntegrityError('the answer cannot be decrypted');
  }
}

/** Standard base64 with padding, as in payloads. `text` is a string or a Buffer of characters; a string has an upper limit in V8. */
function base64Decode(text) {
  const raw = Buffer.isBuffer(text) ? text : Buffer.from(String(text), 'latin1');
  const parts = [];
  for (let at = 0; at < raw.length; at += PIECE) {
    const piece = raw.toString('latin1', at, at + PIECE);
    const data = Buffer.from(piece, 'base64');
    if (data.toString('base64') !== piece) throw new RangeError('invalid base64');
    parts.push(data);
  }
  return parts.length === 1 ? parts[0] : Buffer.concat(parts);
}

/**
 * The JSON object of an answer. A payload can be larger than the longest string of V8 (about 512 MiB), so one very long
 * text is taken out first. It comes back as a Buffer from `take(value)`.
 */
function answerObject(plain, long = PIECE) {
  let start = -1; let end = -1;
  for (let open = plain.indexOf(0x22); plain.length > long && open >= 0;) {
    let close = plain.indexOf(0x22, open + 1);
    for (; close > 0; close = plain.indexOf(0x22, close + 1)) {
      let slashes = 0;
      while (plain[close - 1 - slashes] === 0x5c) slashes += 1;
      if (slashes % 2 === 0) break;
    }
    if (close < 0) break;
    if (close - open > long) { [start, end] = [open + 1, close]; break; }
    open = plain.indexOf(0x22, close + 1);
  }
  if (start < 0) return { result: jsonObject(plain), take: (value) => value };
  const mark = crypto.randomBytes(16).toString('hex');
  const result = jsonObject(Buffer.concat([plain.subarray(0, start), Buffer.from(mark), plain.subarray(end)]));
  return { result, take: (value) => (value === mark ? plain.subarray(start, end) : value) };
}

// --- names, versions, addresses --------------------------------------------------------------------------------------

// Characters that are not allowed in a file name on some system, or that hide what the name really is.
const BAD_IN_NAME = /[/\\:*?"<>|\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;
const DEVICE_NAME = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;

/** A plain name: no folder, no drive, no invisible or reversing character, nothing Windows reserves. */
function safeFileName(name) {
  return typeof name === 'string' && name.length > 0 && name.isWellFormed() && Buffer.byteLength(name) <= 255
    && !BAD_IN_NAME.test(name) && !/^[ .]|[ .]$/.test(name) && !DEVICE_NAME.test(name);
}

function versionNumbers(version) {
  const numbers = version.split(/[-+]/, 1)[0].split('.').map((part) => BigInt(/^[0-9]*/.exec(part)[0] || 0));
  while (numbers.length > 1 && numbers.at(-1) === 0n) numbers.pop();
  return numbers;
}

function versionOlder(a, b) {
  const [left, right] = [versionNumbers(a), versionNumbers(b)];
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    if (left[i] !== right[i]) return left[i] < right[i];
  }
  return left.length < right.length;
}

/** The newer of two versions; '' stands for none. */
function newerVersion(a, b) {
  if (!a || !b) return a || b;
  return versionOlder(a, b) ? b : a;
}

/** Neither the number nor the version installed ever goes down. Changes `d`, the data of the state file. */
function markInstalled(d, sequence, version) {
  d.installed_sequence = Math.max(sequence, d.installed_sequence ?? 0);
  if (isText(version, VERSION)) d.installed_version = newerVersion(d.installed_version ?? '', version);
}

const LOCAL = ['localhost', '127.0.0.1', '::1'];

/** `{ scheme, host, port }` as written. `new URL` repairs too much (`https:///x` becomes `https://x`), so it is not asked first. */
function splitAddress(text) {
  const match = /^(https?):\/\/(\[[0-9A-Fa-f:.]+\]|[^/?#:@[\]]+)(?::([0-9]*))?(?=[/?#]|$)/i.exec(text);
  if (match === null || !URL.canParse(text)) return null;
  const host = match[2].toLowerCase().replace(/^\[|\]$/g, '');
  return { scheme: match[1].toLowerCase(), host, local: LOCAL.includes(host), port: match[3] ? Number(match[3]) : undefined };
}

/** https:// anywhere. http:// only on this computer, and only while the license server is on this computer too. */
function externalAddress(serverUrl, url) {
  if (typeof url !== 'string' || url.length > 4096 || !/^[!-~]+$/.test(url) || url.includes('\\')) throw new UpdateError('BAD_LINK');
  const [parts, server] = [splitAddress(url), splitAddress(serverUrl)];
  const local = parts?.scheme === 'http' && parts.local && server?.scheme === 'http' && server.local;
  if (parts === null || !(parts.scheme === 'https' || local) || parts.port === 0) throw new UpdateError('BAD_LINK');
  return url;
}

function downloadAddress(serverUrl, url) {
  if (isText(url, /^\/api\/v1\/download\/[A-Za-z0-9._-]{1,300}$/)) return { address: serverUrl + url, own: true };
  return { address: externalAddress(serverUrl, url), own: false };
}

// --- releases ----------------------------------------------------------------------------------------------------------

const anyText = (value) => typeof value === 'string';
const time = (value) => isInt(value, 1, MAX_TIME);
const MANIFEST = {
  type: (v) => v === 'wardfix/release/v1',
  app_id: anyText,
  key_id: anyText,
  version: (v) => isText(v, VERSION),
  sequence: (v) => isInt(v, 1, MAX_SEQUENCE),
  channel: (v) => CHANNELS.includes(v),
  platform: anyText,
  file_name: anyText,
  size: (v) => isInt(v, 1, Number.MAX_SAFE_INTEGER),
  sha256: (v) => isText(v, /^[0-9a-f]{64}$/),
  security: (v) => typeof v === 'boolean',
  created_at: time,
  expires_at: time,
};

/** `{ key, used }`: the release key that counts now, and the statements that lead to it from `builtIn`. Only the last key counts. */
function followKeyChanges(appId, builtIn, changes) {
  if (!Array.isArray(changes) || changes.length > MAX_KEY_CHANGES) throw new UpdateError('BAD_KEY_CHANGE');
  let key = builtIn;
  const seen = [builtIn];
  const used = [];
  for (const change of changes) {
    let next;
    try {
      const [statement, signature] = [own(change, 'statement'), own(change, 'signature')];
      const [raw, sig] = signedPair(statement, signature, MAX_SIGNED);
      const data = jsonObject(raw);
      if (own(data, 'old_key_id') !== keyId(key)) continue; // from before this program was built, or of a key it never had
      next = b64uDecode(own(data, 'new_public_key'));
      if (!verified(key, sig, signedMessage('release-key', raw)) || own(data, 'type') !== 'wardfix/release-key/v1' || own(data, 'app_id') !== appId
        || next.length !== 32 || own(data, 'new_key_id') !== keyId(next) || seen.some((old) => old.equals(next))) throw new RangeError('not genuine');
      used.push({ statement, signature });
    } catch {
      throw new UpdateError('BAD_KEY_CHANGE');
    }
    key = next;
    seen.push(next);
  }
  return { key, used };
}

/**
 * `{ key, keep }`. `known` are the statements on the disk; they go first: once a program followed a change, no answer can
 * lead it back to the old key.
 */
function currentReleaseKey(appId, builtIn, known, received) {
  if (builtIn.length === 0) throw new UpdateError('NO_RELEASE_KEY');
  let start;
  try {
    start = { key: followKeyChanges(appId, builtIn, known).key, known };
  } catch {
    start = { key: builtIn, known: [] }; // the file on the disk was damaged; the server sends the statements again
  }
  const { key, used } = followKeyChanges(appId, start.key, received);
  return { key, keep: [...start.known, ...used].slice(-MAX_KEY_CHANGES) };
}

/** `{ result: "update" | "current", manifest }` for the `release` part of an answer. UpdateError for everything else. */
function checkRelease(offer, { releaseKey, appId, platform, channel, version, highestInstalled, installedVersion = '', now }) {
  const refuse = (code) => { throw new UpdateError(code); };
  if (!isObject(offer)) refuse('BAD_RELEASE');
  let raw; let signature;
  try {
    [raw, signature] = signedPair(own(offer, 'manifest'), own(offer, 'signature'), MAX_SIGNED);
  } catch {
    refuse('BAD_RELEASE');
  }
  if (own(offer, 'key_id') !== keyId(releaseKey)) refuse('WRONG_KEY');
  if (!verified(releaseKey, signature, signedMessage('release', raw))) refuse('BAD_SIGNATURE');
  let manifest;
  try {
    manifest = jsonObject(raw);
  } catch {
    refuse('BAD_RELEASE');
  }
  if (!Object.entries(MANIFEST).every(([name, rule]) => rule(own(manifest, name)))) refuse('BAD_RELEASE');
  if (manifest.key_id !== keyId(releaseKey)) refuse('WRONG_KEY');
  if (manifest.app_id !== appId) refuse('WRONG_PRODUCT');
  if (manifest.platform !== platform && manifest.platform !== 'any') refuse('WRONG_PLATFORM');
  if (manifest.channel === 'beta' && channel !== 'beta') refuse('WRONG_CHANNEL');
  if (manifest.version !== own(offer, 'version')) refuse('WRONG_VERSION');
  if (!safeFileName(manifest.file_name)) refuse('BAD_FILE_NAME');
  // Also when this version is installed already: an old answer may be hiding a newer release.
  if (manifest.expires_at <= now) refuse('EXPIRED_MANIFEST');
  if (manifest.version === version) return { result: 'current', manifest };
  // The version decides, against this program and against the newest version this computer ever installed: an old program
  // put back must not be led to an old release. The signed number decides only between equally old versions, and only
  // against a known installed number. Otherwise one release with a number far too high, which a server in the wrong hands
  // can have signed, would make every later release "older" for good; and without a known number, 1.2.0-rc1 or an older
  // build of 1.2.0 may be older than the program 1.2.0 (sdk/SPEC.md, section 10, rule 13).
  const floor = installedVersion && versionOlder(version, installedVersion) ? installedVersion : version;
  if (versionOlder(manifest.version, floor)
    || (!versionOlder(floor, manifest.version) && (highestInstalled < 1 || manifest.sequence < highestInstalled))) refuse('OLDER_VERSION');
  return { result: 'update', manifest };
}

// --- the offline pass -----------------------------------------------------------------------------------------------------

/** `{ reason, doc }`: "valid" and the document for a genuine pass of this product and device, otherwise why not. No dates yet. */
function openPass(answer, { publicKeys, appId, hwid }) {
  const no = (reason) => ({ reason, doc: null });
  if (!isObject(answer)) return no('no_pass');
  let raw; let signature;
  try {
    [raw, signature] = signedPair(own(answer, 'pass'), own(answer, 'sig'), MAX_PASS);
  } catch {
    return no('malformed');
  }
  const pinned = publicKeys.get(own(answer, 'kid'));
  if (pinned === undefined) return no('unknown_key');
  if (!verified(pinned, signature, signedMessage('offline', raw))) return no('bad_signature');
  let doc;
  try {
    doc = jsonObject(raw);
  } catch {
    return no('malformed');
  }
  const tier = (t) => isObject(t) && typeof own(t, 'name') === 'string' && isInt(own(t, 'level'), -(2 ** 31), 2 ** 31 - 1)
    && (own(t, 'expires_at') === null || isInt(own(t, 'expires_at'), 0, MAX_TIME));
  if (own(doc, 'type') !== 'wardfix/offline/v1' || !['app_id', 'hwid', 'user'].every((name) => typeof own(doc, name) === 'string')
    || !time(own(doc, 'issued_at')) || !time(own(doc, 'valid_until')) || !Array.isArray(own(doc, 'tiers')) || !doc.tiers.every(tier)) return no('malformed');
  if (doc.app_id !== appId) return no('wrong_product');
  if (doc.hwid !== hwid) return no('wrong_device');
  return { reason: 'valid', doc };
}

/** `{ reason, level }` of an opened pass at this moment. Unless it is "valid" the level is 0. */
function judgePass(doc, now, latestSeen) {
  if (now < Math.max(doc.issued_at, latestSeen ?? 0) - CLOCK_TOLERANCE) return { reason: 'clock_turned_back', level: 0 };
  if (now >= doc.valid_until) return { reason: 'expired', level: 0 };
  const levels = doc.tiers.filter((t) => t.expires_at === null || t.expires_at > now).map((t) => t.level);
  return { reason: 'valid', level: levels.reduce((a, b) => Math.max(a, b), levels[0] ?? 0) };
}

/** Text to show: no control or reversing characters, whatever the server sends. */
const plainText = (value) => (typeof value === 'string'
  ? value.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, '') : '');

module.exports = {
  VERSION, PLATFORM, CHANNELS, MAX_KEY_CHANGES, MAX_SEQUENCE, MAX_TIME, CLOCK_TOLERANCE, PIECE,
  b64u, b64uDecode, base64Decode, isObject, isInt, isText, own, jsonObject, answerObject, sha256, keyId, computeHwid, signedMessage,
  cipherWorks, useCipher, finishHandshake, encodeRequest, decodeResponse, safeFileName, versionOlder, newerVersion, markInstalled, splitAddress, externalAddress, downloadAddress,
  followKeyChanges, currentReleaseKey, checkRelease, openPass, judgePass, plainText,
};
