'use strict';
/** Checks everything a program passes to `Client.open`, before anything is sent: sdk/SPEC.md, section 3. */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { SDKError, reasonOf } = require('./errors');
const { detectPlatform } = require('./device');
const { checkProxy } = require('./proxy');
const { b64uDecode, isObject, isText, jsonObject, own, splitAddress, CHANNELS, PLATFORM, VERSION } = require('./protocol');
const { defaultFolder } = require('./state');

const OPTIONS = ['config', 'version', 'platform', 'channel', 'timeoutMs', 'heartbeatMs', 'stateDir', 'fingerprint', 'clientHash', 'proxy', 'caFile', 'onInvalid'];

const need = (good, message) => { if (!good) throw new SDKError(message); };

/** The object of `sdk-config.json`: given as it is, or read from a file. */
function readConfig(config) {
  if (isObject(config)) return config;
  need(config === undefined || typeof config === 'string', 'config must be an object or the path of sdk-config.json');
  const file = config ?? path.join(__dirname, '..', 'sdk-config.json');
  try {
    return jsonObject(fs.readFileSync(file));
  } catch (error) {
    throw new SDKError(error?.syscall ? `cannot read ${file} (${reasonOf(error)}); download it from your application's page in the dashboard`
      : `${file} is not a JSON object`);
  }
}

/** "license.example.com" becomes "https://license.example.com"; plain http only on this computer. */
function withScheme(domain) {
  const text = domain.trim().replace(/\/+$/, '');
  if (text.includes('://')) return text;
  return (splitAddress(`http://${text}`)?.local ? 'http://' : 'https://') + text;
}

function serverUrl(config) {
  const domain = own(config, 'domain') || process.env.WARDFIX_DOMAIN?.trim();
  const url = own(config, 'server_url');
  need(typeof (domain || url) === 'string', 'server_url is missing');
  const text = domain ? withScheme(domain) : url.replace(/\/+$/, '');
  const parts = /^[!-~]+$/.test(text) && !/[?#\\]/.test(text) ? splitAddress(text) : null;
  need(parts !== null && parts.port !== 0 && (parts.scheme === 'https' || parts.local), 'server_url must be an address with https://');
  return text;
}

function key(value, message) {
  let raw;
  try {
    raw = b64uDecode(value);
  } catch { /* reported below */ }
  need(raw?.length === 32, message);
  return raw;
}

function certificates(file) {
  if (file === undefined || file === null) return '';
  try {
    const text = fs.readFileSync(file, 'utf8');
    const found = text.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g);
    for (const one of found) new crypto.X509Certificate(one); // throws when it is none
    return found.join('\n');
  } catch {
    throw new SDKError('caFile is not a readable file with certificates (PEM)');
  }
}

/** Milliseconds. A timer of Node with more than 2^31 - 1 fires at once, which would flood the server. */
const span = (value, low, high) => typeof value === 'number' && value >= low && value <= high;

function readSettings(options) {
  need(isObject(options), 'the options must be an object');
  for (const name of Object.keys(options)) need(OPTIONS.includes(name), `there is no option "${name}"`);
  const config = readConfig(options.config);
  const [ownerId, appId] = ['owner_id', 'app_id'].map((name) => {
    need(isText(own(config, name), /^[0-9A-Za-z_-]{26}$/), `${name} is missing or wrong`);
    return config[name];
  });
  need((own(config, 'protocol') ?? 1) === 1, 'protocol must be 1');
  const keys = own(config, 'public_keys');
  need(Array.isArray(keys) && keys.length > 0, 'public_keys is missing');
  const publicKeys = new Map(keys.map((entry) => {
    need(isObject(entry) && typeof own(entry, 'kid') === 'string', 'public_keys is wrong');
    return [entry.kid, key(own(entry, 'key'), 'public_keys must contain Ed25519 keys')];
  }));
  const release = own(config, 'release_public_key');
  const settings = {
    serverUrl: serverUrl(config),
    ownerId,
    appId,
    publicKeys,
    releaseKey: release ? key(release, 'release_public_key must be an Ed25519 key') : Buffer.alloc(0),
    version: options.version,
    platform: options.platform ?? detectPlatform(),
    channel: options.channel ?? (own(config, 'channel') || 'stable'),
    timeout: options.timeoutMs ?? 10_000,
    heartbeat: options.heartbeatMs ?? 60_000,
    stateFolder: options.stateDir === undefined ? defaultFolder() : options.stateDir,
    clientHash: options.clientHash,
    proxy: checkProxy(options.proxy === undefined ? 'system' : options.proxy),
    ca: certificates(options.caFile),
    onInvalid: options.onInvalid ?? (() => process.exit(1)),
  };
  need(isText(settings.version, VERSION), 'version is needed: the version of your program, letters, digits, dots, plus and minus, at most 32 characters');
  need(isText(settings.platform, PLATFORM), 'platform must be a name such as windows-x64');
  need(CHANNELS.includes(settings.channel), 'channel must be stable or beta');
  need(span(settings.timeout, 1, 600_000), 'timeoutMs must be between 1 and 600000');
  need(settings.heartbeat === 0 || span(settings.heartbeat, 1, 7 * 86_400_000), 'heartbeatMs must be 0 (none) or at most 7 days');
  need(settings.stateFolder === null || (typeof settings.stateFolder === 'string' && settings.stateFolder !== ''), 'stateDir must be a folder or null');
  need(settings.clientHash === undefined || settings.clientHash === null || isText(settings.clientHash, /^[0-9a-f]{64}$/),
    'clientHash must be a SHA-256 in hex, or null');
  need(typeof settings.onInvalid === 'function', 'onInvalid must be a function');
  const { fingerprint } = options;
  need(fingerprint === undefined || typeof fingerprint === 'string' || fingerprint instanceof Uint8Array, 'fingerprint must be a string or a Buffer');
  settings.fingerprint = fingerprint === undefined ? null : Buffer.from(fingerprint);
  return settings;
}

module.exports = { readSettings };
