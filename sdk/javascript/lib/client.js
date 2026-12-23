'use strict';
/** The client: sessions, sign-in, heartbeat, offline use, updates and notices. Rules: sdk/SPEC.md, sections 6 to 12. */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const clock = require('./clock');
const {
  SDKError, NetworkError, IntegrityError, SessionExpiredError, AuthError, RateLimitedError, UpdateRequiredError, MaintenanceError, UpdateError, reasonOf,
} = require('./errors');
const { rawFingerprint, programHash } = require('./device');
const { download, fileProblem } = require('./download');
const { Network, within, LARGE } = require('./network');
const { readSettings } = require('./settings');
const { State, texts } = require('./state');
const p = require('./protocol');

const { own, isInt, isObject, plainText, MAX_TIME } = p;
const SIDE_SESSION = 50_000; // ms; the server closes a session without a sign-in after 60 s
const PASS_ON_DISK = 3600; // seconds
const ID = /^[a-z2-7]{26}$/;

// The server is there but gave no verdict. For the offline pass this is the same as not reaching it.
const NO_VERDICT = ['BUSY', 'INTERNAL_ERROR'];
// Refusals that say nothing about whether this customer may use the program: the offline pass stays.
const PASS_STAYS = [...NO_VERDICT, 'RATE_LIMITED', 'MAINTENANCE', 'UPDATE_REQUIRED', 'SESSION_LIMIT', 'LIMIT_REACHED', 'INVALID_PARAMS',
  'INVALID_REQUEST', 'UNKNOWN_METHOD', 'ALREADY_AUTHENTICATED', 'NOT_AUTHENTICATED'];
// These may be about a typing mistake. They count only when the same details were accepted before.
const MAYBE_TYPO = ['INVALID_CREDENTIALS', 'BLOCKED', 'KEY_USED', 'KEY_EXPIRED', 'KEY_REQUIRED', 'USERNAME_TAKEN', 'REGISTRATION_CLOSED'];
// A report that is refused for one of these reasons is tried again later.
const REPORT_WAITS = [...NO_VERDICT, 'RATE_LIMITED', 'BLOCKED', 'MAINTENANCE', 'INSTALLATION_UNKNOWN'];

// What must not be visible in an object that a program may log: the fields of a refusal and the download link of an offer.
const refusals = new WeakMap();
const offers = new WeakMap();

class User {
  constructor(fields) {
    Object.assign(this, fields);
    Object.freeze(this);
  }

  /** The tier with this name, or undefined. */
  tier(name) { return this.tiers.find((tier) => tier.name === name); }

  /** Does the access level of this user reach `level`? */
  hasLevel(level) { return this.level >= level; }
}

class Update {
  constructor(fields) {
    Object.assign(this, fields);
    Object.freeze(this);
  }

  /** false: `downloadRefused` says why. */
  get canDownload() { return this.downloadRefused === ''; }
}

class ProxyResponse {
  constructor(status, contentType, body) {
    this.status = status;
    this.contentType = contentType;
    // Not shown when somebody logs the object.
    Object.defineProperty(this, 'body', { value: body });
    Object.freeze(this);
  }

  text() { return this.body.toString('utf8'); }

  json() { return JSON.parse(this.text()); }
}

const text = (value) => (typeof value === 'string' ? value : '');
const timeOrNull = (value) => (isInt(value, 0, MAX_TIME) ? value : null);
const mustBeText = (values) => {
  // The value itself is not repeated: it may be a password in the wrong place.
  for (const [name, value] of Object.entries(values)) if (typeof value !== 'string') throw new TypeError(`${name} must be a text`);
};

/** The user of a signed answer. Throws when it is not in it. */
function readUser(raw) {
  if (!isObject(raw) || typeof own(raw, 'username') !== 'string' || !Number.isSafeInteger(own(raw, 'level'))) throw new IntegrityError('the answer has the wrong form');
  const tiers = (Array.isArray(own(raw, 'tiers')) ? raw.tiers : []).filter(isObject).map((tier) => Object.freeze({
    name: text(own(tier, 'name')),
    level: Number.isSafeInteger(own(tier, 'level')) ? tier.level : 0,
    expiresAt: timeOrNull(own(tier, 'expires_at')),
    active: own(tier, 'active') === true,
  }));
  return new User({
    username: raw.username, level: raw.level, tiers: Object.freeze(tiers), createdAt: timeOrNull(own(raw, 'created_at')), lastLogin: timeOrNull(own(raw, 'last_login')), offline: false,
  });
}

/** The error for a refusal. What a program must not log stays outside of it, in `refusals`. */
function refusal(code, message, data) {
  const { installation, offline_pass: _pass, security_release: _release, ...rest } = isObject(data) ? data : {};
  const [name, words] = [plainText(code) || 'ERROR', plainText(message)]; // they end up in logs and terminals
  let error;
  if (name === 'RATE_LIMITED' || name === 'BLOCKED') error = new RateLimitedError(name, words, rest, timeOrNull(own(rest, 'retry_after')) ?? 0);
  else if (name === 'UPDATE_REQUIRED') error = new UpdateRequiredError(words, rest, text(own(rest, 'download_url')));
  else if (name === 'MAINTENANCE') error = new MaintenanceError(words, rest);
  else error = new AuthError(name, words, rest);
  refusals.set(error, isObject(data) ? data : {});
  return error;
}

/** The data of an answer, or the refusal in it as an error. */
function dataOf(result) {
  if (own(result, 'ok') !== true) throw refusal(own(result, 'code'), own(result, 'message'), own(result, 'data'));
  return isObject(own(result, 'data')) ? result.data : {};
}

const warn = (message) => process.emitWarning(message, 'WardfixWarning');

// Clients with an open session. When the program has nothing left to do, they sign out: an open session counts against the
// customer's limit until it times out. After process.exit() or a signal this does not happen; Node allows no more calls then.
const signedIn = new Set();
let watching = false;
function watchTheEnd(client) {
  signedIn.add(client);
  if (watching) return;
  watching = true;
  process.on('beforeExit', () => { for (const one of signedIn) one.close(); });
}

const INSIDE = Symbol('inside');

class Client {
  #settings; #network; #state; #hwid;
  #queue = Promise.resolve();
  #closing = null;
  #stop = new AbortController();
  #session = null; // the one somebody signs in with
  #side = null; // one without a sign-in, for updates and notices
  #credentials = null;
  #accepted = false; // false: typed in while offline, so they may be wrong
  #user = null;
  #offline = false;
  #beating = null;
  #pass = null; // the opened document, and below the signed answer it came from
  #passAnswer = null;
  #latestSeen = null;
  #serverTime = null;
  #heldFix = null; // the security release named in a refused sign-in
  #app = null;
  #noticesWaiting = 0;
  #latest = null;
  #support = null;
  #programHash;

  constructor(inside, settings) {
    if (inside !== INSIDE) throw new TypeError('use "await Client.open(...)" instead of "new Client(...)"');
    this.#settings = settings;
    this.#network = new Network(settings);
  }

  static async open(options = {}) {
    if (process.type === 'renderer') throw new SDKError('this SDK belongs into the main process of Electron, not into a page');
    const settings = readSettings(options);
    if (!await p.cipherWorks()) {
      throw new SDKError('this runtime has no ChaCha20-Poly1305, neither in crypto.createCipheriv nor in Web Crypto. Use a newer Node.js or Electron');
    }
    const client = new Client(INSIDE, settings);
    await client.#prepare();
    return client;
  }

  async #prepare() {
    const { appId, fingerprint, stateFolder } = this.#settings;
    this.#hwid = p.computeHwid(appId, fingerprint ?? await rawFingerprint());
    this.#state = await new State(stateFolder, appId, this.hwid).load();
    this.#latestSeen = this.#state.data.latest_seen ?? null;
    const answer = this.#state.data.offline_pass;
    this.#pass = this.#openPass(answer).doc;
    this.#passAnswer = this.#pass ? answer : null;
    await this.#noticeInstalledUpdate();
  }

  // --- what the program can ask without waiting ------------------------------------------------------------------

  get user() { return this.authenticated ? this.#user : null; }

  get authenticated() { return this.#user !== null && (this.#online || this.#offline); }

  /** Somebody is signed in at the server. A session alone does not say so: the connection can break between the two steps. */
  get #online() { return this.#session?.signedIn === true; }

  get offline() { return this.#offline; }

  get app() { return this.#app; }

  get hwid() { return this.#hwid.toString('hex'); }

  get platform() { return this.#settings.platform; }

  get channel() { return this.#settings.channel; }

  get serverTime() { return this.#serverTime; }

  get noticesWaiting() { return this.#noticesWaiting; }

  get latest() { return this.#latest; }

  get support() { return this.#support; }

  get stateError() { return this.#state.error; }

  offlineStatus() {
    if (this.#pass === null) return { usable: false, reason: 'no_pass', until: null, secondsLeft: 0, level: 0 };
    const now = clock.now();
    const until = this.#pass.valid_until;
    const { reason, level } = p.judgePass(this.#pass, now, this.#latestSeen);
    const usable = reason === 'valid';
    return { usable, reason, until, secondsLeft: usable ? until - now : 0, level };
  }

  // --- one after the other --------------------------------------------------------------------------------------------

  /**
   * Every call waits here for the one before. That is the lock around "take a number, send, read the answer": the number is
   * the nonce of the encryption, so it must never be used twice.
   */
  #inTurn(work) {
    const run = this.#queue.then(work);
    this.#queue = run.catch(() => {});
    return run;
  }

  /** For calls of the program. Sockets and timers of the SDK do not keep the process alive; a call somebody waits for does. */
  async #awake(work) {
    if (this.#closing) throw new SDKError('the client is closed');
    const awake = setInterval(() => {}, 2 ** 30);
    try {
      return await work();
    } finally {
      clearInterval(awake);
    }
  }

  #call(work) {
    return this.#awake(() => this.#inTurn(() => {
      if (this.#closing) throw new SDKError('the client is closed');
      return work();
    }));
  }

  // --- sessions -----------------------------------------------------------------------------------------------------------

  #endAccess() {
    this.#session = null;
    this.#user = null;
    this.#offline = false;
  }

  /** A new session. With `update` the server also lets a program in that is too old to sign in, so that it can get the fix. */
  async #handshake(update) {
    const { ownerId, appId, version, publicKeys, serverUrl } = this.#settings;
    const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
    const clientNonce = crypto.randomBytes(32);
    const request = {
      v: 1, owner_id: ownerId, app_id: appId, version, hwid: p.b64u(this.#hwid),
      client_pub: p.b64u(publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)), client_nonce: p.b64u(clientNonce),
      kids: [...publicKeys.keys()].slice(0, 16), ...(update ? { update: true } : {}),
    };
    const { status, body } = await this.#network.post(`${serverUrl}/api/v1/init`, Buffer.from(JSON.stringify(request)), 'application/json',
      { signal: this.#stop.signal });
    if (status !== 200) throw new NetworkError(`the handshake failed with HTTP ${status}`);
    const { session, body: data } = p.finishHandshake(body, { publicKeys, ownerId, appId, version, hwid: this.#hwid, privateKey, clientNonce });
    if (session === null) throw refusal(own(data, 'code'), own(data, 'message'), isObject(own(data, 'data')) ? data.data : data);
    const said = (name) => text(own(data.app, name));
    this.#app = Object.freeze({
      name: said('name'), status: said('status'), latestVersion: said('latest_version'), minVersion: said('min_version'), downloadUrl: said('download_url'), message: said('message'),
    });
    this.#sawServerTime(own(data, 'server_time'));
    return { ...session, opened: performance.now(), pid: process.pid };
  }

  /** One request in a session. After SessionExpiredError and IntegrityError the session must not be used again. */
  async #exchange(session, method, params, { total, signal = this.#stop.signal } = {}) {
    // Two processes must never use the same numbers. A snapshot of a running program can make a second one.
    if (session.pid !== process.pid) throw new SessionExpiredError('this session belongs to another process');
    session.counter += 1n;
    const { counter, id } = session;
    const frame = await p.encodeRequest(session.c2s, id, counter, Buffer.from(JSON.stringify({ m: method, p: params })));
    const payload = method === 'payload.get';
    const limits = payload ? { limit: LARGE, total: Math.max(600_000, 3 * this.#settings.timeout) } : { total };
    const { status, body } = await this.#network.post(`${this.#settings.serverUrl}/api/v1/rpc`, frame, 'application/octet-stream', { ...limits, signal });
    if (status === 401 || status === 409) throw new SessionExpiredError('the session is over');
    if (status === 400) throw new IntegrityError('the server did not understand the request; it may have been changed on the way');
    if (status !== 200) throw new NetworkError(`the call failed with HTTP ${status}`);
    const plain = await p.decodeResponse(body, { s2c: session.s2c, publicKey: session.publicKey, sessionId: id, counter });
    try {
      const { result, take } = p.answerObject(plain);
      if (own(result, 'ok') === undefined) throw new RangeError('no ok');
      if (payload && isObject(own(result, 'data'))) result.data.data = take(own(result.data, 'data'));
      return result;
    } catch {
      throw new IntegrityError('the answer has the wrong form');
    }
  }

  async #once(method, params) {
    try {
      return await this.#exchange(this.#session, method, params);
    } catch (error) {
      if (error instanceof SessionExpiredError) this.#session = null;
      if (error instanceof IntegrityError) this.#endAccess();
      throw error;
    }
  }

  /** A call that needs a sign-in. If there is no session or it is over, it signs in again with the same details and repeats the call once. */
  async #rpc(method, params, retry = true) {
    let result;
    try {
      if (!this.#online) throw new SessionExpiredError('nobody is signed in');
      result = await this.#once(method, params);
    } catch (error) {
      if (!(error instanceof SessionExpiredError) || !retry || this.#credentials === null) throw error;
      await this.#signInAgain();
      result = await this.#once(method, params);
    }
    return dataOf(result);
  }

  // --- sign-in ---------------------------------------------------------------------------------------------------------------

  async #signInAgain() {
    this.#session = null;
    try {
      await this.#signIn(this.#credentials, !this.#accepted);
    } catch (error) {
      this.#afterRefusal(error);
      throw error;
    }
  }

  /** Access ends with every answer that is a verdict, and with one that is not genuine. */
  #afterRefusal(error) {
    const verdict = error instanceof AuthError && ![...NO_VERDICT, 'RATE_LIMITED'].includes(error.code);
    if (verdict || error instanceof IntegrityError || error instanceof SessionExpiredError) this.#endAccess();
  }

  /** One sign-in at the server. `typed`: a person just entered these details, so they may be wrong. */
  async #signIn(credentials, typed, method = credentials.method, params = credentials.params) {
    let data;
    try {
      const hash = await this.#clientHash();
      const all = { ...params, platform: this.platform, ...(hash ? { client_hash: hash } : {}) };
      this.#session ??= await this.#handshake(false);
      data = dataOf(await this.#once(method, all));
    } catch (error) {
      if (error instanceof AuthError) await this.#refused(error, typed);
      // Nobody knows whether the server let us in. A second attempt in the same session could be told "already signed in".
      if (error instanceof NetworkError) this.#session = null;
      throw error;
    }
    await this.#absorb(data);
    [this.#credentials, this.#accepted] = [credentials, true];
  }

  #clientHash() {
    this.#programHash ??= this.#settings.clientHash === undefined ? programHash() : Promise.resolve(this.#settings.clientHash);
    return this.#programHash;
  }

  #enter(credentials, method, params) {
    return this.#call(async () => {
      // Unless somebody is signed in at the server (then it decides): what an earlier person typed must not come back by itself.
      if (!this.#online) this.#forgetSignIn(true);
      try {
        await this.#signIn(credentials, true, method, params).catch((error) => {
          // The server drops a session without a sign-in after 60 s, for example while the user looks for the key. Once more.
          if (!(error instanceof SessionExpiredError)) throw error;
          this.#forgetSignIn();
          return this.#signIn(credentials, true, method, params);
        });
      } catch (error) {
        // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
        if (method === 'register' || !await this.#continueOffline(error, credentials)) throw error;
        [this.#credentials, this.#accepted] = [credentials, false]; // tried again at every heartbeat
      }
      watchTheEnd(this);
      this.#startHeartbeat();
      const user = this.#user;
      if (!this.#offline) await this.#sendReport();
      return user;
    });
  }

  async license(key) {
    mustBeText({ key });
    return this.#enter({ method: 'license', params: { key } });
  }

  async login(username, password) {
    mustBeText({ username, password });
    return this.#enter({ method: 'login', params: { username, password } });
  }

  async register(username, password, key) {
    mustBeText({ username, password });
    const params = { username, password };
    return this.#enter({ method: 'login', params }, 'register', key ? { ...params, key: String(key) } : params);
  }

  redeem(key) {
    return this.#call(async () => {
      mustBeText({ key });
      this.#user = readUser(own(await this.#rpc('redeem', { key }), 'user'));
      return this.#user;
    });
  }

  check() { return this.#call(() => this.#check()); }

  async #check() {
    try {
      await this.#absorb(await this.#rpc('check', { platform: this.platform }));
    } catch (error) {
      if (error instanceof AuthError) {
        await this.#refused(error, false);
        this.#afterRefusal(error);
      }
      if (this.#credentials === null || !await this.#continueOffline(error, this.#credentials)) throw error;
    }
    return this.#user;
  }

  // --- what an answer changes ----------------------------------------------------------------------------------------------------

  #sawServerTime(value) {
    if (!isInt(value, 1, MAX_TIME)) return;
    this.#serverTime = value;
    this.#latestSeen = value; // signed and fresh, so it also puts right a clock that once ran ahead
  }

  /** Takes over the answer to a good sign-in or `check`. */
  async #absorb(data) {
    let user;
    try {
      user = readUser(own(data, 'user'));
    } catch (error) {
      this.#endAccess();
      throw error;
    }
    [this.#user, this.#offline, this.#heldFix] = [user, false, null];
    if (this.#session !== null) this.#session.signedIn = true;
    this.#sawServerTime(own(data, 'server_time'));
    const latest = own(data, 'latest');
    if (latest !== undefined) {
      this.#latest = isObject(latest) ? Object.freeze({
        version: text(own(latest, 'version')), sequence: isInt(own(latest, 'sequence'), 1, p.MAX_SEQUENCE) ? latest.sequence : 0, security: own(latest, 'security') === true,
      }) : null;
    }
    await this.#absorbInstallation(data);
    const answer = own(data, 'offline_pass');
    const { reason, doc } = this.#openPass(answer);
    this.#pass = doc;
    this.#passAnswer = doc ? texts(answer, ['pass', 'sig', 'kid'], 100_000) : null;
    if (doc) this.#sawServerTime(Math.max(doc.issued_at, this.#serverTime ?? 0));
    else if (reason !== 'no_pass') warn(`the server sent an offline pass that cannot be used: ${reason}`);
    await this.#savePass();
  }

  async #absorbInstallation(data) {
    const installation = texts(own(data, 'installation'), ['id', 'token'], 120);
    const waiting = own(data, 'notices');
    this.#noticesWaiting = isInt(waiting, 0, 2 ** 31) ? waiting : 0;
    if (installation && !isDeepStrictEqual(installation, this.#state.data.installation)) await this.#state.change((d) => { d.installation = installation; });
  }

  /** The real server said no. A pass must not outlive that, unless the answer was about something else. */
  async #refused(error, typed) {
    const data = refusals.get(error);
    if (data === undefined) return; // looked at already
    refusals.delete(error);
    if (error.code === 'SUBSCRIPTION_EXPIRED') {
      this.#heldFix = isObject(own(data, 'security_release')) ? data.security_release : null;
      await this.#absorbInstallation(data);
    }
    if (!PASS_STAYS.includes(error.code) && !(typed && MAYBE_TYPO.includes(error.code))) await this.#dropPass();
  }

  // --- offline use --------------------------------------------------------------------------------------------------------------------

  #openPass(answer) {
    const { publicKeys, appId } = this.#settings;
    return p.openPass(answer, { publicKeys, appId, hwid: this.hwid });
  }

  /** Every check brings a new pass. The disk gets one an hour, or when something else than its dates changed. */
  async #savePass(always = false) {
    const stored = this.#state.data;
    if (this.#passAnswer === null) {
      if (stored.offline_pass) await this.#dropPass();
      return;
    }
    const [answer, seen] = [this.#passAnswer, this.#latestSeen];
    const old = this.#openPass(stored.offline_pass).doc;
    if (old && !always) {
      const rest = ({ issued_at: _issued, valid_until: _until, ...others }) => others;
      const age = this.#pass.issued_at - old.issued_at;
      if (isDeepStrictEqual(rest(old), rest(this.#pass)) && age >= 0 && age < PASS_ON_DISK && old.valid_until <= this.#pass.valid_until
        && (stored.latest_seen ?? 0) <= (seen ?? 0)) return;
    }
    if (!isDeepStrictEqual(stored.offline_pass, answer) || stored.latest_seen !== seen) {
      await this.#state.change((d) => { d.offline_pass = answer; if (seen) d.latest_seen = seen; });
    }
  }

  async #dropPass() {
    this.#pass = null;
    this.#passAnswer = null;
    if (this.#state.data.offline_pass) await this.#state.change((d) => { delete d.offline_pass; });
  }

  /** After `error`, go on with the offline pass if there is one. false: `error` stands. */
  async #continueOffline(error, credentials) {
    const unreachable = error instanceof NetworkError;
    if (!unreachable && !(error instanceof AuthError && NO_VERDICT.includes(error.code))) return false;
    const status = this.offlineStatus();
    // The name can be compared here. A password or a key cannot be checked without the server.
    const typed = credentials.params.username;
    const other = status.usable && typed !== undefined && typed.toLowerCase() !== this.#pass.user.toLowerCase();
    if (!status.usable || other) {
      if (unreachable) error.offline = other ? 'other_user' : status.reason;
      this.#offline = false;
      return false;
    }
    const now = clock.now();
    this.#user = new User({
      username: this.#pass.user,
      level: status.level,
      tiers: Object.freeze(this.#pass.tiers.map((t) => Object.freeze({
        name: t.name, level: t.level, expiresAt: t.expires_at, active: t.expires_at === null || t.expires_at > now,
      }))),
      createdAt: null,
      lastLogin: null,
      offline: true,
    });
    this.#offline = true;
    if (now > (this.#latestSeen ?? 0)) {
      this.#latestSeen = now;
      if (now - (this.#state.data.latest_seen ?? 0) >= p.CLOCK_TOLERANCE) await this.#state.change((d) => { d.latest_seen = now; });
    }
    return true;
  }

  forget() {
    return this.#call(async () => {
      this.#pass = null;
      this.#passAnswer = null;
      await this.#state.change((d) => { for (const name of ['offline_pass', 'installation', 'report']) delete d[name]; });
    });
  }

  // --- the rest of the calls ----------------------------------------------------------------------------------------------------------------

  async getVar(name) { return text(own(await this.#call(() => this.#rpc('var.get', { name })), 'value')); }

  async getUserVar(name) { return text(own(await this.#call(() => this.#rpc('uservar.get', { name })), 'value')); }

  async setUserVar(name, value) { await this.#call(() => this.#rpc('uservar.set', { name, value })); }

  async getPayload(name) {
    const data = await this.#call(() => this.#rpc('payload.get', { name }));
    try {
      if (own(data, 'data') === undefined) throw new RangeError('no data');
      return p.base64Decode(data.data);
    } catch {
      throw new IntegrityError('the payload has the wrong form');
    }
  }

  async call(name, params = {}) {
    const data = await this.#call(() => this.#rpc('proxy.call', { name, params }));
    try {
      return new ProxyResponse(isInt(own(data, 'status'), 0, 999) ? data.status : 0, text(own(data, 'content_type')), p.base64Decode(own(data, 'body') ?? ''));
    } catch {
      throw new IntegrityError('the answer has the wrong form');
    }
  }

  async log(message) { await this.#call(() => this.#rpc('log', { message: String(message).slice(0, 256) })); }

  selfban(reason = '') {
    return this.#call(async () => {
      await this.#rpc('selfban', { reason: String(reason).slice(0, 256) }, false);
      this.#forgetSignIn();
      await this.#dropPass();
    });
  }

  /** Back to the beginning. An open session without a sign-in can be kept for the next one. */
  #forgetSignIn(keepSession = false) {
    this.#stopHeartbeat();
    const session = this.#session;
    this.#endAccess();
    if (keepSession) this.#session = session;
    this.#credentials = null;
    signedIn.delete(this);
  }

  logout() {
    return this.#call(async () => {
      this.#stopHeartbeat();
      try {
        if (this.#online) await this.#rpc('logout', {}, false);
      } finally {
        this.#forgetSignIn();
      }
    });
  }

  /** Signs out if somebody is signed in. Never rejects, and waits only a few seconds. */
  close() {
    this.#closing ??= this.#awake(() => this.#finish()).catch(() => {});
    return this.#closing;
  }

  async #finish() {
    this.#stopHeartbeat();
    signedIn.delete(this);
    await within(this.#queue, 3000).catch(() => {
      this.#stop.abort(new NetworkError('the client was closed'));
      return within(this.#queue, 1000).catch(() => {});
    });
    this.#stop.abort(new NetworkError('the client was closed')); // ends downloads
    if (this.#online) {
      await this.#savePass(true).catch(() => {});
      await this.#exchange(this.#session, 'logout', {}, { total: 4000, signal: null }).catch(() => {});
    }
    this.#endAccess();
    this.#side = null;
    this.#credentials = null;
  }

  // --- heartbeat ------------------------------------------------------------------------------------------------------------------------------------

  #startHeartbeat() {
    const interval = this.#settings.heartbeat;
    if (interval === 0 || this.#beating !== null) return;
    const beating = { failures: 0, last: clock.now(), timer: null };
    this.#beating = beating;
    const next = () => {
      // A slightly random interval keeps thousands of programs from asking in the same second after an outage.
      beating.timer = setTimeout(beat, interval * (0.9 + Math.random() * 0.2)).unref();
    };
    const beat = async () => {
      const reason = await this.#inTurn(() => this.#beat(beating));
      if (reason !== '') this.#tell(reason);
      else if (this.#beating === beating) next();
    };
    next();
  }

  #stopHeartbeat() {
    clearTimeout(this.#beating?.timer);
    this.#beating = null;
  }

  /** One check in the background. "" = go on, anything else: access ended for this reason. */
  async #beat(beating) {
    if (this.#beating !== beating || this.#closing) return ''; // stopped while it waited for its turn
    if (clock.now() - beating.last > (2 * this.#settings.heartbeat) / 1000 + 60) beating.failures = 0; // the computer slept: give the network time to come back
    let reason = '';
    try {
      await this.#check();
      beating.failures = 0;
    } catch (error) {
      if (this.#beating !== beating || this.#closing) return ''; // closed while the call was running
      if (error instanceof AuthError && !NO_VERDICT.includes(error.code)) {
        reason = error.code === 'RATE_LIMITED' ? '' : error.code; // asked too often is no verdict: many people can be behind one address
      } else if (error instanceof IntegrityError || error instanceof SessionExpiredError) {
        reason = error.name;
      } else {
        if (!(error instanceof SDKError)) warn(`the heartbeat failed: ${reasonOf(error)}`);
        beating.failures += 1;
        if (beating.failures >= 3) {
          reason = { expired: 'OFFLINE_EXPIRED', clock_turned_back: 'CLOCK_TURNED_BACK' }[this.offlineStatus().reason] ?? 'NETWORK';
        }
      }
    }
    beating.last = clock.now();
    if (reason !== '') this.#forgetSignIn();
    return reason;
  }

  async #tell(reason) {
    try {
      await this.#settings.onInvalid(reason);
    } catch (error) {
      warn(`onInvalid failed: ${reasonOf({ name: error?.name })}`); // the program's own handler; access stays withdrawn
    }
  }

  // --- updates and notices: also without a sign-in ------------------------------------------------------------------------------------------------------

  /**
   * A call that also works before a sign-in. It uses the session of the signed-in user if there is one, otherwise a session
   * of its own, so that asking for an update never disturbs a sign-in.
   */
  async #openCall(method, params) {
    if (this.#online && !this.#offline) {
      try {
        return dataOf(await this.#once(method, params));
      } catch (error) {
        if (!(error instanceof SessionExpiredError)) throw error; // otherwise the next check signs in again; this call goes on without
      }
    }
    const token = this.#state.data.installation?.token;
    const all = token ? { ...params, installation: token } : params;
    let result;
    for (const last of [false, true]) {
      if (this.#side === null || performance.now() - this.#side.opened > SIDE_SESSION) this.#side = await this.#handshake(true);
      try {
        result = await this.#exchange(this.#side, method, all);
        break;
      } catch (error) {
        if (error instanceof SessionExpiredError || error instanceof IntegrityError) this.#side = null;
        if (last || !(error instanceof SessionExpiredError)) throw error;
      }
    }
    if (own(result, 'code') === 'INSTALLATION_UNKNOWN') await this.#state.change((d) => { delete d.installation; });
    return dataOf(result);
  }

  /** The whole check of one release (steps A and B), with the clock and the numbers of this moment. */
  async #judge(offer, changes) {
    const { appId, releaseKey, platform, channel, version } = this.#settings;
    const known = this.#state.data.key_changes ?? [];
    const { key, keep } = p.currentReleaseKey(appId, releaseKey, known, changes);
    // Kept before the release is looked at: it is often still signed with the old key.
    if (!isDeepStrictEqual(keep, known)) await this.#state.change((d) => { d.key_changes = keep; });
    if (offer === null) return { result: 'none', manifest: null };
    const judged = p.checkRelease(offer, {
      releaseKey: key, appId, platform, channel, version, highestInstalled: this.#state.data.installed_sequence ?? 0,
      installedVersion: this.#state.data.installed_version ?? '', now: Math.max(clock.now(), this.#serverTime ?? 0),
    });
    if (judged.result === 'current') await this.#rememberInstalled(judged.manifest.sequence, judged.manifest.version);
    return judged;
  }

  /** Remembers the number and the version as installed (sdk/SPEC.md, section 10, rule 12); neither ever goes down. */
  async #rememberInstalled(sequence, version) {
    const { data } = this.#state;
    if (sequence > (data.installed_sequence ?? 0) || p.newerVersion(data.installed_version ?? '', version) !== data.installed_version) {
      await this.#state.change((d) => p.markInstalled(d, sequence, version));
    }
  }

  checkUpdate(key) { return this.#call(() => this.#checkUpdate(key)); }

  async #checkUpdate(key) {
    const data = await this.#openCall('release.latest', { platform: this.platform, channel: this.channel, ...(key ? { key: String(key) } : {}) });
    this.#sawServerTime(own(data, 'server_time'));
    const support = own(data, 'support');
    if (isObject(support)) this.#support = Object.freeze({ endsAt: timeOrNull(own(support, 'ends_at')), ended: own(support, 'ended') === true });
    let offer = own(data, 'release') ?? null;
    const changes = own(data, 'key_changes') ?? [];
    let { result, manifest } = await this.#judge(offer, changes);
    if (this.#heldFix !== null && result !== 'current' && !(isObject(offer) && isObject(own(offer, 'download')))) {
      // The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
      const held = await this.#judge(this.#heldFix, changes);
      if (held.result === 'update') [offer, result, manifest] = [this.#heldFix, held.result, held.manifest];
    }
    await this.#sendReport();
    if (result !== 'update') return null;
    const refused = own(offer, 'download_refused') === 'LICENSE_EXPIRED' ? 'LICENSE_EXPIRED' : 'LOGIN_REQUIRED';
    const update = new Update({
      id: text(own(offer, 'id')),
      version: manifest.version,
      sequence: manifest.sequence,
      channel: manifest.channel,
      security: manifest.security,
      fileName: manifest.file_name,
      size: manifest.size,
      sha256: manifest.sha256,
      expiresAt: manifest.expires_at,
      notes: plainText(own(offer, 'notes')),
      publishedAt: timeOrNull(own(offer, 'published_at')),
      downloadRefused: isObject(own(offer, 'download')) ? '' : refused,
    });
    offers.set(update, { offer, key });
    return update;
  }

  #offerOf(update) {
    const known = offers.get(update);
    if (known === undefined) throw new TypeError('this is not an update that checkUpdate returned, or only a copy of it');
    return known;
  }

  async downloadUpdate(update, { folder, onProgress, signal } = {}) {
    const known = this.#offerOf(update);
    if (folder !== undefined && (typeof folder !== 'string' || folder === '')) throw new TypeError('folder must be a path');
    if (onProgress !== undefined && typeof onProgress !== 'function') throw new TypeError('onProgress must be a function');
    return this.#awake(async () => {
      const { manifest } = await this.#inTurn(() => this.#judge(known.offer, []));
      if (!update.canDownload) throw new UpdateError(update.downloadRefused);
      const target = path.resolve(folder ?? (this.#state.folder ? path.join(this.#state.folder, 'downloads')
        : await fs.promises.mkdtemp(path.join(os.tmpdir(), 'wardfix-')).catch(() => { throw new UpdateError('CANNOT_WRITE'); })));
      let file;
      try {
        file = await download(target, {
          network: this.#network,
          serverUrl: this.#settings.serverUrl,
          timeout: this.#settings.timeout,
          manifest,
          link: () => own(known.offer, 'download'),
          renew: async () => {
            const fresh = await this.#inTurn(() => this.#checkUpdate(known.key));
            if (fresh === null || fresh.sha256 !== manifest.sha256 || !fresh.canDownload) throw new UpdateError('LINK_EXPIRED');
            known.offer = offers.get(fresh).offer;
          },
          onProgress,
          signal: AbortSignal.any([this.#stop.signal, ...(signal ? [signal] : [])]),
        });
      } catch (error) {
        if (error instanceof UpdateError && ['WRONG_SIZE', 'WRONG_HASH'].includes(error.code)) await this.#inTurn(() => this.#report(update.id, 'failed', error.code));
        throw error;
      }
      await this.#inTurn(async () => {
        await this.#state.change((d) => { d.update = { release_id: update.id, version: manifest.version, sequence: manifest.sequence }; });
        await this.#report(update.id, 'downloaded', '');
      });
      return file;
    });
  }

  async verifyFile(file, update) {
    const known = this.#offerOf(update);
    return this.#awake(async () => {
      const { manifest } = await this.#inTurn(() => this.#judge(known.offer, []));
      const problem = await fileProblem(file, manifest);
      if (problem !== null) throw new UpdateError(problem);
    });
  }

  async reportUpdate(update, state, detail = '') {
    this.#offerOf(update);
    if (!['downloaded', 'installed', 'failed'].includes(state)) throw new TypeError('state must be "downloaded", "installed" or "failed"');
    return this.#call(async () => {
      if (state === 'installed') {
        await this.#rememberInstalled(update.sequence, update.version);
        await this.#state.change((d) => { delete d.update; });
      }
      return this.#report(update.id, state, detail);
    });
  }

  async #report(id, state, detail) {
    const report = { release_id: id, state, detail: String(detail).slice(0, 200) };
    await this.#state.change((d) => { d.report = report; });
    return this.#sendReport();
  }

  /** Delivers the waiting report. Never throws: a lost report must not stop an update or a sign-in. false: later. */
  async #sendReport() {
    const { report } = this.#state.data;
    if (report === undefined) return true;
    try {
      await this.#openCall('update.result', { ...report });
    } catch (error) {
      if (!(error instanceof AuthError) || REPORT_WAITS.includes(error.code)) return false;
    }
    await this.#state.change((d) => { if (isDeepStrictEqual(d.report, report)) delete d.report; });
    return true;
  }

  /** The version that was downloaded is the one that runs now: the installation worked. */
  async #noticeInstalledUpdate() {
    const { update } = this.#state.data;
    if (update === undefined || update.version !== this.#settings.version) return;
    await this.#state.change((d) => {
      p.markInstalled(d, update.sequence, update.version);
      d.report = { release_id: update.release_id, state: 'installed', detail: '' };
      delete d.update;
    });
  }

  async notices(language = 'en') {
    const found = own(await this.#call(() => this.#openCall('notice.list', { language: String(language).slice(0, 16) })), 'notices');
    return (Array.isArray(found) ? found : []).filter((n) => isObject(n) && p.isText(own(n, 'id'), ID)).map((n) => ({
      id: n.id,
      createdAt: timeOrNull(own(n, 'created_at')) ?? 0,
      severity: plainText(own(n, 'severity')),
      exploited: own(n, 'exploited') === true,
      subject: plainText(own(n, 'subject')),
      body: plainText(own(n, 'body')),
      versions: (Array.isArray(own(n, 'versions')) ? n.versions : []).map(plainText),
      fixedIn: plainText(own(n, 'fixed_in')),
      releaseId: plainText(own(n, 'release_id')),
    }));
  }

  async noticeShown(notice) {
    if (!p.isText(notice?.id, ID)) throw new TypeError('this is not a notice');
    await this.#call(() => this.#openCall('notice.shown', { id: notice.id }));
    this.#noticesWaiting = Math.max(0, this.#noticesWaiting - 1);
  }
}

if (Symbol.asyncDispose) {
  Object.defineProperty(Client.prototype, Symbol.asyncDispose, { value() { return this.close(); }, configurable: true, writable: true });
}

module.exports = { Client };
