'use strict';
/** The state file: sdk/SPEC.md, section 13. All SDKs use the same file. */
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { setTimeout: sleep } = require('node:timers/promises');
const { reasonOf } = require('./errors');
const { isInt, isObject, isText, jsonObject, newerVersion, own, MAX_KEY_CHANGES, MAX_SEQUENCE, MAX_TIME, VERSION } = require('./protocol');

const FORMAT = 'wardfix/state/v1';
const LARGEST = 1024 * 1024;
const { O_CREAT, O_RDONLY, O_RDWR, O_NONBLOCK = 0 } = fs.constants;

/** The usual place of each system for data that belongs to one user on one computer; null when there is none. */
function defaultFolder(system = process.platform, env = process.env, home = os.homedir()) {
  const paths = system === 'win32' ? path.win32 : path.posix;
  const below = (base, ...names) => (base && paths.isAbsolute(base) ? paths.join(base, ...names) : null);
  if (env.WARDFIX_STATE_DIR?.trim()) return env.WARDFIX_STATE_DIR.trim();
  if (system === 'win32') return below(env.LOCALAPPDATA || (home && paths.join(home, 'AppData', 'Local')), 'Wardfix');
  if (system === 'darwin') return below(home, 'Library', 'Application Support', 'Wardfix');
  return below(env.XDG_STATE_HOME, 'wardfix') ?? below(home, '.local', 'state', 'wardfix');
}

/** On Windows a virus scanner or a second copy of the program can hold a file for a moment. */
async function patiently(action) {
  for (const pause of [20, 50, 100, 200, 400, 0]) {
    try {
      return await action();
    } catch (error) {
      if (!pause || !['EPERM', 'EACCES', 'EBUSY'].includes(error?.code) || process.platform !== 'win32') throw error;
      await sleep(pause);
    }
  }
  return undefined;
}

const remove = (file) => patiently(() => fs.promises.unlink(file)).catch(() => {});

/**
 * One attempt at a lock between processes that the system gives back when the process dies. Resolves to a function that
 * gives it back. Node offers no flock and no LockFileEx, but these do the same:
 *
 * - Windows: the file is opened so that nobody else can open it. That also keeps out the SDKs that lock a part of the file.
 * - macOS and BSD: `open` takes the lock of `flock` itself.
 * - Linux: a socket with a name in memory (nothing on the disk). It does not see the `flock` of SDKs in other languages.
 */
const EXCLUSIVE = process.platform === 'win32' ? 0x10000000 /* UV_FS_O_EXLOCK */ : 0x20 /* O_EXLOCK */;
async function tryLock(file) {
  if (process.platform !== 'linux' && process.platform !== 'android') {
    const handle = await fs.promises.open(file, O_RDWR | O_CREAT | O_NONBLOCK | EXCLUSIVE, 0o600);
    return () => handle.close().catch(() => {});
  }
  const folder = await fs.promises.realpath(path.dirname(file));
  const name = crypto.createHash('sha256').update(path.join(folder, path.basename(file))).digest('hex');
  const server = net.createServer((socket) => socket.destroy()).unref();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen({ path: `\0wardfix-${name}`, exclusive: true }, resolve);
  });
  return () => new Promise((resolve) => { server.close(resolve); });
}

const TAKEN = ['EBUSY', 'EAGAIN', 'EWOULDBLOCK', 'EADDRINUSE'];

/** Tries for `wait` ms. Resolves to the function that gives the lock back, or to null if somebody else has it. */
async function lock(file, wait) {
  const giveUp = performance.now() + wait;
  for (;;) {
    try {
      return await tryLock(file);
    } catch (error) {
      if (!TAKEN.includes(error?.code)) throw error;
      if (performance.now() >= giveUp) return null;
      await sleep(25);
    }
  }
}

/** A copy of the named texts, or null if one is missing, no text, or longer than `limit`. */
function texts(value, names, limit) {
  if (!isObject(value) || !names.every((name) => typeof own(value, name) === 'string' && value[name].length <= limit)) return null;
  return Object.fromEntries(names.map((name) => [name, value[name]]));
}

/**
 * One small JSON file per product, user and computer. A problem with the disk never stops the program: then the values live
 * in memory until it ends, and `error` says why.
 */
class State {
  #queue = Promise.resolve();

  constructor(folder, appId, hwid) {
    this.folder = folder ? path.resolve(folder, appId) : null;
    this.error = '';
    this.data = {};
    this.appId = appId;
    this.hwid = hwid;
  }

  get file() { return path.join(this.folder, 'state.json'); }

  async load() {
    this.data = await this.#read() ?? {};
    return this;
  }

  /** Only what has the right form. The file belongs to the user, so it can contain anything. */
  #clean(raw) {
    const out = {};
    if (own(raw, 'format') !== FORMAT || own(raw, 'app_id') !== this.appId) return out;
    const changes = own(raw, 'key_changes');
    if (Array.isArray(changes) && changes.length > 0 && changes.length <= MAX_KEY_CHANGES) {
      const kept = changes.map((change) => texts(change, ['statement', 'signature'], 6000));
      if (kept.every(Boolean)) out.key_changes = kept;
    }
    if (own(raw, 'hwid') !== this.hwid) return out; // copied from another computer: only what proves itself is of use here
    for (const [name, fields, limit] of [
      ['installation', ['id', 'token'], 120], ['offline_pass', ['pass', 'sig', 'kid'], 100_000], ['report', ['release_id', 'state', 'detail'], 200]]) {
      const value = texts(own(raw, name), fields, limit);
      if (value) out[name] = value;
    }
    const update = own(raw, 'update');
    const known = texts(update, ['release_id', 'version'], 64);
    if (known && isInt(own(update, 'sequence'), 1, MAX_SEQUENCE)) out.update = { ...known, sequence: update.sequence };
    if (isInt(own(raw, 'latest_seen'), 1, MAX_TIME)) out.latest_seen = raw.latest_seen;
    if (isInt(own(raw, 'installed_sequence'), 1, MAX_SEQUENCE)) out.installed_sequence = raw.installed_sequence;
    if (isText(own(raw, 'installed_version'), VERSION)) out.installed_version = raw.installed_version;
    return out;
  }

  /** null: there is no file, or it cannot be used. */
  async #read() {
    if (this.folder === null) return null;
    try {
      const raw = await patiently(async () => {
        const handle = await fs.promises.open(this.file, O_RDONLY | O_NONBLOCK);
        try {
          const info = await handle.stat(); // a link to a device could go on for ever
          return info.isFile() && info.size <= LARGEST ? await handle.readFile() : Buffer.alloc(0);
        } finally {
          await handle.close();
        }
      });
      return raw.length <= LARGEST ? this.#clean(jsonObject(raw)) : null;
    } catch (error) {
      if (error?.code !== 'ENOENT' && error?.syscall) this.error = reasonOf(error);
      return null; // not there, or damaged: start again
    }
  }

  /** Complete or not at all: a new file under another name, flushed to the disk, then put in place. */
  async #write(data) {
    const text = JSON.stringify({ format: FORMAT, app_id: this.appId, hwid: this.hwid, ...data }, null, 1);
    const part = `${this.file}.${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`;
    const handle = await fs.promises.open(part, 'wx', 0o600);
    try {
      try {
        await handle.writeFile(text);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await patiently(() => fs.promises.rename(part, this.file));
    } catch (error) {
      await remove(part);
      throw error;
    }
  }

  /** Reads again, edits, writes: a second copy of the program may have written in the meantime. Never rejects because of the disk. */
  change(edit) {
    const run = this.#queue.then(() => this.#change(edit));
    this.#queue = run.catch(() => {});
    return run;
  }

  async #change(edit) {
    const edited = (data) => { edit(data); return data; };
    const memory = this.data;
    if (this.folder === null) {
      this.data = edited({ ...memory });
      return;
    }
    let release = null;
    try {
      await fs.promises.mkdir(this.folder, { recursive: true, mode: 0o700 });
      release = await lock(path.join(this.folder, 'state.lock'), 2000).catch(() => null); // without it we go on all the same
      this.error = '';
      const disk = await this.#read();
      const data = { ...(disk ?? memory) };
      const highest = Math.max(memory.installed_sequence ?? 0, data.installed_sequence ?? 0);
      if (highest) data.installed_sequence = highest; // never goes down
      const newest = newerVersion(memory.installed_version ?? '', data.installed_version ?? '');
      if (newest) data.installed_version = newest; // neither does this
      // Nor does a release key that was followed get lost, for example because the disk was full at that moment.
      if ((memory.key_changes?.length ?? 0) > (data.key_changes?.length ?? 0)) data.key_changes = memory.key_changes;
      edit(data);
      if (!isDeepStrictEqual(data, disk)) await this.#write(data);
      this.data = data;
    } catch (error) {
      this.error = reasonOf(error);
      this.data = edited({ ...memory });
    } finally {
      await release?.();
    }
  }
}

module.exports = { State, defaultFolder, lock, patiently, remove, texts };
