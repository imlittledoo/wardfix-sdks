'use strict';
/** Fetches the file of an update and checks it: sdk/SPEC.md, section 11. Never starts, installs or unpacks anything. */
const fs = require('node:fs');
const path = require('node:path');
const { UpdateError, NetworkError, RateLimitedError } = require('./errors');
const { hashFile } = require('./device');
const { bounded, contentLength } = require('./network');
const { downloadAddress, externalAddress, isObject, own } = require('./protocol');
const { lock, patiently, remove } = require('./state');

const { O_WRONLY, O_APPEND, O_CREAT, O_EXCL, O_NOFOLLOW = 0 } = fs.constants;
const limits = {
  stall: 30_000, // ms a download may bring nothing
  slowest: 16 * 1024, // bytes a second it must reach on average ...
  grace: 600_000, // ... after this many ms
};

const diskProblem = (error) => new UpdateError(['ENOSPC', 'EDQUOT'].includes(error?.code) ? 'DISK_FULL' : 'CANNOT_WRITE');

/** Something that can be tried again on the disk. Its error becomes an UpdateError. */
const onDisk = (action) => patiently(action).catch((error) => { throw diskProblem(error); });

/** null when the file on the disk is the signed one, otherwise "WRONG_SIZE" or "WRONG_HASH". Reads it from the disk. */
async function fileProblem(file, { size, sha256 }) {
  try {
    const found = await hashFile(file, size);
    if (found.size !== size) return 'WRONG_SIZE';
    return found.sha256 === sha256 ? null : 'WRONG_HASH';
  } catch {
    return 'WRONG_SIZE';
  }
}

const sizeOf = async (file) => {
  try {
    return (await fs.promises.lstat(file)).size;
  } catch {
    return 0;
  }
};

/** Removes what earlier updates left behind. Only names this SDK makes. */
async function tidy(folder, keep) {
  const names = await fs.promises.readdir(folder).catch(() => []);
  for (const name of names) {
    if (/^[0-9]{1,10}-[0-9a-f]{16}(\.part)?$/.test(name) && name.replace('.part', '') !== keep) {
      await fs.promises.rm(path.join(folder, name), { recursive: true, force: true }).catch(() => {});
    }
  }
}

/**
 * `job`: `{ network, serverUrl, timeout, manifest, link(), renew(), onProgress, signal }`. `link()` gives the `download` part
 * of the offer, `renew()` asks the server for a new one. Resolves to the path of the checked file.
 */
async function download(folder, job) {
  const { manifest } = job;
  const name = `${manifest.sequence}-${manifest.sha256.slice(0, 16)}`;
  const [final, part] = [path.join(folder, name, manifest.file_name), path.join(folder, `${name}.part`)];
  await onDisk(() => fs.promises.mkdir(folder, { recursive: true, mode: 0o700 }));
  // On Windows a virus scanner can have the file open for a moment, which looks like a lock. Hence not 0 ms.
  const release = await onDisk(() => lock(path.join(folder, 'wardfix-download.lock'), process.platform === 'win32' ? 200 : 0));
  if (release === null) throw new UpdateError('DOWNLOAD_BUSY');
  try {
    if (await fileProblem(final, manifest) !== null) {
      await remove(final);
      await fetchFile(part, job);
      await onDisk(() => fs.promises.mkdir(path.dirname(final), { recursive: true, mode: 0o700 }));
      await onDisk(() => fs.promises.rename(part, final));
    }
    await tidy(folder, name);
    return final;
  } finally {
    await release();
  }
}

/** Brings `part` to the signed size and content, or throws and leaves at most a piece that can be continued. */
async function fetchFile(part, job) {
  const { manifest } = job;
  let renewed = false;
  for (;;) {
    let have = await sizeOf(part);
    if (have > manifest.size) {
      await remove(part);
      have = 0;
    }
    try {
      if (have < manifest.size) await transfer(part, have, job);
    } catch (error) {
      if (error?.code !== 'LINK_EXPIRED' || !(error instanceof UpdateError) || renewed) throw error;
      renewed = true;
      await job.renew();
      continue;
    }
    const problem = await fileProblem(part, manifest);
    if (problem === null) return;
    await remove(part);
    if (have === 0) throw new UpdateError(problem);
    // The piece from an earlier attempt was bad. Once more from the beginning; then the result counts.
  }
}

/** Asks for the file and follows other servers at most 5 times. No token and no key goes to any of them. */
async function ask(have, { network, serverUrl, timeout, link, signal }) {
  const download = link();
  const first = downloadAddress(serverUrl, isObject(download) ? own(download, 'url') : undefined);
  const headers = have ? { Range: `bytes=${have}-` } : {};
  let { address } = first;
  for (let i = 0; i <= 5; i += 1) {
    const url = address;
    // The time limit ends with the head of the answer; for the rest `signal` and the limits in `transfer` count.
    const answer = await bounded(3 * timeout + limits.stall, signal, async (stop) => {
      const got = await network.open('GET', url, { headers, wait: limits.stall, signal: AbortSignal.any([stop, ...(signal ? [signal] : [])]) });
      if (stop.aborted) got.close();
      return got;
    });
    if (![301, 302, 303, 307, 308].includes(answer.status)) return answer;
    answer.close();
    if (first.own) break; // the license server sends the file itself
    const next = URL.parse(answer.headers.location ?? '', url);
    if (next === null || !answer.headers.location) break;
    address = externalAddress(serverUrl, next.href);
  }
  throw new UpdateError('BAD_LINK');
}

async function transfer(part, already, job) {
  const { manifest: { size }, onProgress, signal } = job;
  const answer = await ask(already, job);
  let have = already;
  try {
    const { status, headers } = answer;
    if (status === 206) {
      const span = /^bytes ([0-9]{1,16})-[0-9]{1,16}\/([0-9]{1,16})$/.exec(headers['content-range'] ?? '');
      if (!have || span === null || Number(span[1]) !== have || Number(span[2]) !== size) {
        await remove(part);
        throw new NetworkError('the server sent another part of the file');
      }
    } else if (status === 200) {
      have = 0;
    } else if (status === 416) {
      await remove(part);
      throw new NetworkError('the download cannot be continued; try again');
    } else if (status === 404 || status === 410) {
      throw new UpdateError('LINK_EXPIRED');
    } else if (status === 429) {
      const wait = headers['retry-after'] ?? '';
      throw new RateLimitedError('RATE_LIMITED', 'Too many downloads. Try again later.', {}, /^[0-9]{1,9}$/.test(wait) ? Number(wait) : 0);
    } else {
      throw new NetworkError(`the download failed with HTTP ${status}`);
    }
    const expected = contentLength(headers);
    if (expected !== null && have + expected !== size) {
      await remove(part);
      throw new UpdateError('WRONG_SIZE');
    }
    const disk = await fs.promises.statfs(path.dirname(part), { bigint: true }).catch(() => null);
    if (disk !== null && disk.bavail * disk.bsize < BigInt(size - have)) throw new UpdateError('DISK_FULL');
    if (!have) await remove(part);
    const file = await onDisk(() => fs.promises.open(part, O_WRONLY | O_APPEND | O_NOFOLLOW | (have ? 0 : O_CREAT | O_EXCL), 0o600));
    const giveUp = performance.now() + limits.grace + ((size - have) / limits.slowest) * 1000;
    let tooLong = false;
    let broken = null; // an error of the disk, not one of the network or of `onProgress`
    const write = (action) => action.catch((error) => { broken = error; throw error; });
    try {
      for await (const block of answer.blocks(limits.stall)) {
        have += block.length;
        if (have > size) {
          tooLong = true;
          break;
        }
        await write(file.appendFile(block));
        await onProgress?.(have, size);
        signal?.throwIfAborted();
        if (performance.now() > giveUp) throw new UpdateError('DOWNLOAD_TOO_SLOW');
      }
      await write(file.sync());
    } catch (error) {
      if (broken === null) throw error;
    } finally {
      await file.close().catch(() => {});
    }
    if (broken !== null) {
      const problem = diskProblem(broken);
      if (problem.code === 'DISK_FULL') await remove(part);
      throw problem;
    }
    if (tooLong) {
      await remove(part);
      throw new UpdateError('WRONG_SIZE');
    }
    if (have < size) throw new NetworkError('the download was cut short');
  } finally {
    answer.close();
  }
}

module.exports = { download, fileProblem, limits };
