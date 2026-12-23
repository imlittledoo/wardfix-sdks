'use strict';
/** What this computer is: its fingerprint and the name of its system. sdk/SPEC.md, sections 3 and 4. */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run } = require('./run');

/** The value of one entry of the registry. reg.exe is part of Windows; Node has no way of its own to read the registry. */
async function registry(key, name) {
  const reg = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe');
  const ask = () => run(reg, ['query', key, '/v', name, '/reg:64']);
  const text = await ask() || await ask(); // twice: a computer that was too busy once must not become another device
  return new RegExp(`^\\s+${name}\\s+REG_SZ\\s+(.*)$`, 'mi').exec(text)?.[1].trim() ?? '';
}

async function windows(read = registry) {
  const cpu = 'HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0';
  const [guid, identifier, name] = await Promise.all([
    read('HKLM\\SOFTWARE\\Microsoft\\Cryptography', 'MachineGuid'), read(cpu, 'Identifier'), read(cpu, 'ProcessorNameString')]);
  // Without the first part the next two are left out as well: programs in use build the device ID that way.
  const parts = guid ? [`guid:${guid}`, identifier && `cpu:Identifier:${identifier}`, name && `cpu:ProcessorNameString:${name}`] : [];
  try {
    // On Windows the "device" of a file is the serial number of its drive. Newer systems give 64 bits; the usual number is the lower half.
    const { dev } = await fs.promises.stat(`${process.env.SystemDrive || 'C:'}\\`, { bigint: true });
    parts.push(`vol:${(dev & 0xffffffffn).toString(16).padStart(8, '0')}`);
  } catch { /* leave it out */ }
  return parts.filter(Boolean);
}

async function linux() {
  const parts = [];
  for (const file of ['/etc/machine-id', '/var/lib/dbus/machine-id', '/sys/class/dmi/id/product_uuid']) {
    try {
      const text = (await fs.promises.readFile(file, 'latin1')).replace(/[^\x00-\x7f]/g, '').trim();
      if (text) parts.push(`${file}:${text}`);
    } catch { /* leave it out */ }
  }
  return parts;
}

async function mac() {
  const uuid = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(await run('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']))?.[1];
  return uuid ? [`mac:${uuid.trim()}`] : [];
}

async function rawFingerprint() {
  const parts = await (process.platform === 'win32' ? windows() : process.platform === 'darwin' ? mac() : linux());
  if (parts.length === 0) {
    const cards = Object.values(os.networkInterfaces()).flat().filter((card) => !card.internal && card.mac !== '00:00:00:00:00:00');
    parts.push(`node:${(cards[0]?.mac ?? '').replaceAll(':', '').toLowerCase().padStart(12, '0')}`);
  }
  return Buffer.from(parts.join('|'));
}

/** The system this process runs as. A 32-bit program on 64-bit Windows is "windows-x86": that is the file it needs. */
function detectPlatform(system = process.platform, arch = process.arch) {
  const name = `${{ win32: 'windows', linux: 'linux', darwin: 'macos' }[system]}-${{ x64: 'x64', ia32: 'x86', arm64: 'arm64' }[arch]}`;
  const known = ['windows-x64', 'windows-x86', 'windows-arm64', 'linux-x64', 'linux-arm64', 'macos-x64', 'macos-arm64'];
  return known.includes(name) ? name : 'other';
}

/** SHA-256 (hex) of a file, read in pieces so that the event loop goes on. Stops early, with null, after `limit` bytes. */
async function hashFile(file, limit = Infinity) {
  const hash = crypto.createHash('sha256');
  let size = 0;
  for await (const block of fs.createReadStream(file, { highWaterMark: 1024 * 1024 })) {
    size += block.length;
    if (size > limit) return { size, sha256: null };
    hash.update(block);
  }
  return { size, sha256: hash.digest('hex') };
}

/** The file that is the program: the executable if everything is in it, otherwise the script that was started. */
async function programHash() {
  let packed = false;
  try {
    packed = process.versions.electron ? !process.defaultApp : require('node:sea').isSea();
  } catch { /* no such module */ }
  const file = packed ? process.execPath : process.argv[1];
  try {
    return file ? (await hashFile(file)).sha256 : null;
  } catch {
    return null;
  }
}

module.exports = { rawFingerprint, windows, detectPlatform, hashFile, programHash };
