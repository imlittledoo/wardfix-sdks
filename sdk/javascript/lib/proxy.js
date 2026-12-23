'use strict';
/** Which proxy leads to an address. Node itself uses none, so this reads what the system says. */
const net = require('node:net');
const path = require('node:path');
const { SDKError, NetworkError } = require('./errors');
const { run } = require('./run');

const LOCAL = ['localhost', '127.0.0.1', '::1'];
const REMEMBER = 60_000; // ms
let remembered = { at: -Infinity, value: null };

/** An http:// or https:// address of a proxy. null for everything else, for example SOCKS. */
function parseProxy(text) {
  const url = URL.parse(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `http://${text}`);
  return url !== null && ['http:', 'https:'].includes(url.protocol) && url.hostname ? url : null;
}

const wildcard = (pattern) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*')}$`, 'i');

/** Is `host` in a list like NO_PROXY: names with everything below them, addresses, networks such as 10.0.0.0/8, or *. */
function excepted(host, port, list) {
  return list.some((entry) => {
    const text = entry.trim().toLowerCase();
    if (text === '') return false;
    if (text === '*') return true;
    const network = /^([0-9.]+)\/([0-9]{1,2})$/.exec(text);
    if (network !== null) {
      const start = [...network[1].split('.'), '0', '0', '0'].slice(0, 4).join('.'); // macOS writes 169.254/16
      if (!net.isIPv4(host) || !net.isIPv4(start) || Number(network[2]) > 32) return false;
      const block = new net.BlockList();
      block.addSubnet(start, Number(network[2]));
      return block.check(host);
    }
    const [, name, only] = /^\[?(.*?)\]?(?::([0-9]+))?$/.exec(net.isIPv6(text) ? `[${text}]` : text);
    if (only !== undefined && Number(only) !== port) return false;
    if (name.replace(/^\*\./, '').includes('*')) return wildcard(name).test(host);
    const plain = name.replace(/^\*?\./, '');
    return host === plain || (!net.isIP(host) && host.endsWith(`.${plain}`));
  });
}

/** `{ proxy, except, simple }` from the variables most programs understand; null if none names a proxy. */
function fromEnvironment(env) {
  const read = (name) => env[name] || env[name.toUpperCase()] || '';
  const proxy = read('https_proxy') || read('all_proxy');
  return proxy ? { proxy, except: read('no_proxy').split(',') } : null;
}

/** The settings of Windows, as `reg query` prints them. A script that chooses the proxy (PAC) is not supported. */
function fromRegistry(text) {
  const read = (name) => new RegExp(`^\\s+${name}\\s+REG_\\w+\\s+(.*?)\\s*$`, 'mi').exec(text)?.[1] ?? '';
  const server = read('ProxyServer');
  if (Number(read('ProxyEnable') || 0) !== 1 || !server) return null;
  const proxy = server.includes('=') ? /(?:^|;)\s*https=([^;]+)/i.exec(server)?.[1] : server;
  return proxy ? { proxy: proxy.trim(), except: read('ProxyOverride').split(';') } : null;
}

/** The settings of macOS, as `scutil --proxy` prints them. */
function fromScutil(text) {
  const read = (name) => new RegExp(`^\\s*${name}\\s*:\\s*(.*?)\\s*$`, 'm').exec(text)?.[1] ?? '';
  if (read('HTTPSEnable') !== '1' || !read('HTTPSProxy')) return null;
  const list = /ExceptionsList\s*:\s*<array>\s*\{([^}]*)\}/.exec(text)?.[1] ?? '';
  return { proxy: `${read('HTTPSProxy')}:${read('HTTPSPort') || 443}`, except: [...list.matchAll(/^\s*\d+\s*:\s*(.*?)\s*$/gm)].map((m) => m[1]) };
}

async function fromSystem() {
  if (performance.now() - remembered.at < REMEMBER) return remembered.value;
  let value = null;
  if (process.platform === 'win32') {
    value = fromRegistry(await run(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe'),
      ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings']));
  } else if (process.platform === 'darwin') {
    value = fromScutil(await run('/usr/sbin/scutil', ['--proxy']));
  }
  remembered = { at: performance.now(), value };
  return value;
}

/** The proxy for `url` as a URL, or null for a direct connection. `setting`: "system", null or an address. */
async function proxyFor(url, setting) {
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (setting === null || LOCAL.includes(host)) return null;
  if (setting !== 'system') return parseProxy(setting);
  const found = fromEnvironment(process.env) ?? await fromSystem();
  if (found === null) return null;
  const local = found.except.some((entry) => entry.trim().toLowerCase() === '<local>') && !host.includes('.') && !net.isIP(host);
  if (local || excepted(host, Number(url.port) || 443, found.except)) return null;
  const proxy = parseProxy(found.proxy);
  if (proxy === null) throw new NetworkError('the proxy of this system is of a kind that is not supported');
  return proxy;
}

function checkProxy(setting) {
  if (setting === null || setting === 'system') return setting;
  // The address can contain a password, so it is not repeated in the message.
  if (typeof setting !== 'string' || !/^https?:\/\//i.test(setting) || parseProxy(setting) === null) {
    throw new SDKError('proxy must be "system", null or an address with http:// or https://');
  }
  return setting;
}

module.exports = { proxyFor, checkProxy, excepted, fromEnvironment, fromRegistry, fromScutil };
