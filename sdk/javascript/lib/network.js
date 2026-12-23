'use strict';
/**
 * One HTTP request at a time, with limits for everything. Rules: sdk/SPEC.md, section 5.
 *
 * Why node:http on a socket of our own, and not `fetch`: `fetch` gives no way to add certificates or a proxy without a package,
 * unpacks answers by itself, and hides which phase failed. And https.request writes the full address, which can be a private
 * link, to the debug log of Node (NODE_DEBUG=https).
 */
const http = require('node:http');
const net = require('node:net');
const tls = require('node:tls');
const { NetworkError, SDKError, reasonOf } = require('./errors');
const { proxyFor } = require('./proxy');
const { version } = require('../package.json');

const SMALL = 4 * 1024 * 1024; // bytes of an ordinary answer
const LARGE = 700 * 1024 * 1024; // an answer that carries a payload
const ignore = () => {};

/** `promise`, but not longer than `ms` and not after `signal`. `giveUp` closes what was opened. */
function within(promise, ms, signal, giveUp = ignore) {
  return new Promise((resolve, reject) => {
    const end = (settle, value) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', stop);
      settle(value);
    };
    const fail = (error) => { giveUp(); end(reject, error); };
    const stop = () => fail(signal.reason);
    const timer = setTimeout(() => fail(new NetworkError('no answer in time')), Math.min(ms, 2 ** 31 - 1)).unref();
    promise.then((value) => end(resolve, value), (error) => fail(error));
    if (signal?.aborted) stop();
    else signal?.addEventListener('abort', stop, { once: true });
  });
}

/** Runs `work(signal)` and gives up after `ms`, whatever it is waiting for: a name lookup, a proxy, one byte now and then. */
async function bounded(ms, signal, work) {
  const stop = new AbortController();
  const running = Promise.resolve().then(() => work(stop.signal));
  try {
    return await within(running, ms, signal);
  } catch (error) {
    running.catch(ignore); // it ends by itself, a moment later
    stop.abort(error);
    throw error;
  }
}

/** Waits for `event` of a socket or request. When something else happens it is destroyed. */
function when(emitter, event, ms, signal) {
  const happened = new Promise((resolve, reject) => {
    emitter.once(event, (...values) => resolve(values));
    emitter.once('error', reject);
    emitter.once('close', () => reject(new NetworkError('the connection was closed')));
  });
  return within(happened, ms, signal, () => emitter.destroy());
}

/** An error of a socket that nobody waits for any more must not end the program, and an open socket must not keep it alive. */
function quiet(socket) {
  socket.on('error', ignore);
  socket.unref();
  return socket;
}

const bareHost = (url) => url.hostname.replace(/^\[|\]$/g, '');

class Network {
  #timeout; #proxy; #ca; #context;

  /** `proxy`: "system", null or an address. `ca`: more certificates (PEM) or "". */
  constructor({ timeout, proxy, ca }) {
    this.#timeout = timeout;
    this.#proxy = proxy;
    this.#ca = ca;
  }

  /**
   * The certificates Node brings along, those of NODE_EXTRA_CA_CERTS, those this system trusts (which include those of a
   * company's own network) and the ones the program names. Reading them takes a moment, so it is done once.
   */
  #trusted() {
    this.#context ??= tls.createSecureContext({
      ca: [...new Set([...tls.getCACertificates('default'), ...tls.getCACertificates('system')]), ...(this.#ca ? [this.#ca] : [])],
      minVersion: 'TLSv1.2',
    });
    return this.#context;
  }

  async #secure(raw, host, ms, signal) {
    const socket = quiet(tls.connect({
      socket: raw,
      host,
      servername: net.isIP(host) ? '' : host,
      secureContext: this.#trusted(),
      ALPNProtocols: ['http/1.1'],
      rejectUnauthorized: true, // written down, so that NODE_TLS_REJECT_UNAUTHORIZED=0 does not count here
    }));
    await when(socket, 'secureConnect', ms, signal);
    return socket;
  }

  async #plain(host, port, ms, signal) {
    const socket = quiet(net.connect({ host, port }));
    await when(socket, 'connect', ms, signal);
    return socket;
  }

  /** A connection through a proxy (HTTP CONNECT). The proxy sees the name of the server and nothing that is said. */
  async #tunnel(proxy, host, port, ms, signal) {
    let socket = await this.#plain(bareHost(proxy), Number(proxy.port) || (proxy.protocol === 'https:' ? 443 : 80), ms, signal);
    if (proxy.protocol === 'https:') socket = await this.#secure(socket, bareHost(proxy), ms, signal);
    const target = `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
    const headers = { Host: target };
    if (proxy.username || proxy.password) {
      const login = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
      headers['Proxy-Authorization'] = `Basic ${Buffer.from(login).toString('base64')}`;
    }
    const near = socket;
    const request = http.request({ method: 'CONNECT', path: target, headers, setHost: false, createConnection: () => near });
    request.on('error', ignore);
    request.end();
    const [answer, tunnel, early] = await when(request, 'connect', ms, signal);
    if (answer.statusCode !== 200 || early.length > 0) {
      tunnel.destroy();
      throw new NetworkError(answer.statusCode === 407 ? 'the proxy asks for a sign-in' : `the proxy refused with HTTP ${answer.statusCode}`);
    }
    return quiet(tunnel);
  }

  async #connect(url, ms, signal) {
    const secure = url.protocol === 'https:';
    const [host, port] = [bareHost(url), Number(url.port) || (secure ? 443 : 80)];
    const proxy = await proxyFor(url, this.#proxy);
    const socket = await (proxy ? this.#tunnel(proxy, host, port, ms, signal) : this.#plain(host, port, ms, signal));
    return secure ? this.#secure(socket, host, ms, signal) : socket;
  }

  /**
   * Sends one request and waits for the head of the answer. `{ status, headers, blocks(ms), close() }`.
   * Redirects are never followed here. `close()` must be called in the end.
   */
  async open(method, address, { headers = {}, body, signal, wait = this.#timeout } = {}) {
    let socket;
    try {
      const url = new URL(address);
      socket = await this.#connect(url, this.#timeout, signal);
      const request = http.request({
        method,
        path: url.pathname + url.search,
        headers: {
          Host: url.host,
          'User-Agent': `wardfix-sdk-javascript/${version}`,
          'Accept-Encoding': 'identity',
          Connection: 'close',
          ...headers,
          ...(body ? { 'Content-Length': body.length } : {}),
        },
        setHost: false,
        insecureHTTPParser: false,
        createConnection: () => socket,
      });
      request.on('error', ignore);
      request.end(body);
      const [response] = await when(request, 'response', wait, signal);
      response.on('error', ignore);
      return {
        status: response.statusCode,
        headers: response.headers,
        close: () => { response.destroy(); socket.destroy(); },
        async* blocks(ms) {
          const source = response[Symbol.asyncIterator]();
          for (;;) {
            let next;
            try {
              next = await within(source.next(), ms, signal, () => socket.destroy());
            } catch (error) {
              throw signal?.aborted ? signal.reason : failure(error);
            }
            if (next.done) return;
            yield next.value;
          }
        },
      };
    } catch (error) {
      socket?.destroy();
      throw signal?.aborted ? signal.reason : failure(error);
    }
  }

  /** One call to the license server. `{ status, body }`. */
  post(address, body, type, { limit = SMALL, total = 3 * this.#timeout, signal } = {}) {
    return bounded(total, signal, async (stop) => {
      const answer = await this.open('POST', address, { headers: { 'Content-Type': type }, body, signal: stop });
      try {
        const parts = [];
        let size = 0;
        for await (const block of answer.blocks(this.#timeout)) {
          size += block.length;
          if (size > limit) throw new NetworkError('the answer is too large');
          parts.push(block);
        }
        return { status: answer.status, body: Buffer.concat(parts) };
      } finally {
        answer.close();
      }
    });
  }
}

/** Errors of Node can contain an address with a token in it. Only their code goes on. */
const failure = (error) => (error instanceof SDKError ? error : new NetworkError(`no connection (${reasonOf(error)})`));

/** The signed size and the length the server announces, if it does. */
function contentLength(headers) {
  const text = headers['content-length'] ?? '';
  return /^[0-9]{1,15}$/.test(text) ? Number(text) : null;
}

module.exports = { Network, bounded, within, contentLength, LARGE };
