# Wardfix SDK for Node.js and Electron

Licenses, offline use, signed updates and security notices for programs you sell. Plain JavaScript: no build step, no dependencies, types included.

## What you need

- **Node.js 22.15 or later**, or the **main process of Electron**.
- `sdk-config.json` from your application's page in the dashboard, in this folder. It holds only public values.

**It does not run in web pages**, nor in the renderer process of Electron: there is no state file, no device ID and no way to check a file. It says so with an error. In Electron, use it in the main process and send your window only the results.

### What was tested

| | |
|---|---|
| Run completely | Node.js 24.14.0 (npm 11.9.0) on Windows 11 Home (x64): the unit tests (`npm test`) and the shared conformance check of the Wardfix repository, both with `crypto.createCipheriv` and with Web Crypto for ChaCha20-Poly1305 |
| Not run | every other version of Node.js (also 22.15), Linux, macOS, Electron, 32-bit and ARM |

22.15 is the oldest version whose documentation has everything the SDK uses (`tls.getCACertificates`); it was not run. Test your own program on the systems you ship it for.

### Electron

Electron is built with BoringSSL instead of OpenSSL. **Electron was not run.** What follows is what the SDK does about it:

- `ChaCha20-Poly1305`, which the protocol needs, may be missing in `crypto.createCipheriv` there. Newer versions of Node.js also offer it through the Web Crypto part of `node:crypto` (Node.js 24.14.0 here has it). The SDK finds out by itself which of the two is there. Both ways passed the unit tests and the shared conformance check, in Node.js 24.14.0, not in Electron.
- If neither is there, `Client.open` fails with a clear `SDKError`. Try `Client.open` once in the Electron you ship before you depend on it.
- Node.js calls this part of Web Crypto experimental and writes one warning about it to standard error.
- The SDK also needs Ed25519, X25519, HKDF and SHA-256 from `node:crypto`.

## The whole integration

Put this folder next to your program as `wardfix-sdk` and add it with `npm install ./wardfix-sdk`, or load it by its path.

```js
const { Client, AuthError } = require('wardfix-sdk'); // or: import { Client, AuthError } from 'wardfix-sdk'

const client = await Client.open({ version: '1.0.0', onInvalid: (reason) => quit(reason) }); // the version of YOUR program
try {
  const user = await client.license(key);
  console.log('Welcome', user.username, '- level', user.level);
} catch (error) {
  if (!(error instanceof AuthError)) throw error;
  console.log(error.message); // the text comes from your dashboard
}
```

`node example.js` is a complete program with real error handling. Start from that one. Every option and method is described in `index.d.ts`, so your editor shows it.

If you use a bundler, `sdk-config.json` is not found by itself. Pass it: `Client.open({ config: require('./sdk-config.json'), ... })`.

While somebody is signed in, the license is checked about every 60 seconds. When access ends, `onInvalid(reason)` is called once. **Without a handler the process ends with status 1**, so save the work of your users in one. In a worker thread, the default ends only that thread.

**End it properly.** Call `await client.close()` before your program ends; it signs out and takes a few seconds at most. If your program simply has nothing left to do, the SDK does it by itself. After `process.exit()` or a signal nothing can be sent, and the session counts against the customer's limit until it times out. In Electron:

```js
let closed = false;
app.on('before-quit', (event) => {
  if (closed) return;
  event.preventDefault();
  client.close().finally(() => { closed = true; app.quit(); });
});
```

An open client does not keep the process alive. A call you are waiting for does. One exception: a name lookup that hangs keeps Node.js alive until the system gives it up.

All calls of one client run one after the other. Downloads run beside them.

## Working without a connection

If you allow offline use in the dashboard, `license()` and `login()` go on working for as long as the signed pass on this computer lasts.

```js
user.offline;                             // true: this answer came from the pass
client.offlineStatus();                   // { usable, reason, until, secondsLeft, level }
```

The pass works on this device only, and setting the clock back does not make it longer. If the reason is `clock_turned_back`, tell the user to check the date of the computer. Without a connection nobody can check a password or a key: whoever sits at a computer with a valid pass can use your program. A ban reaches it at the next contact.

The pass and a few numbers are kept in one small file: `%LOCALAPPDATA%\Wardfix` on Windows, `~/Library/Application Support/Wardfix` on macOS, `~/.local/state/wardfix` on Linux. `WARDFIX_STATE_DIR` names another folder. If it cannot be written, the program runs all the same and `client.stateError` says why. When somebody signs out of a shared computer, call `client.forget()`.

## Updates

This works before anybody signs in, and after a license ran out.

```js
const { UpdateError } = require('wardfix-sdk');

try {
  const update = await client.checkUpdate();
  if (update?.canDownload) {
    const file = await client.downloadUpdate(update, { onProgress: (done, total) => show(done / total) });
    await client.verifyFile(file, update); // right before you start it
  }
} catch (error) {
  if (!(error instanceof UpdateError)) throw error;
  console.log(error.message); // not "no update": show it, somebody may be holding a fix back
}
```

The file is checked against your release key, which only you have. If anything is wrong it is deleted and you get an error. The SDK never installs, starts or unpacks anything. The next version reports by itself that it was installed. If your installer fails: `client.reportUpdate(update, 'failed', 'exit code 5')`.

A download can be stopped with `signal` or by an error from `onProgress`; the next attempt goes on from there if the server can do that. `update` must be the object from `checkUpdate`: a copy, for example one sent to a window and back, is refused.

**Older or equal versions.** The version decides, not the number of the release: an update must be newer than this program and than the newest version this computer installed before, so an old program put back is not led to an old release. A build of the same version (`1.2.0+1` after `1.2.0`) counts only once the SDK knows the number of the release installed here, and only with a number that is not lower; a fresh installation refuses it with `OLDER_VERSION`. Give a rebuild a new version if it must reach everybody.

Your settings need `release_public_key`. Create your release key first (dashboard, page Releases), then download the SDK again. Without it `checkUpdate` fails with `NO_RELEASE_KEY`.

## Security notices

```js
for (const notice of await client.notices('en')) { // or 'fr'
  show(notice.subject, notice.body);
  await client.noticeShown(notice);
}
```

`subject`, `body` and `update.notes` are plain text. **Never show them as HTML**: in a window use `textContent`, not `innerHTML`. Before you pass an address such as `error.downloadUrl` to `shell.openExternal`, check that it begins with `https://`.

## Errors

| Error | Meaning |
|---|---|
| `AuthError` | The server refused. `code`, and `message` to show. |
| `RateLimitedError` | Too many attempts. `retryAfter` in seconds. |
| `UpdateRequiredError` | Your program is below the minimum version. `downloadUrl`; `checkUpdate` still works. |
| `MaintenanceError` | The product is paused. |
| `IntegrityError` | The answer is not genuine: a fake server, a proxy that opens connections, a changed answer. Never try again by yourself, never let the user in. |
| `NetworkError` | Nobody answered, and the pass did not help. `offline` says why. |
| `SessionExpiredError` | The session is over and could not be renewed. |
| `UpdateError` | An update was refused or not fetched. `code` and `message`. |
| `SDKError` | The base of all of them; wrong settings. |

The first three below `AuthError` are kinds of `AuthError`, so test for them first. A wrong argument in your code is a `TypeError`. License keys, passwords, tokens and download links are not in errors, not in `console.log(client)` and not in `JSON.stringify`.

## Company networks

Node.js uses neither the proxy nor the certificates of the system by itself. The SDK does this:

- **Certificates:** those of Node.js, those of `NODE_EXTRA_CA_CERTS`, those the system trusts, and the file in `caFile`. The check cannot be turned off, also not with `NODE_TLS_REJECT_UNAUTHORIZED`.
- **Proxy:** `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`; without them the settings of Windows or macOS. The macOS part was checked only against a sample of the text `scutil --proxy` prints, not on a Mac. On Linux only the variables count.
- **Not supported:** scripts that choose the proxy (PAC, WPAD), SOCKS, and proxies that want a Windows sign-in (NTLM, Kerberos). Name a proxy yourself: `proxy: 'http://user:password@proxy.example:8080'`, or `proxy: null` for none.

This computer (`localhost`, `127.0.0.1`, `::1`) is never reached through a proxy.

## Moving the license server

Set `server_url` in `sdk-config.json`, or `WARDFIX_DOMAIN=localhost:8000` in the environment for a test. A bare name gets `https://`; plain `http://` works only for this computer. Never load the keys from the server when the program runs: they are what makes a fake server visible.

## What it cannot do

Your program runs on somebody else's computer. Somebody with full control of it can

- change your program or this SDK and leave every check out. That is easy with JavaScript. Keep what is worth protecting on the server, with `getPayload` and `call`,
- replace the built-in keys, and with them the server and the updates,
- set the clock back a little, or restore an old state file together with an old clock, and so use a pass longer. A shorter offline time limits this,
- copy the state file and imitate the first computer,
- go on offline until the pass ends after a ban,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `verifyFile` and the start of the installer, if they can write in that folder.

As long as the computer itself is in good hands: somebody in the network can hold answers back, but neither give nor change one. Somebody who controls the license server can let anybody in, but cannot offer a changed or an older program: your release key is not there.

What does **not** hold against somebody who controls the license server:

- They can hide a new release for as long as they like: "no release" is an answer without your signature. The end date of a manifest only stops an *old* release from being offered as the newest one.
- They can send your customers somewhere else. `downloadUrl` (of `UpdateRequiredError`), the minimum version and every message text come from the server without your signature. The SDK never downloads or opens `downloadUrl` by itself; a program that shows or opens this address trusts the server.
- They can change payloads. A payload is protected on its way, but it is not signed with your release key. If your program runs a payload as code, it runs what the server sends.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Details

- **Device ID:** the same as in the other SDKs, so you can change the language of your program. On Windows the SDK runs `reg.exe` to read it, on macOS `ioreg`. On Linux only root can read one of the values, so root and other users have different IDs.
- **Client hash:** by default the hash of the script that was started, or of the executable for a single executable application or a packaged Electron app. In Electron that is not your code: hash your `app.asar` yourself and pass it as `clientHash`, or pass `null`.
- **Two copies of your program** share the state file with a lock. On Linux the lock is not seen by Wardfix SDKs in other languages, because Node.js has no `flock`; the file stays complete all the same, but one of two changes at the same moment can be lost. The lock there is a name in memory: containers with a shared folder do not see each other's, and another user of the same computer who takes the name on purpose can keep downloads at `DOWNLOAD_BUSY`.
- **Very large payloads** (hundreds of MB) need several times their size in memory.
- **`timeoutMs`** (default 10000) limits each wait; a whole call takes at most three times as long, a payload at least 10 minutes.

## Checking it yourself

`npm test` (or `python check.py`) runs the unit tests with `node --test`; nothing is installed or fetched. `python check.py` also checks the types if `WARDFIX_TYPESCRIPT` names a folder with TypeScript (see the top of `check.py`); that was not run for this version. In the Wardfix repository, `sdk/conformance/run.py` runs the shared tests against a real server; `python check.py --driver` prints the command for it. `lib/`, `test/` and `conformance-driver.js` are the inside and can change at any time.
