# Wardfix SDK for PHP

> **UNVERIFIED — never run. There was no PHP on the computer this SDK was written on.**
> Not one line of it has been executed: not the SDK, not the unit tests, not the conformance driver, not the example.
> It was written by careful reading against the Python reference (`sdk/python/wardfix_sdk.py`) and `sdk/SPEC.md`.
> Expect mistakes. Before you depend on it, run the unit tests and the shared conformance check (below) on the PHP you ship with.

Licenses, offline use, signed updates and security notices for programs you sell.

## What you need

- **PHP 8.1 or later, 64-bit.** 32-bit PHP is refused with an `SDKError`: times, sizes and counters do not fit into 32 bits.
- Extensions: `sodium` (Ed25519, X25519, ChaCha20-Poly1305-IETF), `curl` (HTTP), `json`, `mbstring`.
- `sdk-config.json` from your product's page in the dashboard, next to the `src` folder. It holds only public values.

No Composer packages. With Composer: `composer require` this folder as a path repository, or just `require 'sdk/php/src/Wardfix.php';`.

### What was tested

| | |
|---|---|
| Run | **nothing**. No PHP was installed on the test computer (Windows 11 Home, x64), and none was installed for this |
| Not run | the unit tests (`php tests/run_tests.php`), the conformance check, the example, every PHP version and system |

## The whole integration

```php
require 'path/to/sdk/php/src/Wardfix.php';

$client = new \Wardfix\Client(version: '1.0.0');   // the version of YOUR program; reads sdk-config.json
try {
    $user = $client->license($key);
    echo "Welcome {$user->username}, level {$user->level}";
} catch (\Wardfix\AuthError $error) {
    echo htmlspecialchars($error->getMessage());   // the text comes from your dashboard
}
```

`php example.php` is a complete program with real error handling. Start from that one.

Other settings are named arguments: `config:` (the dashboard's JSON as an array), `stateDir:`, `timeout:`, `platform:`, `channel:`,
`proxy:` (`'system'`, `null` for none, or an address), `caFile:` (extra certificates for a company network), `fingerprint:`,
`logger:` (`fn(string $level, string $message)`). `Client::fromFile('sdk-config.json', version: '1.0.0')` reads another file.

Methods: `license`, `login`, `register`, `redeem`, `check`, `getVar`, `getUserVar`, `setUserVar`, `getPayload`, `call`, `log`,
`selfban`, `logout`, `close`, `checkUpdate`, `downloadUpdate`, `verifyFile`, `reportUpdate`, `notices`, `noticeShown`,
`offlineStatus`, `forget`. Errors: `SDKError` and below it `NetworkError`, `IntegrityError`, `SessionExpiredError`, `AuthError`
(with `RateLimitedError`, `UpdateRequiredError`, `MaintenanceError`) and `UpdateError` (SPEC section 16).

## What is different in PHP (SPEC section 19)

- **No heartbeat.** PHP has no background threads. Call `check()` yourself, for example once per request or before something
  that needs a license. There is no `on_invalid`: a refused `check()` throws.
- **One request, one session.** The session is signed out at the end of the request (a shutdown function, and when the
  client is destroyed), at most about 4 seconds. Between requests nothing is kept but the state file. Make a new `Client` in each
  request; it cannot be serialized into `$_SESSION`.
- **The download link is not inside `Update`.** Call `checkUpdate()` and `downloadUpdate()` in the same request.
- After `pcntl_fork()` the copy forgets every session (it would use the same nonces) and does not sign the parent out.
- Strings are checked to be UTF-8 before JSON is read; a file name's limit of 255 counts bytes.
- File locks use `flock()` (on Windows `LockFileEx`), plus a lock inside the process.
- A web server's `max_execution_time` (often 30 s) can end a download. Download updates from the command line or a worker.
- Proxy `'system'` means the environment variables `http_proxy`, `https_proxy`, `no_proxy` that libcurl reads. The proxy set in
  the Windows settings is not read; name it with `proxy:`.
- Certificates: the system's (on Windows through `CURLSSLOPT_NATIVE_CA`, needs a recent libcurl) plus `caFile`.
- The time limit of a whole call includes the name lookup only when libcurl has an asynchronous resolver (threaded or c-ares),
  which the usual builds have.

### The device ID

The SDK builds the fingerprint of SPEC section 4 like every other SDK: on Windows it runs `reg query` (64-bit view) and `vol`,
on Linux it reads the three files, on macOS it runs `ioreg`. Where `proc_open` is disabled (many web hosts) the Windows and macOS
parts cannot be read, and the device ID differs from that of the other SDKs. The last resort, the MAC address (`node:`), is read
from `/sys/class/net` and may differ from what other SDKs find; without one it is random for each process, as in Python.
If that matters, pass `fingerprint:` yourself.

## Tests

```
php sdk/php/tests/run_tests.php
python sdk/conformance/run.py --command "php sdk/php/conformance_driver.php"
```

The unit tests run every case of `sdk/conformance/vectors.json` and then the SDK against a fake server inside the same process
(real protocol, test keys made at the start). The second line is the shared conformance check of the repository; the driver says
`"missing": ["heartbeat"]`, so step O.6 is left out. **Neither has ever been run.**

## Notices, messages and payloads

- `Notice::$subject` and `$body`, `Update::$notes` and `AuthError::getMessage()` are plain text. **Never show them as HTML**:
  use `htmlspecialchars`.
- `AppInfo::$downloadUrl`, `UpdateRequiredError::$downloadUrl`, `min_version` and every message come from the server without a
  signature of the company. A program that shows or opens this address trusts the server. The SDK never downloads from it.
- `getPayload()` is protected on its way but not signed with the release key. Whoever controls the server can change it. Running
  it as code (`eval`, `include`) runs what the server sends.

## What an SDK cannot do (SPEC section 18)

The program runs on somebody else's computer. Somebody with full control of it can change the program or the SDK and leave every
check out; replace the built-in keys, and with them the server and the updates; set the clock back within the limit of
`latest_seen`, or put back an old state file together with an old clock, and so use a pass longer; copy the state file *and*
imitate the fingerprint of the first computer; go on offline until the pass ends after a ban; read the installation token (it
opens notices and updates for this one installation, not an account); change the file between `verifyFile` and the start of the
installer, if they can write in that folder. Keep what is worth protecting on the server (payloads, proxy calls).

What still holds while the computer itself is in good hands: somebody in the network can neither give nor change an answer, only
hold answers back. Somebody who controls the license server can let anybody in, but cannot offer a changed or an older program as
an update: the company's release key is not there.

What does **not** hold against somebody who controls the license server: they can hide a new release for as long as they like
(`"release": null` has no signature of the company); they can send customers elsewhere through `download_url` and every message
text; they can change payloads; they can hand out an SDK with another release key to a company that downloads it during that time.
