# Wardfix SDK for C++

Signs customers in at your Wardfix license server, keeps your program running without a connection for the time you chose,
and finds, downloads and checks signed updates. It follows `sdk/SPEC.md` (protocol `wardfix/v1`). C++17.

## Systems

**Windows only for now** (x64, x86, arm64 by the compiler's target). The network goes through WinHTTP, SHA-256, HMAC and random
numbers through BCrypt, the device ID through the registry. Linux and macOS need another transport (for example libcurl) and
another source of SHA-256; the rest (`src/protocol.cpp`, `src/state.cpp`, `src/client.cpp`) does not depend on Windows. CMake
stops with a clear message on other systems.

## What is in this folder

| Path | What it is |
|---|---|
| `include/wardfix/wardfix.hpp` | The whole public interface |
| `src/` | The SDK. `protocol.cpp` holds the pure functions behind the vectors, `client.cpp` the client |
| `examples/example.cpp` | A complete console program: sign-in, offline use, notices, updates. Start from this one |
| `tests/unit_tests.cpp` | The unit tests, a small program run by CTest. It has its own tiny HTTP server on 127.0.0.1 |
| `tests/tls_check.py` | Checks `ca_file` against a TLS server on 127.0.0.1 with invented certificates |
| `driver/conformance_driver.cpp` | The conformance driver for `sdk/conformance/run.py` (SPEC.md section 15) |
| `third_party/` | Two vendored libraries, see below |

## Libraries inside

Nothing has to be installed. Two well-known libraries are vendored, unchanged:

| Library | Version | For | Files and SHA-256 |
|---|---|---|---|
| [Monocypher](https://monocypher.org) | 4.0.3 | Ed25519 (with its optional SHA-512 file), X25519, ChaCha20-Poly1305 (RFC 8439, `crypto_aead_init_ietf`) | `monocypher.c` `57eb914fc88136119bd41655cccb8c250048bf54d470540625186f8ab16f64be`, `monocypher.h` `c494da712122da7ff679fdcf318a5317e84972b6c950fe9d896212947797facd`, `monocypher-ed25519.c` `60fce3578fb00b00da96490653d993c4cb427b1e1be38183285c66e04d22cc18`, `monocypher-ed25519.h` `abc4fad381879f5c29176ebe014b9189956b3dfe0a3e36459b6990bc57212380`; licence: `LICENCE.md` (BSD-2-Clause or CC0-1.0) |
| [nlohmann/json](https://github.com/nlohmann/json) | 3.12.0 | JSON | `json.hpp` `aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63`, licence: `LICENSE.MIT` |

Monocypher was taken from `monocypher-4.0.3.tar.gz` of monocypher.org. The archive matched the SHA-512 and BLAKE2b checksums
published next to it (SHA-512 `40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965`, BLAKE2b `5c586019e8e78ce6fb70f73f4ded10c852335138394b22fb704d0b4379edfc1adaea342f0e4c4b8c52fcf053df401d1fe47812ee5cb5062813de19fc51f8ae93`, SHA-256 of the archive
`8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66`), and the copy on the project's GitHub release was the same
file byte for byte. The JSON header is byte for byte the `json.hpp` of the v3.12.0 GitHub release.

Monocypher checks that the second half of an Ed25519 signature is below the group order; the SDK checks that itself as well, before
the library is asked (SPEC.md section 19). A shared X25519 secret of 32 zero bytes is refused by the SDK.

## Install

Add the folder to your CMake project and link `wardfix`:

```cmake
set(WARDFIX_BUILD_TESTS OFF)
add_subdirectory(path/to/sdk/cpp wardfix)
target_link_libraries(your_program PRIVATE wardfix)
```

It links `winhttp`, `bcrypt`, `crypt32`, `iphlpapi` and `advapi32`, which come with Windows. With MinGW g++ the program is linked
statically, so it needs no MinGW DLL next to it.

Put the `sdk-config.json` from your product's page in the dashboard next to your program. It contains only public values: the server
address, the IDs of your product and its public keys. Never load these from a server at run time: the keys are how your program
recognises a false server.

## The whole integration

```cpp
#include "wardfix/wardfix.hpp"

wardfix::Client client(wardfix::Config::from_file("sdk-config.json"), "1.0.0");  // YOUR version
try {
    wardfix::User user = client.license(key);
    std::cout << "Signed in. Access level: " << user.level << "\n";
} catch (const wardfix::AuthError& e) {
    std::cout << e.message() << "\n";  // the wording comes from your dashboard
}
// ... your program ...
client.close();  // signs out; the session is free at once. The destructor does it too.
```

From here: `user.has_level(2)`, `user.tier("Pro")`, `client.get_var("motd")`, `client.get_user_var(name)` / `set_user_var`,
`client.get_payload("core")` (a protected file, in memory), `client.call("quote", {{"symbol", "ABC"}})` (a call to your own server,
through Wardfix), `client.log(text)`, `client.selfban()`, `client.logout()`, `client.server_time()`. `register` is a reserved word
in C++, so the method is `register_user`.

All methods may be called from any thread. Calls to the server wait for each other and block, so a program with a window calls them
from a worker thread. The functions that only tell something (`user()`, `offline_status()`, `authenticated()` …) never wait for the
network.

A background thread checks the license about every 60 seconds (`Options::heartbeat_interval`, 0 = never). When access is withdrawn
while the program runs, it calls `Options::on_invalid(reason)` once, from that thread; without a handler the process ends with
status 1. An exception from your handler is caught and written to `on_log` with its type only. The thread does not keep the process
alive. `close()`, the destructor and the normal end of the process sign out, waiting a few seconds at most (3 s for a call that is
still running, then at most 4 s for the sign-out).

Settings (`Options`): `platform` (found by itself), `channel`, `timeout` (one wait, default 10 s; a whole call takes at most three
times that, `get_payload` at least 10 minutes), `heartbeat_interval`, `on_invalid`, `on_log`, `state_dir`, `proxy` (`"system"`,
`""` for none, or an address; `localhost`, `127.0.0.1` and `::1` are never reached through a proxy), `ca_file` (more certificates
to trust, PEM, for a company network; those of Windows are trusted already), `fingerprint`, `client_hash`. Wrong settings are an
`SDKError` when the client is made, before anything is sent. `WARDFIX_DOMAIN` in the environment, or `Config::domain`, replaces
`server_url`.

## Working without a connection

If you allow offline use in the dashboard, nothing changes in your program: when the server cannot be reached, `license`, `login`
and `check` succeed for as long as the signed pass on this computer lasts. `user.offline` is then true, and `client.offline_status()`
says `usable`, `reason` (`valid`, `no_pass`, `expired`, `clock_turned_back`, …), `until`, `seconds_left` and `level`. A
`NetworkError` of a sign-in says in `offline()` why the pass did not help. Without a connection nobody can check a password or a
key: whoever sits at a computer with a valid pass can use the program. If the reason is `clock_turned_back`, tell the customer to
check the date of this computer.

The pass and a few numbers are in `%LOCALAPPDATA%\Wardfix\<app_id>\state.json` (`WARDFIX_STATE_DIR` or `Options::state_dir`
choose another folder; an empty path keeps everything in memory). The file is shared with the SDKs of the other languages, so your
program can change its language with an update. Your program also runs if the file cannot be written; `client.state_error()` then
says why. `logout()` keeps the pass; when somebody leaves a shared computer, call `forget()` as well.

## Updates

Work before anybody signs in, and after a license ran out (security fixes, if you allow it in the dashboard):

```cpp
try {
    if (auto update = client.check_update()) {
        if (update->can_download()) {
            auto path = client.download_update(*update);   // checked: size and SHA-256 of the signed file
            client.verify_file(path, *update);             // once more, right before you start it
            // start the installer yourself
        }
    }
} catch (const wardfix::UpdateError& e) {
    // NOT "no update": somebody may be holding a fix back. Show e.message().
}
```

The SDK never installs, starts or unpacks anything. It returns the path of a checked file, in a folder of its own. An interrupted
download goes on where it stopped. The new version reports "installed" by itself at its first start; call `report_update(update,
"failed", detail)` when your installer failed.

`notices("en")` gives security notices for this installation; call `notice_shown(notice)` after a person has seen one.
`subject` and `body` are plain text: **never show them as HTML.**

## Errors

`SDKError` is the base of all; `name()` gives the name of SPEC.md section 16. `NetworkError` (nobody answered; `offline()`),
`IntegrityError` (the answer is not genuine: never repeat it, never go on as if it were fine), `SessionExpiredError`, `AuthError`
(`code()`, `message()`: the text of your company, `data_json()`), `RateLimitedError` (`retry_after()`), `UpdateRequiredError`
(`download_url()`), `MaintenanceError`, `UpdateError` (`code()`, `message()`). No error text contains a license key, a password, a
token or a download link; errors of WinHTTP are passed on with their number only.

## What an SDK cannot do

The program runs on somebody else's computer. Somebody with full control of it can

- change the program or the SDK and leave every check out. No SDK can prevent that. Keep what is worth protecting on the server
  (payloads, proxy calls),
- replace the built-in keys, and with them the server and the updates,
- set the clock back within the limit of `latest_seen`, or delete or restore an old state file together with an old clock, and so use
  a pass longer. Each pass ends only by the clock of that computer; a shorter offline time limits the damage,
- copy the state file *and* imitate the fingerprint of the first computer,
- go on offline until the pass ends after a ban: the program learns of it only at the next contact,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `verify_file` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands:

- Somebody in the network can neither give nor change an answer. They can only hold answers back.
- Somebody who controls the license server can let anybody in, because the protocol key is there. But they cannot offer a changed or
  an older program as an update: the company's release key is not there.

What does not hold against somebody who controls the license server:

- They can hide a new release for as long as they like. `"release": null` is an answer without a signature of the company, and it
  means "no update". The end date of a manifest only stops an *old* release from being offered as the newest one.
- They can send customers somewhere else. `UpdateRequiredError::download_url()`, the minimum version and every message text come
  from the server without a signature of the company. The SDK downloads and starts nothing from `download_url`; **a program that shows
  or opens this address trusts the server.**
- They can change payloads. A payload is protected on its way, but it is not signed with the release key. **If your program runs a
  payload as code, it runs what the server sends.**
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Differences from the other SDKs

- **Time limit of one wait.** WinHTTP keeps it only roughly: in the tests here it gave up about 2.5 s after the limit. The limit of a
  whole call (3 × the limit, including the name lookup) is enforced by a second thread and is exact (SPEC.md section 19).
- **Fork.** Windows has no `fork`, so the rule "a copy of the process forgets all sessions" does not arise.
- **Access rights of the state file.** Windows has no 0600/0700; the file is in the user's own profile, which only that user and the
  administrators can read.
- **Proxies** that ask for a password are not supported.

## What was tested

On Windows 11 (x64), with CMake 3.27.1 and Ninja, 2026-12-23:

- Built with MinGW-w64 **g++ 13.2.0** (x86_64-ucrt-posix-seh), C++17, `-Wall -Wextra`: no warnings. Also built with **clang 16.0.6**
  (same MinGW libraries): no warnings, and the unit tests pass there too. MSVC was not tried (not on this computer).
- Unit tests: `ctest --output-on-failure` in the build folder: 114 of 114 checks pass. With one deliberate mistake (the canonical check
  of base64url removed) the unit tests and two vectors failed, as they should; then it was undone.
- `ca_file`: `python -I sdk/cpp/tests/tls_check.py <build>\wardfix_tests.exe <temporary folder>`: the program's own certificate
  authority is trusted, a client without it and one with another authority refuse, and their requests do not reach the server.
- Conformance, from the root of the repository:
  `python sdk/conformance/run.py --command "<build>\wardfix_driver.exe"` →
  `vectors: 285 of 285 as expected`, `scenario: 48 of 48 steps as expected`, `RESULT: all as SPEC.md says`.
- The device ID that this SDK builds on this computer is the same as the one of the Python SDK.

Build and test:

    cmake -S sdk/cpp -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
    cmake --build build
    cd build && ctest --output-on-failure
