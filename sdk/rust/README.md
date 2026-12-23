# Wardfix SDK for Rust

Signs customers in at your Wardfix license server, keeps your program running without a connection for the time you chose,
and finds, downloads and checks signed updates. It follows `sdk/SPEC.md` (protocol `wardfix/v1`).

## What is in this folder

| Path | What it is |
|---|---|
| `src/lib.rs`, `src/*.rs` | The SDK, crate `wardfix-sdk` (library `wardfix_sdk`) |
| `examples/example.rs` | A small program: sign-in, offline status, notices, update check and download |
| `src/bin/conformance_driver.rs` | The driver for `sdk/conformance/run.py` (SPEC.md section 15). Built only with the feature `conformance` |
| unit tests | `#[cfg(test)]` modules in `src/protocol.rs` and `src/client.rs`, run with `cargo test` |

## Install

Add the crate by path (or copy the folder into your workspace):

```toml
[dependencies]
wardfix-sdk = { path = "path/to/sdk/rust" }
```

Put the `sdk-config.json` from your product's page in the dashboard next to your program. It contains only public values: the
server address, the IDs of your product and its public keys. Never load these from a server at run time: the keys are how your
program recognises a false server. `WARDFIX_DOMAIN` in the environment, or a `domain` in the settings, replaces `server_url`.

## Minimal example

```rust
use wardfix_sdk::{load_config, Client, Error, Options};

fn main() -> Result<(), Error> {
    let client = Client::new(&load_config("sdk-config.json")?, Options::new("1.0.0"))?;
    match client.license("XXXX-XXXX-XXXX") {
        Ok(user) => println!("signed in, level {}", user.level),
        Err(Error::Auth(a)) => println!("refused: {}", a.message), // the company's text: show it
        Err(e) => return Err(e),
    }
    if let Some(update) = client.check_update(None)? {
        let path = client.download_update(&update, None, None)?; // a checked file; nothing is installed or started
        client.verify_file(&path, &update)?;                     // again, right before your installer starts
    }
    Ok(())
}
```

A longer one is `examples/example.rs`: `cargo run --example example -- sdk-config.json 1.0.0`.

## What you get

- `license`, `login`, `register`, `redeem`, `check`, `logout`, `selfban`; `get_var`, `get_user_var`, `set_user_var`,
  `get_payload`, `call`, `log`.
- A heartbeat thread that calls `check` every interval (default 60 s, random 0.9 to 1.1 of it; `Duration::ZERO` = none). When
  access ends it calls `on_invalid(reason)` once; without a handler the process ends with status 1. Panics inside the
  heartbeat and inside your handler are caught there (SPEC section 19). The thread does not keep the process alive.
- Offline use with the signed pass: `offline_status()`, `user.offline`, `client.offline()`. `NetworkError` carries in
  `offline()` why the pass did not help.
- `check_update`, `download_update`, `verify_file`, `report_update`; `notices`, `notice_shown`. These also work before
  anybody signs in and after a license ran out. A refused update is an `Error::Update`, never "no update": show it, because
  somebody may be holding a fix back.
- `forget()` removes the pass, the installation token and a waiting report from this computer.
- Errors: `Error::{Sdk, Network, Integrity, SessionExpired, Auth, Update}`; `name()` gives the name of SPEC section 16,
  `code()` the code. Their text never holds a key, a password, a token, a pass or a download link.

`Client` can be shared between threads (`Arc<Client>`); one lock keeps the calls of a session in order. Keep the client until
the program ends: `close()`, or dropping it, signs out and waits a few seconds at most. Rust runs no destructors for statics, so
a client in a `static` is not signed out at the end of the process; its session then times out at the server.

Notice texts (`subject`, `body`) and release `notes` are plain text with control and direction characters removed. Never show
them as HTML.

## Settings the program adds (`Options`)

`version` (required, `[0-9A-Za-z.+-]{1,32}`), `platform` (found out by itself: the system the process runs as), `channel`,
`state_dir` (`Auto`, `Memory`, or a folder), `fingerprint`, `timeout` (10 s), `heartbeat_interval` (60 s), `on_invalid`,
`client_hash` (`Auto` hashes the running executable), `proxy` (`System` reads `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`, `None`, or a
URL; `localhost`, `127.0.0.1` and `::1` never go through a proxy), `ca_file` (extra PEM certificates; those of the system are
trusted already). There is no switch that turns the check of certificates off.

## What an SDK cannot do

The program runs on somebody else's computer. Somebody with full control of it can

- change the program or the SDK and leave every check out. No SDK can prevent that. Keep what is worth protecting on the server
  (payloads, proxy calls),
- replace the built-in keys, and with them the server and the updates,
- set the clock back within the limit of `latest_seen`, or delete or restore an old state file together with an old clock, and
  so use a pass longer. Each pass ends only by the clock of that computer; a shorter offline time limits the damage,
- copy the state file *and* imitate the fingerprint of the first computer,
- go on offline until the pass ends after a ban: the program learns of it only at the next contact,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `verify_file` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands:

- Somebody in the network can neither give nor change an answer. They can only hold answers back.
- Somebody who controls the license server can let anybody in, because the protocol key is there. But they cannot offer a
  changed or an older program as an update: the company's release key is not there.

What does not hold against somebody who controls the license server:

- They can hide a new release for as long as they like. `"release": null` carries no signature of the company and means "no
  update". The end date of a manifest only stops an *old* release from being offered as the newest one.
- They can send customers somewhere else. `download_url` (in `AppInfo` and `UpdateRequiredError`), `min_version` and every
  message text come from the server without a signature of the company. This SDK never downloads or starts anything from
  `download_url`; a program which shows or opens this address trusts the server.
- They can change payloads. A payload is protected on its way, but it is not signed with the release key. Code that your
  program runs from a payload runs what the server sends.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Differences from the Python SDK

- **Logging of the HTTP library.** `ureq` writes request addresses with the `log` crate at `debug` level, and the address of a
  download is a private link. Nothing is written unless your program installs a logger; if it does, keep the target `ureq`
  at `info` or above. The SDK's own errors and log lines name only the kind of a network error, never an address.
- **Free space** is asked for before a download on Windows. On other systems a full disk is found while writing; it is
  `DISK_FULL` all the same, and the piece is deleted.
- **After a fork** the copy notices the new process ID at its next call and forgets all sessions.
- **Network card fallback of the device ID** (`node:`, only when nothing else can be read): Linux reads `/sys/class/net`;
  elsewhere a random number is used, as Python does when it finds no card.

## Packages

From crates.io, versions as in `Cargo.lock`:

| Crate | Version | For |
|---|---|---|
| ed25519-dalek | 2.2.0 | Ed25519 (RFC 8032). Signatures whose second half is not below the group order are refused before it is asked |
| x25519-dalek | 2.0.1 | X25519 (RFC 7748). A shared secret of 32 zero bytes is refused |
| chacha20poly1305 | 0.10.1 | ChaCha20-Poly1305 (RFC 8439) |
| sha2 | 0.10.9 | SHA-256 |
| hkdf | 0.12.4 | HKDF-SHA256 |
| base64 | 0.22.1 | base64url, read strictly and compared after encoding again |
| serde_json | 1.0.157 | JSON. Whole numbers are checked by kind; nesting deeper than 128 is an error |
| rand_core | 0.6.4 | random numbers of the system (`OsRng`) |
| ureq | 2.12.1 | a small blocking HTTP client; no redirects, no cookies, no compression |
| rustls | 0.23.49 | TLS (with the `ring` provider) |
| rustls-native-certs | 0.7.3 | the certificates the system trusts |
| rustls-pemfile | 2.2.0 | reading `ca_file` |
| url | 2.5.9 | joining the address of a redirect of an outside file server |
| log | 0.4.35 | warnings, never with secrets |

File locks are those of the standard library (`File::try_lock`: `LockFileEx` on Windows, `flock` elsewhere), so Rust 1.89 or
later is needed. The Windows registry and the volume serial number are read through `advapi32`/`kernel32` directly.

## What was run

On Windows 11 Home (10.0.26300), x64, with rustc and cargo 1.100.1 (target `x86_64-pc-windows-msvc`), on 2026-12-23:

- `cargo test` in this folder: 13 unit tests and 1 doc test, all passed. A deliberate mistake (an older version counted as not
  older when it has fewer numbers) made `versions_compare_by_numbers` fail; it was undone.
- From the root of the repository:

      cargo build --manifest-path sdk/rust/Cargo.toml --features conformance --bin wardfix-conformance-driver
      .venv/Scripts/python.exe sdk/conformance/run.py --command "sdk\rust\target\debug\wardfix-conformance-driver.exe"

  ended with `vectors: 285 of 285 as expected`, `scenario: 48 of 48 steps as expected`, `RESULT: all as SPEC.md says`.
  The heartbeat step O.6 ran (the driver reports no missing features).
- The device ID this SDK computes on that computer equals the one of the Python SDK (`sdk/python/wardfix_sdk.py`).

Not run here: Linux and macOS (the code for their fingerprints and folders is written from SPEC.md but was not executed), a
proxy, `ca_file`, a full disk, and a server over `https://` (all tests used `http://127.0.0.1`).
