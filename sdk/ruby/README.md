# Wardfix SDK for Ruby

> **UNVERIFIED — never run, no Ruby on the test computer.** This SDK was written, and brought up to the current `sdk/SPEC.md`, on a
> computer that has no Ruby. It was compared by reading against the Python SDK, which passes everything. No Ruby has ever run this code,
> its unit tests or the conformance kit, so nothing in this folder has been tested. Before you rely on it, run both and ship nothing
> unless both pass:
>
> ```
> python check.py                       syntax and unit tests (Python 3, nothing to install)
> python check.py --driver              its last line is the command for the next line
> python ../conformance/run.py --command "<that command>"
> ```
>
> The second one is part of the Wardfix source code and needs the Python packages of the server. Do this with every Ruby version and
> every system your customers have.

## What you need

- Ruby 3.3 or later. These are the versions the Ruby team looked after in December 2026 (3.3, 3.4, 4.0).
- The `openssl` library that comes with it, version 3.2 or later, built with OpenSSL 1.1.1 or later. The SDK checks this at the start and
  says so if something is missing.

Versions really tested: **none**. No Ruby, on no system (see above).

**Dependencies: none that you have to install.** The SDK uses these libraries, and all of them come with Ruby:

| Library | Version in Ruby 3.3 / 3.4 / 4.0 | Why |
|---|---|---|
| `openssl` | 3.2 / 3.3 / 4.0 | all cryptography (X25519, Ed25519, ChaCha20-Poly1305, HKDF, SHA-256) and TLS |
| `net-http`, `uri` | 0.4 / 0.6 / 0.9 and 0.13 / 1.0 / 1.1 | requests |
| `json` | 2.7 / 2.9 / 2.18 | the format of the messages |
| `fiddle`, `win32/registry` | on Windows only | device ID, certificates and proxy of Windows, free disk space |

No other gem does cryptography here. The `openssl` library is looked after by the Ruby team, every Ruby has it, and there is no second native library
to build and ship. OpenSSL itself refuses a stretched signature and an all-zero shared secret; the unit tests check both.

**With Bundler on Windows and Ruby 4.0 or later** add `gem "fiddle"` to your Gemfile (and `gem "win32-registry"` if Bundler asks for it).
Without them the SDK cannot read what identifies the computer, and stops at the start with an error.

## The whole integration

Copy this folder into your program, with the `sdk-config.json` from the dashboard.

```ruby
require_relative "wardfix/lib/wardfix"

client = Wardfix::Client.from_file("sdk-config.json", version: "1.0.0")   # the version of YOUR program
begin
  user = client.license(ask_for_the_key)
rescue Wardfix::AuthError => e
  abort e.message                                    # the text comes from your dashboard
end
puts "Welcome #{user.username}, level #{user.level}"
# ... your program ...
client.close                                         # signs out
```

With Bundler: `gem "wardfix", path: "vendor/wardfix"`, then `require "wardfix"`. A complete program is in `example.rb`.

`sdk-config.json` holds only public values. Ship it with your program and never load it from a server at run time: the keys in it are
what makes a false server visible. You can also give the same Hash to `Wardfix::Client.new`.

```ruby
user.level?(2)                       # the comparison the server makes for level 2
user.tier("Pro")                     # .level, .expires_at, .active?
client.get_var("motd")               # a variable from the dashboard
client.get_payload("core")           # a protected file, as bytes in memory
client.call("quote", symbol: "ACME") # one of your own endpoints: .status, .text, .json
client.server_time                   # signed time; do not trust the clock of the computer
```

A background thread asks the server about every 60 seconds. When access ends it calls your handler. Without one the process ends with status 1:

```ruby
client = Wardfix::Client.from_file("sdk-config.json", version: "1.0.0", on_invalid: ->(reason) { ... })
```

The handler runs in that thread. `exit` in it ends only the thread; use `Process.exit!(1)`, or tell your main thread.

All methods can be called from any thread. They wait for the answer, one after the other. A call takes at most three times `timeout` (10 seconds
unless you say otherwise), except for `get_payload` and downloads.

## Working without a connection

If you allow offline use in the dashboard, nothing changes in your program. When the server cannot be reached, `license` and `login` succeed for as long
as the signed pass on this computer lasts.

```ruby
user.offline?                        # true: this came from the pass
status = client.offline_status       # asks nobody
status.usable?, status.seconds_left
status.reason                        # "valid", "no_pass", "expired", "clock_turned_back", ...
```

The pass belongs to one device. **Nobody can check a key or a password without the server**: whoever sits at a computer with a valid pass can use your
program. The program learns of a ban at the next contact. For `clock_turned_back`, ask the person to check the date of the computer.

The SDK keeps the pass and a few numbers in one small file:

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\Wardfix` |
| macOS | `~/Library/Application Support/Wardfix` |
| others | `$XDG_STATE_HOME/wardfix` or `~/.local/state/wardfix` |

`state_dir:` or `WARDFIX_STATE_DIR` names another one. If the file cannot be written your program goes on, and `client.state_error` names the reason.
When somebody signs out of a shared computer, call `client.forget` too.

## Updates

This works before anybody signs in and after a license ran out. Customers without a running license still get security fixes, if you allow that.

```ruby
begin
  update = client.check_update
  if update&.can_download?
    path = client.download_update(update) { |done, total| show(done, total) }   # waits: use a worker thread
    client.verify_file(path, update)                                            # right before you start it
  end
rescue Wardfix::UpdateError => e
  puts e.message                                                                # this is not "no update": show it
end
```

The file is checked against your release key, which only you have. A wrong file is deleted. **The SDK never installs, starts or unpacks anything**;
your program does that. `break` in the block stops the download, and the next one goes on from there. The next version reports by itself that it was
installed. If your installer fails: `client.report_update(update, "failed", "exit code 5")`.

**Older or equal versions.** The version decides, not the number of the release: an update must be newer than this program and than the
newest version this computer installed before (`installed_version` in the state file), so an old program put back is not led to an old
release. A build of the same version (`1.2.0+1` after `1.2.0`) counts only once the SDK knows the number of the release installed here,
and only with a number that is not lower; a fresh installation refuses it with `OLDER_VERSION`. Give a rebuild a new version if it must
reach everybody.

This needs `release_public_key` in your settings. If it is empty you get the code `NO_RELEASE_KEY`: create your release key in the dashboard, then
download the SDK again.

## Security notices

```ruby
client.notices("en").each do |notice|          # or "fr"
  show(notice.subject, notice.body)            # plain text: never show it as HTML
  client.notice_shown(notice)
end
```

`client.notices_waiting` says after each check how many there are.

## Errors

| Class | Meaning |
|---|---|
| `AuthError` | the server refused: `code`, `message` (show it), `data` |
| `RateLimitedError` | an `AuthError`: too many attempts, `retry_after` seconds |
| `UpdateRequiredError` | an `AuthError`: your program is below the minimum version, `download_url` |
| `MaintenanceError` | an `AuthError`: the product is paused |
| `IntegrityError` | the answer is not from your license server or was changed. Never try again by yourself, and never let the person in |
| `SessionExpiredError` | the session ended and could not be renewed |
| `NetworkError` | nobody answered, and the pass did not help: `offline` says why |
| `UpdateError` | an update was refused or could not be fetched: `code`, `message` |
| `SDKError` | the base class of all of them, and wrong settings |

They are in the module `Wardfix`. Text that is not valid UTF-8, or a wrong argument, is an `ArgumentError`.

## Company networks

The SDK trusts the certificates that Ruby finds on the system, on Windows also those of Windows. It uses the proxy from `HTTPS_PROXY` and `NO_PROXY`,
on Windows also the one from the settings. If a network needs more:

```ruby
Wardfix::Client.from_file("sdk-config.json", version: "1.0.0", proxy: "http://proxy.example:8080", ca_file: "company.pem")
```

`proxy: nil` uses none. Automatic proxy scripts (PAC), the proxy settings of macOS and SOCKS are not read. There is no switch that turns the check
of certificates off.

## Good to know with Ruby

- **Servers that copy their process** (Puma with workers, Unicorn, Passenger): the copy forgets all sessions and signs in again by itself at its next call.
  Its heartbeat starts with that call.
- **`Process.exit!`, `kill -9`**: no sign-out. The session counts until it times out.
- **Signals**: Ruby allows no locks inside a `trap` block, so call nothing of the SDK there. Set a flag and let the main thread call `close`.
- **Name lookup on Windows** cannot be stopped from outside. The call returns in time, but the end of the process may wait for it.
- **Device ID on Linux in a container**: often there is no `/etc/machine-id`, or every start gets another one. Then give a `fingerprint:` of your own.
- **Free disk space** is asked from `df` outside Windows. Where `df` is missing, a full disk is only noticed while writing.

## What an SDK cannot do

Your program runs on somebody else's computer. Somebody with full control of it can

- change your program or this SDK and leave every check out. With Ruby that is easy, because the source code is there. Keep what is worth protecting
  on the server (payloads, your own endpoints),
- replace the built-in keys, and with them the server and the updates,
- restore an old state file together with an old clock, and so use a pass longer. A shorter offline time limits this,
- copy the state file and imitate the first computer,
- go on offline until the pass ends after a ban,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `verify_file` and the start of the installer, if they can write in that folder.

What holds as long as the computer itself is in good hands: somebody in the network can hold answers back, but neither give nor change one. Somebody who
controls the license server can let anybody in, but cannot offer a changed or an older program, because your release key is not there. They can hide a new
release until the signature of the old one ends. If such a server once had a release of yours signed with a far too high number, that
number blocks nothing newer: only a rebuild of a version that is only as old as the installed one is refused. (This is what the code is
written to do; as said above, it has never run.)

## What is in this folder

`lib/` the SDK · `example.rb` a complete program · `test/` unit tests · `check.py` runs them · `conformance_driver.rb` for the conformance kit ·
`wardfix.gemspec` for Bundler. Your program needs only `lib/` and `sdk-config.json`.
