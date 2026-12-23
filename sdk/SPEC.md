# Wardfix SDK specification

Version 1, for protocol `wardfix/v1`. Every Wardfix SDK behaves as written here. You need nothing else to write one: neither
the Python SDK nor the server. "Must" is meant literally.

References in brackets say what checks a rule: `[release/expired]` is a test vector (section 14), `[7.5]` a step of the scenario
(section 15), `[own test]` something each SDK has to test by itself, because it needs the inside of the program.
The unit tests of the finished SDKs next to this file are a list of ideas.

Contents: 1 Tasks · 2 Building blocks · 3 Settings · 4 Device ID · 5 Network · 6 Handshake · 7 Calls and sessions ·
8 Sign-in and heartbeat · 9 Offline use · 10 Is there an update? · 11 Download · 12 Notices and reports · 13 State on the disk ·
14 Vectors · 15 Driver and scenario · 16 Errors · 17 What must never be said · 18 What an SDK cannot do ·
19 Differences between languages · 20 Choices made here

## 1. Tasks

An SDK is a small library inside a program that a company sells. It

- signs a customer in at the company's license server and checks again now and then,
- lets the program go on without a connection for a time the company chose,
- finds, downloads and checks updates, also for customers whose license ran out if the update fixes a security flaw,
- shows notices about security flaws and reports what became of an update.

Four rules stand above all others:

1. **Nothing counts before its signature was checked** with a key that is built into the program.
2. **The host program never suffers.** No call lasts for ever, no background work keeps the process alive, no error leaves a
   background thread, no disk problem stops a sign-in.
3. **An SDK never installs, starts or unpacks anything.** It returns the path of a checked file.
4. **A refused update is an error, not "no update".** Somebody may be holding a fix back.

Method names, in the style of the language: `license(key)`, `login(username, password)`, `register(username, password, key?)`,
`redeem(key)`, `check()`, `get_var`, `get_user_var`, `set_user_var`, `get_payload`, `call`, `log`, `selfban`, `logout`, `close`,
`check_update(key?)`, `download_update(update, folder?, progress?)`, `verify_file(path, update)`,
`report_update(update, state, detail?)`, `notices(language)`, `notice_shown(notice)`, `offline_status()`, `forget()`.

## 2. Building blocks

Use a known library. Never write cryptography yourself.

| Name | Meaning |
|---|---|
| X25519 | RFC 7748. A shared secret of 32 zero bytes is refused `[handshake/server-key-all-zero]` |
| Ed25519 | RFC 8032. A signature whose second half is not below the group order is refused `[*/signature-stretched]` |
| ChaCha20-Poly1305 | RFC 8439, 12 byte nonce, 16 byte tag at the end |
| HKDF-SHA256, SHA-256 | RFC 5869, FIPS 180-4 |
| `b64u(x)` | base64url without padding. See below |
| `LP(x)` | 4 bytes, big-endian: length of x in bytes. Then x. Text is UTF-8 |
| `u64(n)` | 8 bytes, big-endian |
| `\|\|` | one after the other |
| `signed_message(kind, body)` | `LP("wardfix/v1/" + kind) \|\| LP(body)` |

**Reading b64u.** Only `A-Z a-z 0-9 - _`. No `=`, no space, no line break, no other character. A length of 4n+1 is wrong. The bits
left over in the last character must be 0. The easiest check: decode, encode again, compare. `[base64url/*]`

**Reading JSON.** UTF-8 only. The outermost value must be an object. Whole numbers must be whole numbers: `true`, `"5"` and `5.0`
are not 5. Unknown fields are ignored everywhere, so that the server can add some `[*/good-unknown-field]`. Deeply nested input must
give an error and not end the process `[D.2]`. Numbers go up to 2^53 - 1.

**Verify the bytes you received**, then parse them. Never parse, write again and verify that.

## 3. Settings

The dashboard fills these in. They are public and are shipped with the program. They must never be loaded from the server at run time.

| Field | Meaning |
|---|---|
| `server_url` | `https://...` without `/` at the end |
| `owner_id`, `app_id` | 26 characters each |
| `protocol` | must be 1 |
| `public_keys` | list of `{"kid", "key"}`; `key` is b64u of 32 bytes. All of them are trusted, no other |
| `release_public_key` | b64u of 32 bytes, or empty or missing: then every update check fails with `NO_RELEASE_KEY` `[U.7]` |
| `channel` | `stable` (default) or `beta` |

The program adds: its `version` (`[0-9A-Za-z.+-]{1,32}`, refused at the start otherwise `[own test]`), `platform`, time limit
(default 10 s), heartbeat interval (default 60 s, 0 = none), folder for the state, proxy, extra certificates, `on_invalid`.

Wrong settings are an `SDKError` when the client is made, before anything is sent. `http://` is accepted only if the host is exactly
`localhost`, `127.0.0.1` or `::1` `[N.7]`.

`WARDFIX_DOMAIN` in the environment, or a `domain` in the settings, replaces `server_url`. A bare name gets `https://`, one of the
three local names `http://`.

**Platform names:** `windows-x64`, `windows-x86`, `windows-arm64`, `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`,
otherwise `other`. It is the system the *process* runs as: a 32-bit program on 64-bit Windows is `windows-x86`.

## 4. Device ID

`[device_id/*]`

```
hwid = SHA-256( LP("wardfix/v1/hwid") || LP(app_id) || LP(raw_fingerprint) )
```

Every SDK builds the same `raw_fingerprint`, so that a company can change the language of its program without locking customers out.
Join these parts with `|`, UTF-8. Leave out a part that cannot be read.

| System | Parts, in this order |
|---|---|
| Windows | `guid:` + `MachineGuid` of `HKLM\SOFTWARE\Microsoft\Cryptography` (64-bit view) · `cpu:Identifier:` and `cpu:ProcessorNameString:` + the trimmed values of `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` · `vol:` + serial number of the system drive, 8 hex digits, small letters |
| Linux | for `/etc/machine-id`, `/var/lib/dbus/machine-id`, `/sys/class/dmi/id/product_uuid`: path + `:` + trimmed content |
| macOS | `mac:` + `IOPlatformUUID` from `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice` (time limit 5 s) |
| nothing found | `node:` + MAC address of a network card, 12 hex digits, small letters |

One exception, because programs in use already do it this way: if `MachineGuid` cannot be read on Windows, leave out both `cpu:` parts too.

The program can pass its own fingerprint instead. Weak point: on Linux only root can read `product_uuid`, so the same computer has
two device IDs, one for root and one for everybody else. Do not "repair" this in one language only.

## 5. Network

| Rule | Value | Checked by |
|---|---|---|
| Time limit for one wait (connect, next data) | the program's limit, default 10 s | `[N.2]` |
| Time limit for a whole call, including the name lookup | 3 × that; `payload.get`: at least 600 s | `[N.2]` |
| Largest answer | 4 MiB; `payload.get`: 700 MiB. Stop reading there | `[N.3]` |
| Redirects of a call (POST) | never followed, `NetworkError` | `[N.4]` |
| Any HTTP status other than those of section 7 | `NetworkError` | `[N.4]` |
| Answer shorter than its `Content-Length` | `NetworkError` | `[own test]` |

- Send `Accept-Encoding: identity`. Keep no cookies.
- Trust the certificates of the system, plus the file the program names. Company networks need this. Never offer a switch that turns
  the check of certificates off.
- Use the proxy of the system, or the one the program names, or none if the program says so. `localhost`, `127.0.0.1` and `::1` are
  never reached through a proxy.
- One SDK call sends a request once. Do not repeat a request by yourself, except where this text says so (sections 7, 8, 11).
- Everybody asks the server for the same thing after an outage. That is why the heartbeat has a random part (section 8).

## 6. Handshake

`POST {server_url}/api/v1/init`, `Content-Type: application/json`, at most 4096 bytes:

```json
{"v": 1, "owner_id": "...", "app_id": "...", "version": "1.0.0", "hwid": "<b64u>", "client_pub": "<b64u>",
 "client_nonce": "<b64u, 32 random bytes>", "kids": ["<kid>", "..."], "update": true}
```

`client_pub` is new for every handshake. `kids`: the IDs of the built-in keys, at most 16. `update` is only sent for the side
session of section 7.

Answer, HTTP 200: `{"v": 1, "kid": "...", "body": "<b64u>", "sig": "<b64u>"}`. Check in this order. Every failure is an
`IntegrityError` `[handshake/*] [N.5] [N.6]`:

1. The answer is a JSON object, `v` is the number 1, `body` and `sig` are b64u.
2. `kid` is one of the built-in keys.
3. `sig` is valid with that key for `LP("wardfix/v1/init-resp") || LP(client_nonce) || LP(body)`.
4. Only now read `body` (JSON object). If `ok` is not `true`, this is a genuine refusal: section 16. Without a `code` it is `ERROR`.
5. `session_id`, `server_pub`, `server_nonce` are b64u of 32 bytes each, `app` is an object.
6. `shared = X25519(client private key, server_pub)` is not all zero.

```
TH  = SHA-256( LP("wardfix/v1/init") || LP(owner_id) || LP(app_id) || LP(version) || LP(hwid)
             || LP(client_pub) || LP(client_nonce) || LP(server_pub) || LP(server_nonce) || LP(session_id) )
okm = HKDF-SHA256(ikm = shared, salt = client_nonce || server_nonce, info = "wardfix/v1/keys" || TH, length = 64)
k_c2s = first 32 bytes        k_s2c = last 32 bytes
```

The body also has `server_time` and in `app`: `name`, `status`, `latest_version`, `min_version`, `download_url`, `message`.

## 7. Calls and sessions

`POST {server_url}/api/v1/rpc`, `Content-Type: application/octet-stream`. The counter starts at 1 and grows by 1 for **every**
request of a session, also after an error. It is the nonce, so the same number must never be used twice: one lock around
"take a number, send, read the answer". `[call_request/*]`

```
nonce   = 00 00 00 00 || u64(counter)
request = 01 || session_id || u64(counter) || ChaCha20-Poly1305(k_c2s, nonce, {"m": method, "p": params},
                                                               aad = 01 || session_id || u64(counter))
answer  = 01 || u64(counter) || ct || sig (64)
```

Check an answer in this order. Every failure is an `IntegrityError` and ends the session `[call_answer/*]`: at least 89 bytes and
first byte 01 → counter is the one just sent → `sig` is valid with the key of the handshake for
`LP("wardfix/v1/rpc-resp") || session_id || u64(counter) || ct` → decrypt `ct` with `k_s2c`, aad = `02 || session_id || u64(counter)`
→ JSON object with `ok`.

| HTTP status | Meaning |
|---|---|
| 200 | the answer above |
| 401, 409 | the session is over: `SessionExpiredError`. Make a new one; if somebody is signed in, sign in again with the same details, then repeat the call **once** |
| 400 | `IntegrityError`, the session is over |
| anything else | `NetworkError`, the session stays |

**Two sessions.** The *main* session belongs to the sign-in. If nobody is signed in, or the program is offline, `release.latest`,
`notice.list`, `notice.shown` and `update.result` use a *side* session: a handshake with `"update": true`, no sign-in, and the
installation token as `"installation"` in the parameters if there is one. This lets a program in that is older than the minimum
version `[U.5]`, and asking for an update never disturbs a sign-in `[6.4]`. The server closes a session without sign-in after 60 s and
allows only 10 of them per address and minute, so use one for up to 50 s and then make a new one. If the server says 401 or 409
earlier, make a new one and repeat once.

**A session in which no sign-in was completed is no session** for a call that needs a user. After a `NetworkError` during a sign-in
throw the session away: the server may have signed the user in, and only the answer was lost. After a `BUSY`, `INTERNAL_ERROR` or
`RATE_LIMITED` the next such call makes a new one and signs in again. Otherwise the server answers `NOT_AUTHENTICATED` or
`ALREADY_AUTHENTICATED`, and a short break in the network ends somebody's access `[O.7]`.

After a fork, or whatever else copies a running process, the copy must forget all sessions: two processes would use the same nonces
`[own test]`.

## 8. Sign-in and heartbeat

`license {key}`, `login {username, password}`, `register {username, password, key?}`. Always add `"platform"`. Without it the server
can only offer files made for every platform `[3.1]`. Add `client_hash` (hex SHA-256 of the program file) if it can be read.

Answer data, also of `check {platform}`:

```json
{"user": {"username": "...", "level": 2, "tiers": [{"name": "Pro", "level": 2, "expires_at": null, "active": true}],
          "created_at": 1, "last_login": 1},
 "installation": {"id": "...", "token": "..."}, "offline_pass": {"pass": "...", "sig": "...", "kid": "..."}, "notices": 1,
 "server_time": 1767000000, "latest": {"version": "1.0.1", "sequence": 7, "security": true}}
```

`installation`, `offline_pass` and `latest` can be null. `latest` and `server_time` come with `check`. `latest` is a hint that
`check_update` is worth a call and nothing more.

On success: remember user and installation token, take over the pass (section 9), then deliver a waiting report (section 12).
If a person types slowly the unused session is gone after 60 s (401): make a new one and try once more.

**The license ran out.** The code is `SUBSCRIPTION_EXPIRED`, and `data` has `installation`, `notices` and `security_release` (as in
section 10, or null). Keep the token `[8.1]`. Then remove it and `security_release` from the error object:
programs log errors.

**Heartbeat.** After a sign-in a background thread calls `check` every interval × random(0.9 to 1.1).

| Result of `check` | What happens |
|---|---|
| good, or offline with a valid pass | nothing, failures = 0 |
| `NetworkError`, `BUSY`, `INTERNAL_ERROR`, unexpected error in the SDK | failures + 1; at 3 in a row access ends with the reason `OFFLINE_EXPIRED` (pass ended), `CLOCK_TURNED_BACK`, otherwise `NETWORK` `[O.6]` |
| `RATE_LIMITED` | nothing: too many customers behind one address |
| any other refusal | access ends at once, reason = the code |
| `IntegrityError`, `SessionExpiredError` | access ends at once, the reason is this name |

If much more time went by than the interval (more than 2 × interval + 60 s), the computer slept: failures = 0 first, the network may
need a moment. "Access ends" means: forget the session, call `on_invalid(reason)` once, end the thread. An error inside `on_invalid`
is caught and logged with its type only. Without a handler from the program, the default ends the process with status 1.

The thread must not keep the process alive. `close`, and the normal end of the process, sign out, but wait
only a few seconds (Python: 3 s for a call that is still running, then 4 s for the sign-out) `[own test]`; an open session counts against the customer's limit until it times out.

## 9. Offline use

The pass is `{"pass": b64u(document), "sig", "kid"}`. The document:

```json
{"type": "wardfix/offline/v1", "app_id": "...", "installation": "...", "user": "erika", "hwid": "<64 hex>", "level": 2,
 "tiers": [{"name": "Pro", "level": 2, "expires_at": null}], "version": "1.0.0", "issued_at": 1767000000, "valid_until": 1768209600}
```

**Opening it.** The first reason that fits counts `[offline_pass/*]`:

| Reason | When |
|---|---|
| `no_pass` | nothing there (null) |
| `malformed` | `pass` or `sig` is not b64u, `pass` is empty or over 65,536 bytes, `sig` is not 64 bytes |
| `unknown_key` | `kid` is not one of the built-in `public_keys` |
| `bad_signature` | `sig` is not valid for `signed_message("offline", document)` |
| `malformed` | not a JSON object, wrong `type`, a field missing or of the wrong kind (`installation`, `version` and `level` are not looked at) |
| `wrong_product` | another `app_id` |
| `wrong_device` | `hwid` is not this device, 64 hex digits, small letters `[O.2]` |
| `clock_turned_back` | now < max(`issued_at`, `latest_seen`) - 300 |
| `expired` | now >= `valid_until` |
| `valid` | everything else |

The access level is the highest `level` among the tiers whose `expires_at` is null or later than now, otherwise 0. The field `level`
of the document is ignored, because a tier may have ended since `[offline_pass/a-tier-has-ended]`.

**`latest_seen`** is the latest time this SDK knows for certain has been reached. It is on the disk.
- Every signed `server_time`, and the `issued_at` of a new pass if later, *replaces* it, also with a lower number. So one contact
  repairs a computer whose clock ran ahead `[O.1]`.
- While offline the computer's own clock can only raise it `[O.5]`.

**When the pass is used.** Only if `login`, `license` or `check` fails with `NetworkError`, `BUSY` or `INTERNAL_ERROR`. Never after an
`IntegrityError` `[N.5] [N.6]` or any other refusal, and never for `register`. Then the call succeeds, and the user has `offline = true` `[3.2] [N.1]`.
If the pass does not help, the `NetworkError` stands, and its `offline` field gives the reason `[O.1]`. With `login` the typed name is
compared with `user` in the pass, without regard to capitals; if it differs the reason is `other_user`.
A password or a license key **cannot** be checked offline. Whoever sits at a computer with a valid pass can use the program.

**When the pass is deleted.** A real refusal ends it `[O.3]`, except:
- never for `BUSY`, `INTERNAL_ERROR`, `RATE_LIMITED`, `MAINTENANCE`, `UPDATE_REQUIRED`, `SESSION_LIMIT`, `LIMIT_REACHED`, `INVALID_PARAMS`,
  `INVALID_REQUEST`, `UNKNOWN_METHOD`, `ALREADY_AUTHENTICATED`, `NOT_AUTHENTICATED`,
- not for `INVALID_CREDENTIALS`, `BLOCKED`, `KEY_USED`, `KEY_EXPIRED`, `KEY_REQUIRED`, `USERNAME_TAKEN`, `REGISTRATION_CLOSED` if a person just
  typed the details: it may be a typing mistake `[O.4]`. If the same details were accepted before, these end it too.

A good answer with `"offline_pass": null` also deletes it: the company switched offline use off.
`logout` keeps the pass, because many programs sign out whenever they end. `forget` deletes it `[D.5]`.

`offline_status()` answers without asking anybody: `usable`, `reason`, `until`, `seconds_left` (0 unless usable), `level`.

While offline, the heartbeat and `check` keep trying the server. `check` makes a new session and signs in again by itself. If any call
finds nobody there, that changes nothing: the user stays signed in offline `[own test]`. A real refusal ends it at once.

## 10. Is there an update?

`release.latest {"platform", "channel", "installation"?, "key"?}` answers

```json
{"release": {"id": "...", "version": "1.0.1", "sequence": 7, "channel": "stable", "security": true, "notes": "...",
             "published_at": 1767000000, "manifest": "<b64u>", "signature": "<b64u>", "key_id": "<16 chars>",
             "download": {"url": "...", "expires_at": 1767003600}, "download_refused": ""},
 "key_changes": [{"statement": "<b64u>", "signature": "<b64u>"}],
 "support": {"ends_at": 1800000000, "ended": false}, "server_time": 1767000000}
```

`release` is null when nothing is published. It is also given when this version is installed already. The server is **not** trusted with
any of this: the manifest is signed by the company, whose private key the server never sees.

```json
{"type": "wardfix/release/v1", "app_id": "...", "key_id": "...", "version": "1.0.1", "sequence": 7, "channel": "stable",
 "platform": "windows-x64", "file_name": "setup.exe", "size": 123, "sha256": "<64 hex>", "security": true,
 "created_at": 1767000000, "expires_at": 1782000000}
```

**Step A: which key counts?** `[key_changes/*]` `key_id(key) = first 16 characters of b64u(SHA-256(key))`. A change is signed by the *old* key:
`{"type": "wardfix/release-key/v1", "app_id", "old_key_id", "new_key_id", "new_public_key", "created_at"}`, kind `release-key`.

1. No built-in key: `NO_RELEASE_KEY`.
2. Start with the built-in key. First follow the changes stored on the disk, then the received ones. If the stored ones are not valid,
   start again without them.
3. `key_changes` missing counts as an empty list; not a list or more than 100 entries: `BAD_KEY_CHANGE`.
4. For each entry in the order given: `statement` (1 to 4096 bytes) and `signature` (64 bytes) are b64u, the statement is a JSON object. If
   `old_key_id` is not the ID of the current key, skip the entry: the program was built after that change. Otherwise all of this must
   hold: signature valid with the current key for `signed_message("release-key", statement)`, `type`, `app_id` as here, `new_public_key`
   has 32 bytes, `new_key_id` is its ID, and the key was not used earlier in this chain. If not: `BAD_KEY_CHANGE` `[7.8]`.
5. The new key is now the current one. **Only the last key counts**; the earlier ones may be in the wrong hands.
6. Store the statements that were followed (the last 100), *before* the release is looked at. Otherwise a later answer that leaves the
   change out would lead back to the old key `[U.6]`.

**Step B: the release.** The first problem counts `[release/*]`:

| # | Check | Error |
|---|---|---|
| 1 | `release` is null: there is no update. Not an object, or `manifest` (1 to 4096 bytes) or `signature` (64 bytes) not b64u: | `BAD_RELEASE` |
| 2 | `key_id` of the answer is that of the current key | `WRONG_KEY` |
| 3 | `signature` is valid for `signed_message("release", manifest)` | `BAD_SIGNATURE` `[7.2]` |
| 4 | the manifest is a JSON object with all fields above: `type` exact; `version` as in section 3; `sequence` 1 to 2,000,000,000; `channel` `stable` or `beta`; `size` 1 to 2^53 - 1; `sha256` 64 hex digits, small letters; `security` true or false; both times 1 to 2^40; the others text | `BAD_RELEASE` |
| 5 | `key_id` in the manifest is that of the current key | `WRONG_KEY` |
| 6 | `app_id` | `WRONG_PRODUCT` `[7.6]` |
| 7 | `platform` is this one or `any` | `WRONG_PLATFORM` `[7.6]` |
| 8 | `channel` is not `beta`, unless the program follows `beta` | `WRONG_CHANNEL` `[7.6]` |
| 9 | `version` equals the one in the answer | `WRONG_VERSION` `[7.3]` |
| 10 | `file_name` is safe (below) | `BAD_FILE_NAME` `[7.7]` |
| 11 | `expires_at` > max(clock of the computer, latest signed `server_time` of this run) | `EXPIRED_MANIFEST` `[7.5]` |
| 12 | `version` is exactly the one of this program: no update. Remember its `sequence` and `version` as installed | |
| 13 | `version` is not older than this program, nor than `installed_version` (section 13); if it is equally old as the newer of the two (note 7), `installed_sequence` is known (1 or more) and `sequence` is not below it | `OLDER_VERSION` `[7.3] [7.4] [7.10]` |

Everything else is an update. Number 11 comes before 12: a server in the wrong hands could go on showing the old, installed release
and so hide a new one. The signed end date limits how long that works.

"Installed" means installed, not seen: a withdrawn release or a gradual rollout can lead to a lower number without anything being wrong.

A newer version counts even with a lower number. The number is signed, but the server chose it: a server in the wrong hands could have a
release signed with the number 2,000,000,000, and if the number decided alone, no later genuine release could ever be installed again, also
after the server is clean. `installed_version` keeps what the number protected: an old program put back on the computer is not led to a
release older than the one it had. What remains after such a number: a rebuild of a version that is only as old (`1.2.0-r2` after
`1.2.0`) is refused; the next version is not.

An equally old version is an update only when the program knows the number installed. Without one (a fresh install that has not yet
seen its own release as the one installed) `1.2.0-rc1` or `1.2.0+1` may be an *older* build of the program's `1.2.0`, and its higher
number proves nothing, because the server chose it: `OLDER_VERSION` `[release/pre-release-of-this-version-before-any-number]`. The
number becomes known as soon as the server shows the program its own release (number 12) or an update is installed (section 12).
A company that wants a rebuild to reach fresh installs gives it a new version.

**Safe file name** `[file_name/*]`: 1 to 255 bytes in UTF-8; none of `/ \ : * ? " < > |`; no U+0000-001F, 007F-009F, 00AD, 061C, 200B-200F,
2028-202E, 2060-206F, FEFF; no half surrogate; does not start or end with a space or a dot; not `con`, `prn`, `aux`, `nul`, `com0`-`com9`,
`lpt0`-`lpt9`, alone or before a dot, in any capitals.

**Older version** `[version_order/*]`: cut the text at the first `-` or `+`. Split at dots. Of each part take the digits at its start, none = 0.
Remove zeros at the end of the list. Compare number by number; if all are equal, the shorter list is older. Numbers can have 32 digits: use
big numbers, or compare as text without leading zeros.

**Then:**
- An update without `download` has `download_refused`: `LICENSE_EXPIRED` if the answer says so, otherwise `LOGIN_REQUIRED`. Show the update
  all the same.
- For a customer whose license ran out the server names the newest security fix, even if a newer ordinary release exists `[8.4]`. So
  `security_release` of a refused sign-in is only a shortcut. An SDK may leave it out; if it is used, it goes through steps A and B.
- A customer whose license ran out can download security fixes: with the installation token `[8.2]`, or on a new computer after the refused
  sign-in or with the typed `key` alone `[8.3]`.
- `notes` and `published_at` are not signed. Show `notes` as plain text without control and direction characters.
- Deliver a waiting report.

## 11. Download

`download_update` returns a path only for the signed file `[6.2]`. It runs steps A and B again first; time may have passed. A refused download is an error with that code `[6.4]`.

**Address** `[download_address/*]`: `/api/v1/download/` followed by 1 to 300 of `A-Za-z0-9._-` is a file on the license server. Everything else must
be an `https://` address: at most 4096 printable ASCII characters, no space, no `\`, no user name, a host, port not 0. `http://` only if
both the license server and the file server are on this computer. Otherwise `BAD_LINK`.

**Redirects:** the license server never sends any: `BAD_LINK`. Other servers may, at most 5; each target must pass the same rule
`[U.3]`. No token or key goes to any of them.

**Names on the disk.** Folder: the one the program names, otherwise `downloads` next to the state file. While incomplete:
`<sequence>-<first 16 digits of sha256>.part`. Only after all checks: `<sequence>-<16 digits>/<file_name>`. A folder of its own for each file
keeps other people's files (on Windows: libraries) away from the installer.

1. Take the lock `wardfix-download.lock` in the folder without waiting; if it is taken: `DOWNLOAD_BUSY` `[own test]`.
2. If the finished file is there and right, return it. If it is wrong, delete it.
3. If a `.part` is there and not too long, ask for the rest with `Range: bytes=<have>-`. `206` must name exactly this start and the signed
   size in `Content-Range`, otherwise delete the piece: `NetworkError`. `200` means from the beginning. The license server itself always
   answers `200` `[U.1]`.
4. `404`/`410`: the link ran out (it lives for one hour). Ask `release.latest` once more; if it offers the same file, go on with the new link,
   otherwise `LINK_EXPIRED` `[U.4]`. `429`: `RateLimitedError` with `Retry-After`. `416`: delete the piece, `NetworkError`. Others: `NetworkError`.
5. `Content-Length` must fit the signed size: `WRONG_SIZE`. Not enough free space: `DISK_FULL`.
6. Write. Stop as soon as there is more than the signed size: `WRONG_SIZE`, delete `[7.9]`. No data for 30 s: `NetworkError`. Slower
   than 16 KiB/s on average after a grace time of 10 minutes: `DOWNLOAD_TOO_SLOW`. Cut short: `NetworkError`, the piece stays.
7. Flush to the disk. Read the file **from the disk** again and compare size and SHA-256 `[file/*]`: `WRONG_SIZE` or `WRONG_HASH`, delete `[7.1]`. If the
   file began with a piece from an earlier attempt, start once more from the beginning before giving up `[U.2]`.
8. Move it to its final name. Remove other `.part` files and folders that have the pattern above, and nothing else.
9. Store `{release_id, version, sequence}` as `update` in the state and report `downloaded`. After `WRONG_SIZE` or `WRONG_HASH` report `failed` with
   the code.

A full disk deletes the piece; other write errors are `CANNOT_WRITE`. The program may stop the download from its progress function; the
piece stays. `verify_file` runs steps A, B and the comparison again; programs should call it right before they start the installer.

## 12. Notices and reports

`notice.list {"language": "en" | "fr"}` gives `{"notices": [{"id", "created_at", "severity", "exploited", "subject", "body", "versions", "fixed_in",
"release_id"}]}`, oldest first. Skip entries without a proper `id` (26 of `a-z2-7`); read other wrong fields as empty. `subject` and `body` are plain
text. Remove control characters (except tab and line feed) and direction characters. Say in the documentation: never show them as HTML.
After a person has seen one: `notice.shown {"id"}` `[6.1]`. `notices` in the answers of section 8 says how many wait.

`update.result {"release_id", "state": "downloaded" | "installed" | "failed", "detail"}`; `detail` at most 200 characters, no personal data.

- Store the report first, then send it. If it cannot be delivered, try again after the next sign-in, `check_update` or report. Only the latest
  is kept. Give up when the server refuses it for another reason than `BUSY`, `INTERNAL_ERROR`, `RATE_LIMITED`, `BLOCKED`, `MAINTENANCE`,
  `INSTALLATION_UNKNOWN`. A lost report never makes another call fail `[6.5]`.
- **Installed:** at the start compare `update.version` in the state with the program's own version. Equal: raise `installed_sequence` and `installed_version`, store the
  report `installed`, remove `update` `[6.3]`.

`INSTALLATION_UNKNOWN` as the answer to a call with a token: delete the token.

## 13. State on the disk

| System | Folder |
|---|---|
| `WARDFIX_STATE_DIR` set | that one |
| Windows | `%LOCALAPPDATA%\Wardfix` (not the roaming profile: the state belongs to one computer) |
| macOS | `~/Library/Application Support/Wardfix` |
| others | `$XDG_STATE_HOME/wardfix` if that is an absolute path, otherwise `~/.local/state/wardfix` |

In it `<app_id>/state.json`, UTF-8 `[D.1]`. All SDKs use the same file, so a program can change its language with an update.

```json
{"format": "wardfix/state/v1", "app_id": "...", "hwid": "<64 hex>",
 "installation": {"id": "...", "token": "..."},
 "offline_pass": {"pass": "...", "sig": "...", "kid": "..."},
 "latest_seen": 1767000000,
 "installed_sequence": 7,
 "installed_version": "1.0.1",
 "key_changes": [{"statement": "...", "signature": "..."}],
 "update": {"release_id": "...", "version": "1.0.1", "sequence": 7},
 "report": {"release_id": "...", "state": "installed", "detail": ""}}
```

Every field after `hwid` can be missing. License key, password and session keys are never stored.

- **Reading:** at most 1 MiB. Another `format` or `app_id`, damaged, too large: like an empty file `[D.2]`. Fields of the wrong kind: ignored one by
  one. Another `hwid`: the file was copied from another computer; use only `key_changes`, which prove themselves `[O.2]`.
- **Writing:** a new file with a random name in the same folder, created exclusively, readable only by the user (0600, folder 0700), flushed
  to the disk, then renamed over the old one. On Windows try the rename for up to a second: virus scanners hold files.
- **Two copies of the program:** take a lock on `state.lock` (given back by the system when a process dies; `LockFileEx` or `flock`), wait at most 2 s and
  then go on without it, read again, change only your own fields, write. `installed_sequence` never goes down, and `installed_version` never becomes older `[D.4]`.
- **No disk, no permission, disk full:** never an error of a call. Go on from memory and let the program ask what is wrong `[D.3]`.
- Write the pass at most once an hour, and when something else than its dates changed, when the program ends, or when it is deleted.
- `forget` removes `offline_pass`, `installation` and `report`. The other fields protect against old versions and stay `[D.5]`.

## 14. Vectors

`sdk/conformance/vectors.json`: `{"format": "wardfix/conformance-vectors/v1", "groups": {"<group>": [{"id", "in", "expect"}]}}`. For every case the SDK gets `in`, and the
result must equal `expect` exactly. More than half of the signed ones must be refused. The file is made by `gen_vectors.py` from fixed public
test keys; the same script always gives the same bytes. `docs/test-vectors.json` stays valid; its values are the basis.

| Group | `in` | `expect` |
|---|---|---|
| `base64url` | `text` | `hex`, or `error: INVALID` |
| `device_id` | `app_id`, `raw_fingerprint_hex` | `hwid` (hex) |
| `version_order` | `a`, `b` | `older`: is a older than b? |
| `file_name` | `name` | `allowed` |
| `download_address` | `server_url`, `url` (any JSON value) | `address`, `own` (on the license server?), or `error: BAD_LINK` |
| `file` | `content_b64u`, `size`, `sha256` | `result`: `ok`, `WRONG_SIZE`, `WRONG_HASH` |
| `handshake` | `owner_id`, `app_id`, `version`, `hwid`, `client_private`, `client_nonce` (hex), `public_keys` (kid → b64u), `answer_utf8` | `ok: true`, `k_c2s`, `k_s2c`, `session_id` (hex), `server_time`; or `ok: false`, `code`; or `error: IntegrityError` |
| `call_request` | `k_c2s`, `session_id` (hex), `counter`, `plaintext_utf8` | `frame` (hex) |
| `call_answer` | `k_s2c`, `session_id`, `frame` (hex), `counter`, `public_key` (b64u) | `plaintext_utf8`, or `error: IntegrityError` |
| `key_changes` | `app_id`, `built_in` (b64u), `changes` | `key_id` of the key that counts, or `error` |
| `release` | `built_in`, `app_id`, `platform`, `channel`, `version`, `highest_installed`, `installed_version` (`""` for none), `now`, `answer` (`release`, `key_changes`) | `result`: `update`, `current`, `none`; or `error` |
| `offline_pass` | `answer`, `public_keys`, `app_id`, `hwid` (hex), `now`, `latest_seen` (or null) | `reason`, `level` |

## 15. Driver and scenario

Write a small command-line program, the *driver*. Then this checks an SDK in any language:

```
python sdk/conformance/run.py --command "path/to/driver --its-options"        add -v to see every step, --only 7 for one group
```

It runs all vectors, then starts a real Wardfix server on this computer with a temporary data folder, and starts the driver many times, each
time as another customer. Needed: the server's Python packages. Exit status 0 means everything is as written here.

The driver reads one JSON object per line from standard input, and writes exactly one per line to standard output, in UTF-8 and flushed at once:

```
{"id": 7, "cmd": "license", "key": "..."}
{"id": 7, "ok": true, "result": {"username": "...", "level": 2, "offline": false}}
{"id": 7, "ok": false, "error": {"name": "AuthError", "code": "KEY_BANNED"}}
```

`error.name` is from section 16; `code`, `offline` and `retry_after` only if the error has them. An error that is none of the SDK's own gets the name
`Unexpected ...` and so fails the step. Standard error is free, but both are searched for secrets `[X.1]`. The driver ends when its input ends.

| Command | Arguments | Result |
|---|---|---|
| `hello` | | `sdk`, `sdk_version`, `language`, `platform`, `missing`: list of features this language does not have; the only one known is `heartbeat` |
| `vector` | `group`, `case` (the `in` of the vector) | as `expect` |
| `start` | `config` (section 3), `version`, `state_dir`, `fingerprint_hex`, `platform`, `channel`?, `clock_offset`, `timeout` (s), `heartbeat` (s, 0 = none) | `hwid`. Makes a client; an earlier one is closed. Sends nothing, sends no `client_hash`, collects the reasons given to `on_invalid` |
| `clock` | `offset` | `{}`. From now on the SDK's clock is the real one plus this many seconds |
| `license` / `login` / `register` | `key` / `username`, `password` / both, `key`? | `username`, `level`, `offline` |
| `check` | | the same |
| `status` | | `authenticated`, `offline`, `notices_waiting`, `latest`, `invalid` (list of reasons), `state_ok`, `pass`: `usable`, `reason`, `seconds_left`, `level` |
| `check_update` | `key`? | `update`: null or `id`, `version`, `sequence`, `security`, `file_name`, `size`, `sha256`, `download_refused` |
| `download` | `folder`? | `path`. Uses the last update; without one the error `NoUpdate` |
| `verify_file` | `path` | `{}` |
| `report` | `state`, `detail`? | `delivered` |
| `list_notices` | `language`? | `notices`: list of notices as in section 12 |
| `notice_shown` | `notice` (its `id`) | `{}` |
| `forget`, `logout`, `close` | | `{}` |

The driver needs two things from the inside of the SDK: a clock that can be moved, and the pure functions behind the vectors. Keep both out of the
public interface. `python conformance_driver.py` in `sdk/python` is an example of 200 lines.

Steps: `3.*` sign-in of five customers, `6.*` a real alert and the update, `7.*` what must be refused, `8.*` customers whose license ran out, `N.*` network,
`O.*` offline, `D.*` disk, `U.*` updates, `X.1` secrets. `run.py -v` prints what each one checks.

## 16. Errors

| Name | Meaning |
|---|---|
| `SDKError` | the base of all others; wrong settings |
| `NetworkError` | nobody answered, or not in the right form for HTTP. Has `offline` (section 9) |
| `IntegrityError` | the answer is not genuine. Never repeat by yourself, never go on as if it were fine |
| `SessionExpiredError` | the session is over and could not be renewed |
| `AuthError` | the real server refused. Has `code`, `message` (text of the company, show it), `data` |
| `RateLimitedError` (an `AuthError`) | codes `RATE_LIMITED` and `BLOCKED`. Has `retry_after` in seconds |
| `UpdateRequiredError` (an `AuthError`) | code `UPDATE_REQUIRED`. Has `download_url` |
| `MaintenanceError` (an `AuthError`) | code `MAINTENANCE` |
| `UpdateError` | an update was refused or could not be fetched. Has `code` |

Codes of `UpdateError`: `NO_RELEASE_KEY`, `BAD_KEY_CHANGE`, `BAD_RELEASE`, `WRONG_KEY`, `BAD_SIGNATURE`, `WRONG_PRODUCT`, `WRONG_PLATFORM`, `WRONG_CHANNEL`,
`WRONG_VERSION`, `BAD_FILE_NAME`, `EXPIRED_MANIFEST`, `OLDER_VERSION` (section 10); `LOGIN_REQUIRED`, `LICENSE_EXPIRED`, `BAD_LINK`, `LINK_EXPIRED`, `DOWNLOAD_BUSY`,
`DOWNLOAD_TOO_SLOW`, `WRONG_SIZE`, `WRONG_HASH`, `DISK_FULL`, `CANNOT_WRITE` (section 11).

Codes of `AuthError` are those of the server. An SDK must pass on codes it does not know.

## 17. What must never be said

License keys, passwords, installation tokens, session keys, passes and download links must not appear in logs, in error messages, in error objects, in the
text form of an object, or in anything the SDK sends elsewhere `[X.1] [own test]`. Take care of:

- errors of the HTTP library: they often contain the full address. Pass on only their type,
- the debug log of the HTTP library: the address of a download is a private link,
- errors that keep the original error as their cause.

## 18. What an SDK cannot do

Say this in the documentation of each SDK. The program runs on somebody else's computer. Somebody with full control of it can

- change the program or the SDK and leave every check out. No SDK can prevent that. Keep what is worth protecting on the server
  (payloads, proxy calls),
- replace the built-in keys, and with them the server and the updates,
- set the clock back within the limit of `latest_seen`, or delete or restore an old state file together with an old clock, and so use a
  pass longer. Each pass ends only by the clock of that computer; a shorter offline time limits the damage,
- copy the state file *and* imitate the fingerprint of the first computer,
- go on offline until the pass ends after a ban: the program learns of it only at the next contact,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `verify_file` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands:

- Somebody in the network can neither give nor change an answer. They can only hold answers back.
- Somebody who controls the license server can let anybody in, because the protocol key is there. But they cannot offer a changed or an
  older program as an update: the company's release key is not there.

What does not hold against somebody who controls the license server. Say this in the documentation as well:

- They can hide a new release for as long as they like. `"release": null` is an answer without a signature of the company, and it means
  "no update" (§10). The end date of a manifest only stops an *old* release from being offered as the newest one.
- They can send customers somewhere else. `download_url`, `min_version` and every message text come from the server without a
  signature of the company. An SDK must not download or start anything from `download_url` by itself, and its documentation must say
  that a program which shows or opens this address trusts the server.
- They can change payloads. A payload is protected on its way, but it is not signed with the release key. An SDK function that runs a
  payload as code runs what the server sends. Its documentation must say so.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## 19. Differences between languages

| Situation | What to do instead |
|---|---|
| No background threads (PHP; other short-lived processes) | No heartbeat; `hello` says `"missing": ["heartbeat"]`. The program calls `check` itself. Close the session at the end of the request. Between requests keep nothing but the state file |
| One thread with an event loop (JavaScript) | All calls asynchronous. A queue instead of the lock of section 7. The timer must not keep the process alive (`unref`). Use a worker or pieces for hashing large files |
| Browser | Not supported: no state file, no device ID, no file check |
| No limit for a whole call in the HTTP library | Cancel from outside: a context (Go), a cancellation token (C#), a second thread with a limit (Ruby, C++). Name lookup counts too |
| Ed25519 or X25519 missing in the standard library | Use a known library such as libsodium. Check `signature-stretched` and `server-key-all-zero` first: libraries differ exactly there |
| Whole numbers over 2^53 (JavaScript), or 32-bit numbers (PHP on old Windows) | The counter and version numbers need big numbers `[call_request/counter-over-32-bit]` |
| JSON library that turns `1` into `1.0`, accepts text as numbers or reads field names regardless of capitals (Go) | Switch it to strict, or check the kind of each value by hand |
| Text that is not Unicode inside (Ruby, PHP, C++) | Check UTF-8 before reading JSON; the length limit of a file name counts bytes |
| No file locks that end with the process (Java between threads, PHP on some systems) | A lock inside the process in addition; never a lock file whose mere presence means "locked" |
| ChaCha20-Poly1305 missing in the cryptography that comes with the platform (Electron is built on BoringSSL) | Look for another way the platform offers. If there is none, refuse to start with a clear error |
| Exceptions in destructors, panics in threads (C++, Rust, Go) | Catch everything at the edge of each background thread |

## 20. Choices made here

These were open, or could be read in more than one way. They bind every SDK.

1. The clock may be 300 s behind before it counts as turned back. A computer that is honestly more than 5 minutes slow is refused offline; the message must
   say "check the date of this computer".
2. A signed server time replaces `latest_seen` downwards as well. Otherwise one wrong clock would lock a customer out offline for good.
3. The end date of a manifest is checked with the later of the two clocks. A computer whose clock is far ahead gets `EXPIRED_MANIFEST` for good releases.
4. `BUSY` and `INTERNAL_ERROR` count as "no connection" for the pass.
5. The end date is checked even for the installed version.
6. Equal `sequence` with another version is allowed, because only the version says what is installed.
7. Versions are compared by the numbers before `-` and `+`: `1.0.0-beta` and `1.0.0` are equally old, the signed `sequence` decides, and only
   against a known `installed_sequence`: without one an equally old version is never an update.
8. The license server must not redirect a download; other file servers may, up to five times.
9. `logout` keeps the pass, `forget` deletes it.
10. Statements about key changes are stored as signed and checked again at every use, instead of storing the resulting key.
11. Only the latest report is kept.
12. Browsers are not supported.
