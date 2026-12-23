# Wardfix SDK for Go

Licenses, offline use, signed updates and security notices for programs you sell. One package, `wardfix`, for protocol
`wardfix/v1` as `sdk/SPEC.md` describes it.

## What you need

- **Go 1.26 or later** (the module says `go 1.26.0`, because `golang.org/x/crypto` v0.62.0 asks for it).
- One module besides the standard library: `golang.org/x/crypto` v0.62.0, for ChaCha20-Poly1305 (and with it
  `golang.org/x/sys` v0.51.0). Ed25519, X25519, HKDF and SHA-256 come from the standard library.
- `sdk-config.json` from your product's page in the dashboard. It holds only public values; ship it with your program.

### What was tested

| | |
|---|---|
| Run completely | Go 1.26.0 (windows/amd64) on Windows 11 Home (x64): the unit tests (`go test ./...`, also with `-race`) and the shared conformance check of the Wardfix repository (285 of 285 vectors, 48 of 48 scenario steps), also with a driver built with `-race`, which reported no race |
| Only compiled | linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/386 (`go vet`), freebsd/amd64 and js/wasm (`go build`) |
| Not run | Linux, macOS, 32-bit, ARM, every other version of Go |

Test your own program on the systems you ship it for.

## Install

```
go get github.com/imlittledoo/wardfix-sdks/sdk/go@latest
```

The package is called `wardfix`:

```go
import wardfix "github.com/imlittledoo/wardfix-sdks/sdk/go"
```

Versions are tags of the public repository named `sdk/go/v1.0.0` and so on.

## The whole integration

```go
config, err := wardfix.LoadConfig("sdk-config.json")
if err != nil { log.Fatal(err) }
client, err := wardfix.New(config, wardfix.Options{
	Version:   "1.0.0",                                 // the version of YOUR program
	OnInvalid: func(reason string) { quit(reason) },
})
if err != nil { log.Fatal(err) }
defer client.Close()

user, err := client.License(key)
if a, ok := wardfix.AsAuthError(err); ok {
	fmt.Println(a.Message) // the text comes from your dashboard
	return
}
fmt.Println("Welcome", user.Username, "- level", user.Level)
```

`go run ./example sdk-config.json` is a complete program with real error handling. Start from that one.

While somebody is signed in, a goroutine checks the license about every 60 seconds (`HeartbeatInterval`;
`HeartbeatNone` turns it off, then call `Check` yourself). When access ends, `OnInvalid(reason)` is called once.
**Without a handler the process ends with status 1**, so save the work of your users in one. A panic in your handler is
caught and logged with its type only.

**End it properly: `defer client.Close()`.** Go has no hook at the end of a process. `Close` signs out and waits a
few seconds at most (3 s for a call that is still running, then 4 s for the sign-out). Without it the session counts
against the customer's limit until it times out. The heartbeat never keeps the process alive.

A `Client` can be used from several goroutines; all calls of one client run one after the other. Downloads run beside
them. A panic inside the SDK is returned as an `*SDKError` instead of ending your program.

## Working without a connection

If you allow offline use in the dashboard, `License` and `Login` go on working for as long as the signed pass on this
computer lasts.

```go
user.Offline              // true: this answer came from the pass
client.OfflineStatus()    // Usable, Reason, Until, SecondsLeft, Level
```

The pass works on this device only, and setting the clock back does not make it longer. If the reason is
`clock_turned_back`, tell the user to check the date of the computer. Without a connection nobody can check a password
or a key: whoever sits at a computer with a valid pass can use your program. A ban reaches it at the next contact.

The pass and a few numbers are kept in one small file: `%LOCALAPPDATA%\Wardfix` on Windows,
`~/Library/Application Support/Wardfix` on macOS, `$XDG_STATE_HOME/wardfix` or `~/.local/state/wardfix` elsewhere.
`WARDFIX_STATE_DIR` or `Options.StateDir` names another folder; `Options.InMemory` keeps nothing. If the file cannot be
written, the program runs all the same and `client.StateError()` says why. When somebody signs out of a shared computer,
call `client.Forget()`. `Logout` keeps the pass.

## Updates

This works before anybody signs in, and after a license ran out.

```go
update, err := client.CheckUpdate("")
var refused *wardfix.UpdateError
if errors.As(err, &refused) {
	show(refused.Message) // not "no update": show it, somebody may be holding a fix back
} else if update != nil && update.CanDownload() {
	file, err := client.DownloadUpdate(update, "", func(done, total int64) error { progress(done, total); return nil })
	if err == nil {
		err = client.VerifyFile(file, update) // right before you start it
	}
}
```

The file is checked against your release key, which only you have. If anything is wrong it is deleted and you get an
error. The SDK never installs, starts or unpacks anything. The next version reports by itself that it was installed. If
your installer fails: `client.ReportUpdate(update, "failed", "exit code 5")`. An error returned by the progress function
stops the download and comes back to you; the next attempt goes on from there if the server can do that.

**Older or equal versions.** The version decides, not the number of the release: an update must be newer than this
program and than the newest version this computer installed before. A build of the same version (`1.2.0+1` after
`1.2.0`) counts only once the SDK knows the number of the release installed here, and only with a number that is not
lower; a fresh installation refuses it with `OLDER_VERSION`. Give a rebuild a new version if it must reach everybody.

Your settings need `release_public_key`. Without it `CheckUpdate` fails with `NO_RELEASE_KEY`.

## Security notices

```go
notices, err := client.Notices("en") // or "fr"
for _, n := range notices {
	show(n.Subject, n.Body)
	client.NoticeShown(n)
}
```

`Subject`, `Body` and `Update.Notes` are plain text without control or direction characters. **Never show them as
HTML** (in `html/template` they are escaped; never pass them as `template.HTML`).

## Errors

| Error | Meaning |
|---|---|
| `*AuthError` | The server refused. `Code`, and `Message` to show. |
| `*RateLimitedError` | Too many attempts. `RetryAfter` in seconds. |
| `*UpdateRequiredError` | Your program is below the minimum version. `DownloadURL`; `CheckUpdate` still works. |
| `*MaintenanceError` | The product is paused. |
| `*IntegrityError` | The answer is not genuine: a fake server, a proxy that opens connections, a changed answer. Never try again by yourself, never let the user in. |
| `*NetworkError` | Nobody answered, and the pass did not help. `Offline` says why. |
| `*SessionExpiredError` | The session is over and could not be renewed. |
| `*UpdateError` | An update was refused or not fetched. `Code` and `Message`. |
| `*SDKError` | Wrong settings or a wrong argument. |

`RateLimitedError`, `UpdateRequiredError` and `MaintenanceError` hold an `AuthError`; `wardfix.AsAuthError(err)` finds
it in all four. Every error implements `wardfix.Error`. License keys, passwords, tokens and download links are not in
errors, not in `fmt.Print(client)` and not in `fmt.Printf("%+v", update)`. Errors of the HTTP library are never passed
on, because their text holds the full address.

## Company networks

- **Certificates:** those the system trusts, plus the PEM file in `Options.CAFile`. The check cannot be turned off.
- **Proxy:** `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (Go's `http.ProxyFromEnvironment`). **The proxy settings of
  Windows and macOS are not read**; name the proxy yourself with `Options.Proxy = "http://proxy.example:8080"`, or
  `"direct"` for none. This computer (`localhost`, `127.0.0.1`, `::1`) is never reached through a proxy.

## Moving the license server

Set `server_url` in `sdk-config.json`, or `WARDFIX_DOMAIN=localhost:8000` in the environment for a test. A bare name
gets `https://`; plain `http://` works only for this computer. Never load the keys from the server when the program
runs: they are what makes a fake server visible.

## What it cannot do

Your program runs on somebody else's computer. Somebody with full control of it can

- change your program or this SDK and leave every check out. No SDK can prevent that. Keep what is worth protecting on
  the server, with `GetPayload` and `Call`,
- replace the built-in keys, and with them the server and the updates,
- set the clock back within the limit of the time already seen, or restore an old state file together with an old
  clock, and so use a pass longer. Each pass ends only by the clock of that computer; a shorter offline time limits this,
- copy the state file *and* imitate the fingerprint of the first computer,
- go on offline until the pass ends after a ban: the program learns of it only at the next contact,
- read the installation token. It opens notices and updates for this one installation, not an account,
- change the file between `VerifyFile` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands: somebody in the network can neither give nor change an
answer, only hold answers back. Somebody who controls the license server can let anybody in, because the protocol key is
there, but cannot offer a changed or an older program as an update: your release key is not there.

What does **not** hold against somebody who controls the license server:

- They can hide a new release for as long as they like: "no release" is an answer without your signature. The end date
  of a manifest only stops an *old* release from being offered as the newest one.
- They can send your customers somewhere else. `DownloadURL` (of `UpdateRequiredError` and `AppInfo`), the minimum
  version and every message text come from the server without your signature. The SDK never downloads or opens
  `DownloadURL` by itself; a program that shows or opens this address trusts the server.
- They can change payloads. A payload is protected on its way, but it is not signed with your release key. If your
  program runs a payload as code, it runs what the server sends.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Details

- **Device ID:** the same as in the other SDKs, so you can change the language of your program (on this test computer
  the Go and the Python SDK built the same fingerprint). On Windows it is read from the registry and the volume serial
  number, on macOS with `ioreg`, on Linux from `machine-id` and `product_uuid`; only root can read the last one, so root
  and other users have different IDs. `Options.Fingerprint` replaces it.
- **Client hash:** the SHA-256 of the running executable (`os.Executable`). `Options.ClientHash` replaces it,
  `NoClientHash` sends none.
- **Two copies of your program** share the state file with `LockFileEx` (Windows) or `flock` (Linux, macOS, BSD). On
  other systems the lock exists only inside the process.
- **JSON:** answers are read by a strict reader of this package, not by `encoding/json`: field names count with their
  capitals, `5.0`, `"5"` and `true` are not 5, text must be UTF-8, deep nesting is an error.
- **Fork:** Go programs cannot fork a running process, so the rule about copies after a fork (SPEC section 7) does not
  apply.
- **`Timeout`** (default 10 s) limits each wait; a whole call, name lookup included, takes at most three times as long
  (a context), a payload at least 10 minutes.

## Checking it yourself

In this folder: `go test ./...` runs the unit tests, including every case of `sdk/conformance/vectors.json`. In the
Wardfix repository, build the driver and run the shared check against a real server on this computer:

```
cd sdk/go && go build -o wardfix-driver.exe ./cmd/conformance-driver && cd ../..
python sdk/conformance/run.py --command "sdk\go\wardfix-driver.exe"
```

`internal/` and `cmd/conformance-driver` are the inside and can change at any time.
