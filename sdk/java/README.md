# Wardfix SDK for Java

Signs customers in at your Wardfix license server, keeps your program running without a connection for the time you chose,
and finds, downloads and checks signed updates. It follows `sdk/SPEC.md` (protocol `wardfix/v1`).

Java 17 or later. No library besides the JDK: Ed25519, X25519, ChaCha20-Poly1305 and SHA-256 come from the JDK's own
providers, HKDF is built from its HMAC-SHA256, HTTP is `java.net.http.HttpClient`, and JSON is read by a small strict reader in
the SDK (`5.0`, `true` and `"5"` are never the number 5).

## What is in this folder

| Path | What it is |
|---|---|
| `src/main/java/wardfix/sdk/` | The SDK, package `wardfix.sdk` |
| `example/` | A complete console program with sign-in, offline use, notices and updates. Start from this one |
| `test/` | The unit tests: a small runner of its own, no test library |
| `driver/` | The conformance driver for `sdk/conformance/run.py` (SPEC.md section 15) |
| `build.sh` | Builds everything with `javac` and `jar`, then runs the unit tests |
| `pom.xml` | For programs that use Maven; builds the SDK only. **Not run** (see below) |

## Install

    sh sdk/java/build.sh build        # makes sdk/java/build/wardfix-sdk.jar

Put `wardfix-sdk.jar` on the class path of your program (with Maven: `mvn install` in this folder, then depend on
`com.wardfix:wardfix-sdk:1.0.0`; not tried; that is also its name on Maven Central once it is published). Put the `sdk-config.json` from your product's page in the dashboard next to your program.
It contains only public values: the server address, the IDs of your product and its public keys. Never load these from a server
at run time: the keys are how your program recognises a false server.

## The whole integration

```java
import wardfix.sdk.*;

WardfixClient client = new WardfixClient(WardfixClient.loadConfig(Path.of("sdk-config.json")), new Options("1.0.0")); // YOUR version
try {
    User user = client.license(key);
    System.out.println("Signed in. Access level: " + user.level());
} catch (AuthError e) {
    System.out.println(e.serverMessage()); // the wording comes from your dashboard
}
// ... your program ...
client.close(); // signs out; the session is free at once
```

All errors are unchecked and come from `SDKError`. All methods may be called from any thread; they block, so a program with a
window calls them from a worker thread. From here:

    user.level(), user.hasLevel(2), user.tier("Pro")   access level, the same check the server makes, one tier
    client.getVar("motd")                           a product variable from the dashboard
    client.getPayload("core")                       a protected file, in memory
    client.call("quote", parameters)                a call to your own server, through Wardfix
    client.serverTime()                             the signed time of the server; do not trust the local clock

A background thread checks the license about every 60 seconds (`Options.heartbeatSeconds`). When access is withdrawn while the
program runs, it calls `onInvalid(reason)` once, on that thread; without a handler the program ends with exit code 1. The thread
is a daemon thread and does not keep the process alive. `close()`, and the normal end of the process (a shutdown hook), sign out,
waiting a few seconds at most.

`Options` also has `platform`, `channel`, `stateDir`, `timeoutSeconds` (default 10), `fingerprint`, `clientHash`, `proxy` and
`caFile`. `WARDFIX_DOMAIN` in the environment, or `domain` in the settings, replaces `server_url`.

## Working without a connection

If you allow offline use in the dashboard, nothing changes in your program: when the server cannot be reached, `license`, `login`
and `check` succeed for as long as the signed pass on this computer lasts. `user.offline()` is then true, and
`client.offlineStatus()` says `usable`, `reason` (`valid`, `no_pass`, `expired`, `clock_turned_back`, ...), `until`,
`secondsLeft` and `level`. Without a connection nobody can check a password or a key: whoever sits at a computer with a valid
pass can use the program. If the reason is `clock_turned_back`, tell the customer to check the date of this computer.

The pass and a few numbers are in `%LOCALAPPDATA%\Wardfix\<app_id>\state.json` (macOS `~/Library/Application Support/Wardfix`,
Linux `$XDG_STATE_HOME/wardfix` or `~/.local/state/wardfix`; `WARDFIX_STATE_DIR` or `Options.stateDir` choose another). It is
the same file as that of the other Wardfix SDKs. Your program also runs if the file cannot be written; `client.stateError()` then
says why. `logout()` keeps the pass; when somebody leaves a shared computer, call `forget()`.

Java's file locks work only between processes, not between threads of one process (SPEC.md section 19). The SDK therefore takes
a lock inside the process as well before it locks `state.lock` or `wardfix-download.lock`; both are given back when the process
ends. Java cannot fork, so the rule about copies of a running process does not apply.

## Updates

Works before anybody signs in, and after a license ran out (security fixes, if you allow it in the dashboard):

```java
try {
    Update update = client.checkUpdate();
    if (update != null && update.canDownload()) {
        Path file = client.downloadUpdate(update, null, (done, total) -> showProgress(done, total));
        client.verifyFile(file, update); // right before you start it
    }
} catch (UpdateError e) {
    System.out.println(e.explanation()); // not "no update": somebody may be holding a fix back. Show it.
}
```

The file is checked against your release key, which only you have; if anything is wrong it is deleted and you get an error. The
SDK never installs, starts or unpacks anything. The next version reports by itself that it was installed; if your installer fails,
call `client.reportUpdate(update, "failed", "exit code 5")`. Without `release_public_key` in the settings every check says
`NO_RELEASE_KEY`. `update.notes` is plain text.

## Security notices

```java
for (Notice notice : client.notices("en")) { // or "fr"
    show(notice.subject(), notice.body()); // plain text: never show them as HTML
    client.noticeShown(notice);
}
```

## Company networks

The SDK trusts the certificates of the JDK and those of the system (the Windows certificate store, the macOS keychain), plus the
PEM file you name in `Options.caFile`. There is no switch that turns the check of certificates off. `Options.proxy`: `"system"`
(default) uses Java's default proxy selector, which follows `https.proxyHost` and, with `-Djava.net.useSystemProxies=true`, the
settings of the system; `null` connects directly; `"http://proxy:3128"` names one. `localhost`, `127.0.0.1` and `::1` are never
reached through a proxy.

## Errors worth telling apart

    AuthError               the server refused: code(), serverMessage() (show it), data()
      RateLimitedError        too many attempts, or blocked; retryAfter()
      UpdateRequiredError     your build is below the minimum version; downloadUrl()
      MaintenanceError        you set the product to maintenance
    IntegrityError          the answer was not signed by a built-in key. Never try again by yourself,
                            never let the customer in after it
    SessionExpiredError     the session ended and could not be renewed
    NetworkError            nobody answered, and the offline pass did not help; offline() says why
    UpdateError             an update was refused or could not be fetched: code(), explanation()
    SDKError                the base of all of them; wrong settings

No error, log line or `toString()` contains a license key, password, installation token, session key, pass or download link.
Errors of the HTTP library are passed on by their type only, and never as a cause.

## What this SDK cannot do

Your program runs on somebody else's computer. Somebody with full control of it can

- change the program or the SDK and leave every check out. No SDK can prevent that. Keep what is worth protecting on the server
  (payloads, proxy calls);
- replace the built-in keys, and with them the server and the updates;
- set the clock back within the limit of the latest time the SDK saw, or delete or restore an old state file together with an old
  clock, and so use a pass longer. Each pass ends only by the clock of that computer; a shorter offline time limits the damage;
- copy the state file *and* imitate the fingerprint of the first computer;
- go on offline until the pass ends after a ban: the program learns of it only at the next contact;
- read the installation token. It opens notices and updates for this one installation, not an account;
- change the file between `verifyFile` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands: somebody in the network can neither give nor change an answer;
they can only hold answers back. Somebody who controls the license server can let anybody in, because the protocol key is there,
but cannot offer a changed or an older program as an update: your release key is not there.

What does not hold against somebody who controls the license server:

- They can hide a new release for as long as they like: "no release" is an answer without your signature. The end date of a
  manifest only stops an *old* release from being offered as the newest one.
- They can send customers somewhere else. `AppInfo.downloadUrl()`, `UpdateRequiredError.downloadUrl()`, the minimum version and
  every message text come from the server without your signature. The SDK never downloads or starts anything from these
  addresses; a program that shows or opens one trusts the server.
- They can change payloads (`getPayload`, `call`). A payload is protected on its way, but it is not signed with your release key.
  A program that runs a payload as code runs what the server sends.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Building and testing

    sh sdk/java/build.sh                                   # builds, then runs the unit tests
    python sdk/conformance/run.py --command "java -jar sdk/java/build/wardfix-driver.jar"

The unit tests also check every vector of `sdk/conformance/vectors.json` (`build.sh` passes its path).

### What was run, and where

On Windows 11 (x64), with OpenJDK 17.0.21.1 (Microsoft build 17.0.21.1+2-LTS), built by `build.sh` in Git Bash:

| What | Result |
|---|---|
| Unit tests (`sh build.sh`) | 23 of 23 passed |
| Conformance (`run.py`) | vectors 285 of 285, scenario 48 of 48, `RESULT: all as SPEC.md says` |

A deliberate mistake (the `WRONG_VERSION` check of a release left out) made the unit tests fail (2 vectors), and they passed
again once it was undone.

Not run: `pom.xml` with Maven (there was no Maven on that computer), Linux, macOS, Java 18 or later, a connection over TLS (all
tests use servers on 127.0.0.1 over HTTP), a proxy, `caFile`, and the example against a real server.
