# Wardfix SDK for .NET (C#)

Signs customers in at your Wardfix license server, keeps your program running without a connection for the time you chose,
and finds, downloads and checks signed updates. It follows `sdk/SPEC.md` (protocol `wardfix/v1`).

## What is in this folder

| Path | What it is |
|---|---|
| `src/` | The SDK: one assembly, `Wardfix.dll`, for .NET Standard 2.0 (.NET Framework 4.7.2 and later, .NET Core 2.0 and later, .NET 5 to 8) |
| `example/` | A complete console program with sign-in, offline use, notices and updates. Start from this one |
| `tests/` | The unit tests: a small runner of its own, no test library |
| `driver/` | The conformance driver for `sdk/conformance/run.py` (SPEC.md section 15) |
| `tools/csc-build.sh` | Builds everything without the .NET SDK, with the C# 5 compiler that comes with Windows |

The source is written in C# 5, so that the compiler of Windows can build it. One package is needed:
[BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0, for Ed25519, X25519 and
ChaCha20-Poly1305, which .NET Framework does not have (SPEC.md section 19). Everything else is the standard library.

## Install

With the .NET SDK, reference the project, or build the package:

    dotnet add reference path/to/sdk/csharp/src/Wardfix.csproj
    dotnet pack sdk/csharp/src/Wardfix.csproj -c Release

Put the `sdk-config.json` from your product's page in the dashboard next to your program (in a project:
`<None Include="sdk-config.json" CopyToOutputDirectory="PreserveNewest" />`). It contains only public values: the server
address, the IDs of your product and its public keys. Never load these from a server at run time: the keys are how your
program recognises a false server.

## The whole integration

```csharp
using Wardfix;

var client = new WardfixClient(WardfixConfig.FromFile(), new WardfixOptions { Version = "1.0.0" }); // YOUR version
try
{
    UserInfo user = client.License(Console.ReadLine());
    Console.WriteLine("Signed in. Access level: " + user.Level);
}
catch (AuthException e)
{
    Console.WriteLine(e.ServerMessage); // the wording comes from your dashboard
}
// ... your program ...
client.Dispose(); // signs out; the session is free at once
```

Every method that talks to the server exists twice: `LicenseAsync` and `License` (which waits). A program with a window uses the
asynchronous ones, or calls the others from a worker thread. All methods may be called from any thread.

From here:

    user.Level, user.HasLevel(2), user.Tier("Pro")   access level, the same check the server makes, one tier
    client.GetVar("motd")                          a product variable from the dashboard
    client.GetPayload("core")                      a protected file, in memory
    client.Call("quote", parameters)               a call to your own server, through Wardfix
    client.ServerTime                              the signed time of the server; do not trust the local clock

A background thread checks the license about every 60 seconds (`HeartbeatInterval`). When access is withdrawn while the program
runs, it calls `OnInvalid(reason)` once, on a thread of the thread pool; without a handler the program ends with exit code 1. The
thread does not keep the process alive. `Dispose`, and the normal end of the process, sign out, waiting a few seconds at most.

## Working without a connection

If you allow offline use in the dashboard, nothing changes in your program: when the server cannot be reached, `License`, `Login`
and `Check` succeed for as long as the signed pass on this computer lasts. `user.Offline` is then true, and
`client.OfflineStatus()` says `Usable`, `Reason` (`valid`, `no_pass`, `expired`, `clock_turned_back`, ...), `Until`, `TimeLeft`
and `Level`. Without a connection nobody can check a password or a key: whoever sits at a computer with a valid pass can use the
program. If the reason is `clock_turned_back`, tell the customer to check the date of this computer.

The pass and a few numbers are in `%LOCALAPPDATA%\Wardfix\<app_id>\state.json` (macOS `~/Library/Application Support/Wardfix`,
Linux `~/.local/state/wardfix`; `WARDFIX_STATE_DIR` or `StateFolder` choose another). Your program also runs if the file cannot
be written; `client.StateError` then says why. `Logout` keeps the pass; when somebody leaves a shared computer, call `Forget()`.

## Updates

Works before anybody signs in, and after a license ran out (security fixes, if you allow it in the dashboard):

```csharp
try
{
    Update update = client.CheckUpdate();
    if (update != null && update.CanDownload)
    {
        string path = client.DownloadUpdate(update);
        client.VerifyFile(path, update); // right before you start it
    }
}
catch (UpdateException e)
{
    Console.WriteLine(e.Explanation); // not "no update": somebody may be holding a fix back. Show it.
}
```

The file is checked against your release key, which only you have; if anything is wrong it is deleted and you get an error. The
SDK never installs, starts or unpacks anything. The next version reports by itself that it was installed; if your installer fails,
call `client.ReportUpdate(update, UpdateState.Failed, "exit code 5")`. Without `release_public_key` in the settings every check
says `NO_RELEASE_KEY`. `update.Notes` is plain text.

## Security notices

```csharp
foreach (Notice notice in client.Notices("en")) // or "fr"
{
    Show(notice.Subject, notice.Body); // plain text: never show them as HTML
    client.NoticeShown(notice);
}
```

## Company networks

The SDK uses the proxy and the certificates of the system. If a network needs more: `Proxy`, `ProxyCredentials`, `UseProxy`
and `CaFile` (PEM) in `WardfixOptions`. There is no switch that turns the check of certificates off.

## Errors worth telling apart

    AuthException             the server refused: Code, ServerMessage (show it), Details
      RateLimitedException      too many attempts, or blocked; RetryAfter
      UpdateRequiredException   your build is below the minimum version; DownloadUrl
      MaintenanceException      you set the product to maintenance
    IntegrityException        the answer was not signed by a built-in key. Never try again by yourself,
                              never let the customer in after it
    SessionExpiredException   the session ended and could not be renewed
    NetworkException          nobody answered, and the offline pass did not help; Offline says why
    UpdateException           an update was refused or could not be fetched: Code, Explanation
    WardfixException          the base of all of them; wrong settings

No error, log line or `ToString()` contains a license key, password, installation token, session key, pass or download link.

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
- change the file between `VerifyFile` and the start of the installer, if they can write in that folder.

What still holds as long as the computer itself is in good hands: somebody in the network can neither give nor change an answer;
they can only hold answers back. Somebody who controls the license server can let anybody in, because the protocol key is there,
but cannot offer a changed or an older program as an update: your release key is not there.

What does not hold against somebody who controls the license server:

- They can hide a new release for as long as they like: "no release" is an answer without your signature. The end date of a
  manifest only stops an *old* release from being offered as the newest one.
- They can send customers somewhere else. `AppInfo.DownloadUrl`, `UpdateRequiredException.DownloadUrl`, the minimum version and
  every message text come from the server without your signature. The SDK never downloads or starts anything from these
  addresses; a program that shows or opens one trusts the server.
- They can change payloads (`GetPayload`, `Call`). A payload is protected on its way, but it is not signed with your release key.
  A program that runs a payload as code runs what the server sends.
- They can hand out an SDK with another release key to a company that downloads it during that time.

## Building and testing

With the .NET SDK (not run here, see below):

    dotnet run --project sdk/csharp/tests
    dotnet build sdk/csharp/driver
    python sdk/conformance/run.py --command "dotnet sdk/csharp/driver/bin/Debug/net8.0/WardfixDriver.dll"

Without it, on Windows with Git Bash, the compiler of .NET Framework and the two NuGet packages unpacked into a folder
(`netstandard.library` 2.0.3 for `netstandard.dll`, and `bouncycastle.cryptography` 2.7.0):

    bash sdk/csharp/tools/csc-build.sh <packages> <out>
    <out>/WardfixTests.exe                                              # on .NET Framework
    dotnet exec --runtimeconfig <out>/WardfixTests.runtimeconfig.json <out>/WardfixTests.exe   # on .NET 8
    python sdk/conformance/run.py --command "<out>/WardfixDriver.exe"

Run the tests from the repository root: they then also check every vector of `sdk/conformance/vectors.json` and
`docs/test-vectors.json` (or name the files in `WARDFIX_TEST_CONFORMANCE` and `WARDFIX_TEST_PROTOCOL`).

### What was run, and where

On Windows 11 (x64), built with `tools/csc-build.sh` by the Visual C# Compiler 14.8.10001.0 (C# 5) of .NET Framework, against
`netstandard.dll` of NETStandard.Library 2.0.3 and BouncyCastle.Cryptography 2.7.0:

| Runtime | Unit tests | Conformance (`run.py`) |
|---|---|---|
| .NET 8.0.8 | 63 of 63 passed | vectors 285 of 285, scenario 48 of 48, `RESULT: all as SPEC.md says` |
| .NET Framework 4.8 (4.8.10011.0) | 63 of 63 passed | vectors 285 of 285, scenario 48 of 48, `RESULT: all as SPEC.md says` |

Not run: the `.csproj` files with `dotnet build` (no .NET SDK on that computer), Linux, macOS, .NET 7 or earlier, and the
example against a real server (it was started only against an address where nobody answers).
