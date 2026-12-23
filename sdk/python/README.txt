Wardfix Python SDK
==================

Ready to run:

    pip install -r requirements.txt
    python example.py


WHAT IS IN THIS FOLDER

  wardfix_sdk.py    The SDK. One file, no secrets. The ID of your product and its
                    public keys are already filled in.
  example.py        A complete program with sign-in and real error handling.
                    Start from this one.
  requirements.txt  cryptography and requests. Nothing else.
  README.txt        This file.

PYTHON VERSIONS

Tested with Python 3.12 and 3.13 on Windows 11. The code uses only what Python 3.9
already had, but older versions, Linux and macOS have not been run yet. Test your
own program there before you ship it.


THE ONLY LINE YOU MAY NEED TO CHANGE

Open wardfix_sdk.py. The second block from the top is:

    DOMAIN = "license.example.com"

It is already set to the server you downloaded this from. If that server ever
moves to another domain, put the new one here and ship the file again. Nothing
else in the SDK needs editing, ever.

You can also point a build at a different server without editing the file, by
setting the WARDFIX_DOMAIN environment variable. Handy for testing against a
local server:

    WARDFIX_DOMAIN=localhost:8000 python example.py        (Windows: set WARDFIX_DOMAIN=...)

A bare host gets https:// automatically. Plain http:// is accepted only for
localhost, so a shipped build cannot be downgraded to an unencrypted connection.


SHIPPING IT

Copy wardfix_sdk.py next to your own program and include it in your build. It
contains only public values: the server address, the public IDs of your product
and its public keys. There is no secret in it. Nothing a customer finds in it lets
them create license keys or read the data of other customers.

Do not replace the APP block with values your program downloads at run time.
Your program recognises a false server by these public keys. If it got them from
the server it wants to check, it would have checked nothing.


THE WHOLE INTEGRATION

    from wardfix_sdk import Client, AuthError

    client = Client(version="1.0.0")      # "1.0.0" is YOUR program's version
    try:
        user = client.license(input("License key: "))
    except AuthError as error:
        raise SystemExit(error.message)   # the wording comes from your dashboard

    print("Signed in. Access level:", user.level)

From here:

    user.level                    highest level among the customer's active tiers
    user.has_level(2)             the same check the server makes for level 2
    user.tier("Pro")             one tier: .level, .expires_at, .active
    client.get_var("motd")        a product variable from the dashboard
    client.get_payload("core")    a protected file, in memory
    client.call("quote", symbol="ACME")   a call to your own server, through Wardfix
    client.server_time            time of the server; do not trust the local clock

A background thread re-checks the license about every 60 seconds. When access is
withdrawn mid-run it calls your on_invalid(reason); the default ends the process.

    client = Client(version="1.0.0", on_invalid=my_handler)


WORKING WITHOUT A CONNECTION

If you allow offline use in the dashboard, nothing changes in your program. When
the server cannot be reached, license() and login() succeed for as long as the
signed pass on this computer lasts.

    user.offline                  True: this answer came from the pass
    status = client.offline_status()
    status.usable, status.seconds_left    how long it would still work
    status.reason                 "valid", "no_pass", "expired",
                                  "clock_turned_back", ...

The pass works on this device only, and turning the clock back does not make it
longer. Without a connection nobody can check a password or a key: whoever sits at
a computer with a valid pass can use your program. A ban reaches the program at
the next contact.

The SDK keeps the pass and a few numbers in one small file in the profile of the
person at the computer:

    Windows   %LOCALAPPDATA%\Wardfix
    macOS     ~/Library/Application Support/Wardfix
    Linux     ~/.local/state/wardfix

Your program also runs if this file cannot be written; client.state_error then
says why. When somebody signs out of a shared computer, call client.forget().


UPDATES

This works before anybody signs in, and after a license ran out. Customers without
a running license still get security fixes, if you allow it in the dashboard.

    from wardfix_sdk import UpdateError

    try:
        update = client.check_update()
        if update and update.can_download:
            path = client.download_update(update)
            client.verify_file(path, update)     # right before you start it
    except UpdateError as error:
        print(error.message)      # not "no update": show it

The file is checked against your release key, which only you have. If anything is
wrong it is deleted and you get an error. The SDK never installs, starts or
unpacks anything; that is up to your program. download_update() waits until the
file is there, so call it from a worker thread. The next version reports by itself
that it was installed. If your installer fails:

    client.report_update(update, "failed", "exit code 5")

Your settings need "release_public_key" for this. If it is empty, check_update()
says NO_RELEASE_KEY. Create your release key first (dashboard, page Releases), then
download the SDK again: the new file has the key filled in.


SECURITY NOTICES

    for notice in client.notices("en"):          # or "fr"
        show(notice.subject, notice.body)        # plain text, never as HTML
        client.notice_shown(notice)

client.notices_waiting says after each check how many there are.


COMPANY NETWORKS

The SDK uses the proxy and the certificates of the system. If a network needs more:

    Client(version="1.0.0", proxy="http://proxy.example:8080", ca_file="company.pem")


ERRORS WORTH TELLING APART

    AuthError           the server refused: .code and .message. Show .message.
      RateLimitedError    too many attempts; .retry_after seconds
      UpdateRequiredError your build is below the minimum; .download_url
      MaintenanceError    you set the product to maintenance
    IntegrityError      the answer was not signed by your pinned key. A fake
                        server or an intercepting proxy. Never retry, never
                        let the customer in after it.
    SessionExpiredError the session ended; the SDK re-authenticates once by
                        itself, so you normally never see this.
    NetworkError        the server could not be reached, and the offline pass did not
                        help; .offline says why.
    UpdateError         an update was refused or not fetched: .code and .message
    SDKError            base class, and configuration mistakes such as a DOMAIN
                        that was never changed.


IF YOU ONLY HAVE sdk-config.json

The dashboard also offers the configuration on its own. Then:

    from wardfix_sdk import Client
    client = Client.from_file("sdk-config.json", version="1.0.0")

The filled-in wardfix_sdk.py is simpler and is what we recommend shipping.


ANOTHER LANGUAGE?

The wire protocol is specified byte for byte at /docs/protocol on your Wardfix
server, with test vectors at /docs/test-vectors.json to check your implementation
against. It uses only standard primitives: X25519, HKDF-SHA256,
ChaCha20-Poly1305, Ed25519 and SHA-256.


Full documentation: /docs/sdk on your Wardfix server.
