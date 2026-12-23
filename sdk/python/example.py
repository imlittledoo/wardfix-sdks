"""A complete, runnable program: sign in, keep access while it is valid, shut down cleanly.

    pip install -r requirements.txt
    python example.py

This expects the `wardfix_sdk.py` from your product's page in the dashboard,
which already knows your product. If your Wardfix server has moved, change the
DOMAIN line at the top of `wardfix_sdk.py` — that is the only edit the SDK needs.

The parts worth copying into your own program are, in order: catching each error
separately (the customer can act on "your subscription expired", not on "error 7"),
handing `on_invalid` to the client so a revoked license stops your program while it
runs, and using the client as a context manager so the session is closed on exit.
"""
from __future__ import annotations

import getpass
import os
import time

from wardfix_sdk import (
    AuthError,
    Client,
    IntegrityError,
    MaintenanceError,
    NetworkError,
    RateLimitedError,
    SDKError,
    UpdateError,
    UpdateRequiredError,
)

VERSION = "1.0.0"  # the version of YOUR program; compared with "Minimum version" in the dashboard


def on_invalid(reason: str) -> None:
    """Access ended while the program was running: banned, expired, blacklisted, offline.

    Called from the heartbeat thread, so end the process rather than raising:
    sys.exit() would only unwind that one thread and leave your program running.
    `reason` is the error code, e.g. USER_BANNED, SUBSCRIPTION_EXPIRED or NETWORK.
    """
    print(f"\nAccess withdrawn: {reason}", flush=True)
    os._exit(1)


def sign_in(client: Client):
    """Key-only is the simplest flow; offer username and password only if you use accounts."""
    key = input("License key (leave empty to use a username and password): ").strip()
    if key:
        return client.license(key)
    return client.login(input("Username: ").strip(), getpass.getpass("Password: "))


def describe(client: Client) -> None:
    user = client.user
    assert user is not None
    print(f"\nSigned in - access level {user.level}")
    if user.offline:
        print(f"  No connection. This works for another {client.offline_status().seconds_left // 86400} days.")
    now = client.server_time or int(time.time())  # signed server time beats the local clock
    for tier in user.tiers:
        if tier.expires_at is None:
            until = "lifetime"
        else:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(tier.expires_at))
            until = f"{when} ({max(0, (tier.expires_at - now) // 86400)} days left)"
        print(f"  {tier.name} (level {tier.level}): {until}{'' if tier.active else '  [expired]'}")


def show_notices(client: Client) -> None:
    """Security notices from you. They are plain text: never show them as HTML."""
    try:
        for notice in client.notices("en"):
            print(f"\n*** {notice.subject} ***\n{notice.body}")
            client.notice_shown(notice)
    except SDKError:
        pass  # they come again at the next start


def offer_update(client: Client) -> None:
    """Works without a sign-in too, so that a customer whose license ran out still gets a security fix."""
    try:
        update = client.check_update()
        if update is None:
            return
        print(f"\nVersion {update.version} is available{' and closes a security flaw' if update.security else ''}.")
        if not update.can_download or input("Download it now? (y/n) ").strip().lower() != "y":
            return
        # A program with a window calls this from a worker thread; it waits until the file is there.
        path = client.download_update(update)
        # The file is the one you signed. Starting it is up to your program: the SDK never does that.
        print("Downloaded and checked:", path)
    except UpdateError as exc:
        if exc.code != "NO_RELEASE_KEY":  # you have not set up signed releases yet
            print("The update was refused:", exc.message)
    except IntegrityError:
        print("The answer about updates did not come from the real Wardfix server.")
    except SDKError:
        pass  # no connection, or too many requests: try again another time


def main() -> int:
    client = None
    try:
        client = Client(version=VERSION, on_invalid=on_invalid)
        sign_in(client)
    except UpdateRequiredError as exc:
        # Your program is older than the minimum version set in the dashboard.
        print("Please update:", exc.download_url or exc.message)
        offer_update(client)
        return 2
    except MaintenanceError as exc:
        print(exc.message or "The service is under maintenance. Try again later.")
        return 2
    except RateLimitedError as exc:
        print(f"{exc.message} Try again in {exc.retry_after} seconds.")
        return 2
    except AuthError as exc:
        # Wrong key, expired, banned, wrong device, ... The text comes from the
        # dashboard, so you can reword it without shipping a new build.
        print(exc.message or exc.code)
        if exc.code == "SUBSCRIPTION_EXPIRED":
            show_notices(client)
            offer_update(client)
        return 1
    except IntegrityError:
        # The answer was not signed with the key of your product: a false server,
        # an intercepting proxy or an edited response. Never retry and never degrade
        # to "allow anyway" here; that would throw away the whole guarantee.
        print("The answer did not come from the real Wardfix server.")
        return 3
    except NetworkError as exc:
        if exc.offline == "clock_turned_back":
            print("The Wardfix server cannot be reached, and the date of this computer looks wrong.")
        else:
            print("The Wardfix server cannot be reached. Check your connection.")
        return 3
    except SDKError as exc:
        # Configuration problems, e.g. DOMAIN was never changed from its placeholder.
        print(exc)
        return 3

    describe(client)
    if not client.offline:
        show_notices(client)
        offer_update(client)

    # `with` logs out at the end, which frees the customer's session immediately
    # instead of leaving it to time out.
    with client:
        announcement = ""
        try:
            announcement = client.get_var("announcement")
        except (AuthError, NetworkError):
            pass  # no such variable, a higher level is needed, or there is no connection
        if announcement:
            print("\n" + announcement)

        # ---------------- your program starts here ----------------
        # The heartbeat re-checks the license every 60 seconds in the background
        # and calls on_invalid() if it is withdrawn, so just get on with your work.
        input("\nRunning. Press Enter to quit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
