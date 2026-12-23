"""The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.

One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import wardfix_sdk as sdk  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

h = bytes.fromhex


# --- vectors -----------------------------------------------------------------------------------------------

def v_base64url(text):
    try:
        return {"hex": sdk._b64u_decode(text).hex()}
    except ValueError:
        return {"error": "INVALID"}


def v_device_id(app_id, raw_fingerprint_hex):
    return {"hwid": sdk.compute_hwid(app_id, h(raw_fingerprint_hex)).hex()}


def v_version_order(a, b):
    return {"older": sdk.version_older(a, b)}


def v_file_name(name):
    return {"allowed": sdk.safe_file_name(name)}


def v_download_address(server_url, url):
    address, own = sdk.download_address(server_url, url)
    return {"address": address, "own": own}


def v_file(content_b64u, size, sha256):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "file")
        with open(path, "wb") as fh:
            fh.write(sdk._b64u_decode(content_b64u))
        return {"result": sdk._file_problem(path, {"size": size, "sha256": sha256}) or "ok"}


def v_handshake(owner_id, app_id, version, hwid, client_private, client_nonce, public_keys, answer_utf8):
    sess, data = sdk.finish_handshake(
        answer_utf8.encode(), public_keys=pinned(public_keys), owner_id=owner_id, app_id=app_id, version=version, hwid=h(hwid),
        private=X25519PrivateKey.from_private_bytes(h(client_private)), client_nonce=h(client_nonce))
    if sess is None:
        return {"ok": False, "code": data.get("code", "ERROR")}
    return {"ok": True, "k_c2s": sess["k_c2s"].hex(), "k_s2c": sess["k_s2c"].hex(), "session_id": sess["id"].hex(),
            "server_time": data["server_time"]}


def v_call_request(k_c2s, session_id, counter, plaintext_utf8):
    return {"frame": sdk.encode_request(h(k_c2s), h(session_id), counter, plaintext_utf8.encode()).hex()}


def v_call_answer(k_s2c, session_id, counter, public_key, frame):
    return {"plaintext_utf8": sdk.decode_response(h(frame), h(k_s2c), sdk._b64u_decode(public_key), h(session_id), counter).decode()}


def v_key_changes(app_id, built_in, changes):
    return {"key_id": sdk.key_id(sdk.follow_key_changes(app_id, sdk._b64u_decode(built_in), changes)[0])}


def v_release(built_in, answer, app_id, **own):
    key, _ = sdk.current_release_key(app_id, sdk._b64u_decode(built_in), [], answer["key_changes"])
    if answer["release"] is None:
        return {"result": "none"}
    return {"result": sdk.check_release(answer["release"], release_key=key, app_id=app_id, **own)[0]}


def v_offline_pass(answer, public_keys, app_id, hwid, now, latest_seen):
    reason, doc = sdk.open_pass(answer, public_keys=pinned(public_keys), app_id=app_id, hwid=hwid)
    level = 0
    if doc is not None:
        reason, level = sdk.judge_pass(doc, now, latest_seen)
    return {"reason": reason, "level": level}


def pinned(keys):
    return {kid: sdk._b64u_decode(key) for kid, key in keys.items()}


def vector(group, case):
    fn = globals().get("v_" + group)
    if fn is None:
        return {"error": "UNSUPPORTED"}
    try:
        return fn(**case)
    except sdk.UpdateError as exc:
        return {"error": exc.code}
    except sdk.SDKError as exc:
        return {"error": type(exc).__name__}


# --- the live part -----------------------------------------------------------------------------------------

class NoUpdate(sdk.SDKError):
    """`download`, `verify_file` or `report` without an update from `check_update`."""


class Driver:
    def __init__(self):
        self.client = None
        self.update = None
        self.notices = {}
        self.invalid = []

    def hello(self):
        return {"sdk": "python", "sdk_version": sdk.__version__, "language": platform.python_version(), "platform": sdk._detect_platform()}

    def vector(self, group, case):
        return vector(group, case)

    def start(self, config, version, state_dir, fingerprint_hex, platform="windows-x64", channel=None, clock_offset=0, timeout=5, heartbeat=0):
        self.close()
        self.clock(clock_offset)
        self.update, self.invalid = None, []
        self.client = sdk.Client(config, version=version, state_dir=state_dir, fingerprint=h(fingerprint_hex), platform=platform,
                                 channel=channel, timeout=timeout, heartbeat_interval=heartbeat, on_invalid=self.invalid.append,
                                 client_hash=None)
        return {"hwid": self.client.hwid}

    def clock(self, offset):
        sdk._now = lambda: int(time.time() + offset)
        return {}

    def _user(self, user):
        return {"username": user.username, "level": user.level, "offline": user.offline}

    def license(self, key):
        return self._user(self.client.license(key))

    def login(self, username, password):
        return self._user(self.client.login(username, password))

    def register(self, username, password, key=None):
        return self._user(self.client.register(username, password, key))

    def check(self):
        return self._user(self.client.check())

    def status(self):
        c, o = self.client, self.client.offline_status()
        return {"authenticated": c.authenticated, "offline": c.offline, "notices_waiting": c.notices_waiting, "latest": c.latest,
                "invalid": list(self.invalid), "state_ok": not c.state_error,
                "pass": {"usable": o.usable, "reason": o.reason, "seconds_left": o.seconds_left, "level": o.level}}

    def check_update(self, key=None):
        self.update = None
        self.update = u = self.client.check_update(key)
        return {"update": u and {"id": u.id, "version": u.version, "sequence": u.sequence, "security": u.security, "file_name": u.file_name,
                                 "size": u.size, "sha256": u.sha256, "download_refused": u.download_refused}}

    def download(self, folder=None):
        if self.update is None:
            raise NoUpdate
        return {"path": self.client.download_update(self.update, folder)}

    def verify_file(self, path):
        if self.update is None:
            raise NoUpdate
        self.client.verify_file(path, self.update)
        return {}

    def report(self, state, detail=""):
        if self.update is None:
            raise NoUpdate
        return {"delivered": self.client.report_update(self.update, state, detail)}

    def list_notices(self, language="en"):
        found = self.client.notices(language)
        self.notices = {n.id: n for n in found}
        return {"notices": [dict(vars(n)) for n in found]}

    def notice_shown(self, notice):
        self.client.notice_shown(self.notices[notice])
        return {}

    def forget(self):
        self.client.forget()
        return {}

    def logout(self):
        self.client.logout()
        return {}

    def close(self):
        if self.client is not None:
            self.client.close()
            self.client = None
        return {}


COMMANDS = ("hello", "vector", "start", "clock", "license", "login", "register", "check", "status", "check_update", "download", "verify_file",
            "report", "list_notices", "notice_shown", "forget", "logout", "close")


def answer(driver, line):
    request = json.loads(line)
    number, command = request.pop("id", None), request.pop("cmd", "")
    if command not in COMMANDS:
        return {"id": number, "ok": False, "error": {"name": "UnknownCommand"}}
    try:
        return {"id": number, "ok": True, "result": getattr(driver, command)(**request)}
    except sdk.SDKError as exc:
        error = {"name": type(exc).__name__}
        for field in ("code", "offline", "retry_after"):
            if getattr(exc, field, ""):
                error[field] = getattr(exc, field)
        return {"id": number, "ok": False, "error": error}
    except Exception as exc:  # noqa: BLE001 - the runner shall see that something else than an SDK error came out
        return {"id": number, "ok": False, "error": {"name": f"Unexpected {type(exc).__name__}"}}


def main():
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    driver = Driver()
    for line in sys.stdin:
        if line.strip():
            print(json.dumps(answer(driver, line)), flush=True)


if __name__ == "__main__":
    main()
