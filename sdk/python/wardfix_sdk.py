"""Wardfix client SDK for Python — protocol ``wardfix/v1``. Written for 3.9 and later; README.txt says what was run.

One file, two dependencies (``cryptography``, ``requests``). Drop it next to your
program and ship it: it contains no secrets.

Getting started
---------------
Download this file from your product's page in the dashboard. The download is
already filled in for that product, so the whole integration is::

    from wardfix_sdk import Client, AuthError

    client = Client(version="1.0.0")              # reads DOMAIN and APP below
    try:
        user = client.license(input("License key: "))
    except AuthError as error:
        raise SystemExit(error.message)
    print("Signed in. Access level:", user.level)

**If your Wardfix server moves to another domain, change the DOMAIN line below.
That is the only line you ever need to touch.** You can also override it without
editing the file by setting the ``WARDFIX_DOMAIN`` environment variable, which is
handy for pointing a debug build at a test server.

Already have ``sdk-config.json`` instead of a filled-in download?
``Client(load_config("sdk-config.json"))`` or ``Client.from_file("sdk-config.json")``.

What you get
------------
``register`` / ``login`` / ``license`` / ``redeem`` to authenticate, ``check`` to
re-validate, ``get_var`` and ``get_user_var`` / ``set_user_var`` for configuration,
``get_payload`` for protected files, encrypted on the way, ``call`` for signed proxy
calls to your own API, plus ``log``, ``selfban`` and ``logout``. A background
heartbeat calls ``check`` every 60 seconds and invokes ``on_invalid`` the moment
access is withdrawn.

``check_update`` / ``download_update`` / ``report_update`` for signed updates and
``notices`` / ``notice_shown`` for security notices. These also work before anybody
signs in and after a license ran out. ``download_update`` returns the path of a file
that was checked completely; it never installs, runs or unpacks anything.

If your product allows offline use, ``license`` and ``login`` keep working without a
connection for as long as the signed pass on this computer lasts. ``user.offline``,
``client.offline`` and ``client.offline_status()`` say so.

Security model
--------------
Every server response is signed with your product's Ed25519 key, which this
file pins in ``APP``; RPC traffic is additionally encrypted with keys from an
X25519 handshake and carries strictly increasing counters. A fake server, a
TLS-intercepting proxy, an edited response or a replayed one raises
``IntegrityError`` and is never reported as success. Pinning is the reason the
public keys live in this file: do not replace them with values fetched at
runtime, or you give that guarantee away.

Updates are signed with your release key, which only you hold. Its public half is
pinned in ``APP`` too, so not even the Wardfix server can offer your customers a
changed update. It could hide an update, though, and protected files are not signed
with that key: code that you load from one is only as safe as the server. Compare
``release_public_key`` below with the line your signing tool printed. What is stored on
disk, and what somebody with full control of the computer can still do, is written
down in ``sdk/SPEC.md``.

Client-side hardening (obfuscation, anti-debugging) is your job. The server's
guarantee is narrower and more useful: a changed program still only receives what
its customer may receive, so keep valuable logic behind protected files and proxy
endpoints rather than behind an ``if user.level >= 2`` in your own code.
"""
from __future__ import annotations

# ======================================================================================
#  THE ONE LINE YOU MAY NEED TO CHANGE.
#  The address of your Wardfix server: "license.example.com", or "localhost:8000"
#  while testing. A bare host gets https:// (http:// only for localhost). Overridden
#  at run time by the WARDFIX_DOMAIN environment variable, if it is set.
DOMAIN = "license.example.com"

#  Your product: owner_id, app_id, protocol and the pinned Ed25519 public keys.
#  The dashboard fills this in when you download the file. Public values only --
#  nothing here is a secret, and nothing here needs editing.
APP: dict = {}
# ======================================================================================

import atexit
import base64
import errno
import hashlib
import http.client
import http.cookiejar
import json
import logging
import os
import platform
import random
import re
import shutil
import ssl
import struct
# Used only for the macOS ioreg fingerprint.
import subprocess  # nosec B404
import sys
import sysconfig
import tempfile
import threading
import time
import types
import uuid
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__version__ = "1.2.0"
PROTO = "wardfix/v1"
log = logging.getLogger("wardfix")

__all__ = [
    "Client", "SDKError", "AuthError", "IntegrityError", "SessionExpiredError", "RateLimitedError",
    "UpdateRequiredError", "MaintenanceError", "NetworkError", "UserInfo", "TierInfo", "AppInfo",
    "ProxyResponse", "load_config", "integrity_signals", "compute_hwid",
    "UpdateError", "Update", "Notice", "OfflineStatus", "SupportInfo",
]


def _now() -> int:
    """The computer's clock. Everything that depends on the date asks here, so tests can move it."""
    return int(time.time())


# --- exceptions ----------------------------------------------------------------------

class SDKError(Exception):
    """Base class for every SDK error."""


class AuthError(SDKError):
    """The server refused the request. `code` is one of the documented error codes."""

    def __init__(self, code: str, message: str = "", data: Optional[dict] = None):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message
        self.data = data or {}


class IntegrityError(SDKError):
    """A response failed verification (forged, modified, replayed or out of order). The session is destroyed."""


class SessionExpiredError(SDKError):
    """The session expired or was revoked (HTTP 401/409). Call init() and authenticate again."""


class RateLimitedError(AuthError):
    def __init__(self, message: str = "", retry_after: int = 0, code: str = "RATE_LIMITED"):
        super().__init__(code, message, {"retry_after": retry_after})
        self.retry_after = retry_after


class UpdateRequiredError(AuthError):
    """This version is no longer let in. `download_url` is what the server says: it is not signed by the company."""

    def __init__(self, message: str = "", download_url: str = ""):
        super().__init__("UPDATE_REQUIRED", message, {"download_url": download_url})
        self.download_url = download_url


class MaintenanceError(AuthError):
    def __init__(self, message: str = ""):
        super().__init__("MAINTENANCE", message)


class NetworkError(SDKError):
    """The server could not be reached or answered with an unexpected HTTP status.

    When a sign-in or `check` fails with this, `offline` says why the offline pass did not help: "no_pass", "expired",
    "clock_turned_back" or another reason of `Client.offline_status()`. It is empty for every other call.
    """

    offline = ""


_UPDATE_MESSAGES = {
    "NO_RELEASE_KEY": "This program was built without a release key, so it cannot check updates.",
    "BAD_KEY_CHANGE": "A change of the release key is not genuine.",
    "BAD_RELEASE": "The description of the update is damaged.",
    "WRONG_KEY": "The update is not signed with the current release key.",
    "BAD_SIGNATURE": "The signature of the update is not genuine.",
    "WRONG_PRODUCT": "The update belongs to another product.",
    "WRONG_PLATFORM": "The update is for another system.",
    "WRONG_CHANNEL": "The update is from a channel this program does not follow.",
    "WRONG_VERSION": "The update is not the version it claims to be.",
    "BAD_FILE_NAME": "The file name of the update is not allowed.",
    "EXPIRED_MANIFEST": "The signature of the update has run out. Check the date of this computer, or ask the maker of this program.",
    "OLDER_VERSION": "The update is older than what is installed.",
    "LOGIN_REQUIRED": "Sign in to download this update.",
    "LICENSE_EXPIRED": "This update needs a running license.",
    "BAD_LINK": "The download address is not allowed.",
    "LINK_EXPIRED": "The download is not available any more. Check for updates again.",
    "DOWNLOAD_BUSY": "Another copy of this program is downloading at the moment.",
    "DOWNLOAD_TOO_SLOW": "The download was too slow and was stopped.",
    "WRONG_SIZE": "The downloaded file has the wrong size. It was deleted.",
    "WRONG_HASH": "The downloaded file is not the signed one. It was deleted.",
    "DISK_FULL": "There is not enough free space for the update.",
    "CANNOT_WRITE": "The update could not be saved.",
}


class UpdateError(SDKError):
    """An update was refused or could not be fetched. `code` is one of the names in `sdk/SPEC.md`.

    Never treat this as "no update": somebody may be holding a fix back.
    """

    def __init__(self, code: str):
        self.code = code
        self.message = _UPDATE_MESSAGES.get(code, code)
        super().__init__(f"{code}: {self.message}")


# --- data classes ----------------------------------------------------------------------

@dataclass
class TierInfo:
    name: str
    level: int
    expires_at: Optional[int]
    active: bool


@dataclass
class UserInfo:
    username: str
    level: int
    tiers: List[TierInfo]
    created_at: Optional[int]
    last_login: Optional[int]
    offline: bool = False  # True: read from the offline pass, because the server could not be reached

    def tier(self, name: str) -> Optional[TierInfo]:
        """The user's tier with this name, or None. Only active tiers count as access."""
        return next((t for t in self.tiers if t.name == name), None)

    def has_level(self, level: int) -> bool:
        """True when the user's effective level reaches `level`. Mirrors the server's check."""
        return self.level >= level

    @classmethod
    def from_dict(cls, d: dict) -> "UserInfo":
        return cls(
            username=str(d.get("username", "")),
            level=int(d.get("level", 0)),
            tiers=[TierInfo(str(t.get("name", "")), int(t.get("level", 0)), t.get("expires_at"), bool(t.get("active")))
                   for t in d.get("tiers", [])],
            created_at=d.get("created_at"),
            last_login=d.get("last_login"),
        )


@dataclass
class AppInfo:
    """What the server says about your product, returned by `init()`.

    `status` is "active", "maintenance" or "disabled"; `message` is your
    note to show the customer. `latest_version` and `min_version` come from the
    dashboard: the handshake already refused the client if it is below
    `min_version`, so use `latest_version` only to suggest an optional update.
    """

    name: str
    status: str
    latest_version: str
    min_version: str
    download_url: str
    message: str


@dataclass
class ProxyResponse:
    status: int
    content_type: str
    body: bytes = field(repr=False)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class OfflineStatus:
    """How long this program could go on without a connection, starting now."""

    usable: bool
    reason: str            # "valid", "no_pass", "expired", "clock_turned_back", ...
    until: Optional[int]   # Unix time at which the pass ends
    seconds_left: int
    level: int             # access level the pass gives right now


@dataclass
class SupportInfo:
    ends_at: Optional[int]  # None: the company set no date
    ended: bool


@dataclass
class Notice:
    """A message from the company about a security flaw. `subject` and `body` are plain text: never show them as HTML."""

    id: str
    created_at: int
    severity: str
    exploited: bool
    subject: str
    body: str
    versions: List[str]
    fixed_in: str
    release_id: str


@dataclass
class Update:
    """A newer version whose signature was checked. `notes` and `published_at` are not covered by that signature."""

    id: str
    version: str
    sequence: int
    channel: str
    security: bool
    file_name: str
    size: int
    sha256: str
    expires_at: int
    notes: str
    published_at: Optional[int]
    download_refused: str = ""   # "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED"
    _offer: dict = field(default_factory=dict, repr=False, compare=False)  # holds the download link, which is private

    @property
    def can_download(self) -> bool:
        return not self.download_refused


# --- protocol primitives (must match docs/test-vectors.json) -------------------------------

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    if not all(c.isalnum() or c in "-_" for c in text) or not text.isascii():
        raise ValueError("invalid base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64u(data) != text:  # reject non-canonical encodings (malleable trailing bits)
        raise ValueError("non-canonical base64url")
    return data


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _sha256(*parts: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    for p in parts:
        h.update(p)
    return h.finalize()


def transcript_hash(owner_id: str, app_id: str, version: str, hwid: bytes, client_pub: bytes, client_nonce: bytes,
                    server_pub: bytes, server_nonce: bytes, session_id: bytes) -> bytes:
    return _sha256(*[_lp(x) for x in (
        (PROTO + "/init").encode(), owner_id.encode(), app_id.encode(), version.encode(), hwid, client_pub,
        client_nonce, server_pub, server_nonce, session_id)])


def derive_keys(shared: bytes, client_nonce: bytes, server_nonce: bytes, th: bytes):
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=client_nonce + server_nonce,
               info=(PROTO + "/keys").encode() + th).derive(shared)
    return okm[:32], okm[32:]


def compute_hwid(app_id: str, raw_fingerprint: bytes) -> bytes:
    return _sha256(_lp((PROTO + "/hwid").encode()), _lp(app_id.encode()), _lp(raw_fingerprint))


def _nonce(counter: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", counter)


def encode_request(k_c2s: bytes, session_id: bytes, counter: int, plaintext: bytes) -> bytes:
    c = struct.pack(">Q", counter)
    return b"\x01" + session_id + c + ChaCha20Poly1305(k_c2s).encrypt(_nonce(counter), plaintext, b"\x01" + session_id + c)


def decode_response(frame: bytes, k_s2c: bytes, public_key: bytes, session_id: bytes, counter: int) -> bytes:
    """Verify counter and signature, then decrypt. Raises IntegrityError on any failure."""
    if len(frame) < 1 + 8 + 16 + 64 or frame[0] != 0x01:
        raise IntegrityError("malformed response frame")
    c = frame[1:9]
    if struct.unpack(">Q", c)[0] != counter:
        raise IntegrityError("response counter mismatch")
    ct, sig = frame[9:-64], frame[-64:]
    signed = _lp((PROTO + "/rpc-resp").encode()) + session_id + c + ct
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, signed)
    except (InvalidSignature, ValueError):
        raise IntegrityError("invalid response signature") from None
    try:
        return ChaCha20Poly1305(k_s2c).decrypt(_nonce(counter), ct, b"\x02" + session_id + c)
    except InvalidTag:
        raise IntegrityError("response decryption failed") from None


# --- signed documents (rules and order of checks: sdk/SPEC.md, vectors: sdk/conformance/vectors.json) -----------

_ID = re.compile(r"[a-z2-7]{26}")
_VERSION = re.compile(r"[0-9A-Za-z.+\-]{1,32}")
_PLATFORM = re.compile(r"[0-9A-Za-z._\-]{1,32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHANNELS = ("stable", "beta")
_MAX_SIGNED = 4096            # bytes of a manifest or a key change
_MAX_PASS = 65536
_MAX_KEY_CHANGES = 100
_MAX_SEQUENCE = 2_000_000_000
_MAX_SIZE = 2 ** 53 - 1
_MAX_TIME = 2 ** 40
CLOCK_TOLERANCE = 300         # seconds the clock may be behind without counting as turned back


def signed_message(kind: str, body: bytes) -> bytes:
    """The bytes an Ed25519 key signs outside a session: a purpose label, then the exact document."""
    return _lp(f"{PROTO}/{kind}".encode()) + _lp(body)


def _verified(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def key_id(public_key: bytes) -> str:
    return _b64u(_sha256(public_key))[:16]


def _signed_pair(body: Any, signature: Any, limit: int) -> Tuple[bytes, bytes]:
    raw, sig = _b64u_decode(body), _b64u_decode(signature)
    if not 1 <= len(raw) <= limit or len(sig) != 64:
        raise ValueError("wrong length")
    return raw, sig


def _json_object(raw: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except RecursionError:
        raise ValueError("too deep") from None
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def _is_int(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _is_text(value: Any, pattern: "re.Pattern[str]") -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


# Characters that are not allowed in a file name on some system, or that hide what the name really is.
_BAD_IN_NAME = re.compile("[/\\\\:*?\"<>|\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
_DEVICE_NAME = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.IGNORECASE)


def safe_file_name(name: Any) -> bool:
    """A plain name: no folder, no drive, no invisible or reversing character, nothing Windows reserves."""
    if not isinstance(name, str) or not name or _BAD_IN_NAME.search(name):
        return False
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:  # half of a surrogate pair
        return False
    return size <= 255 and name[0] not in " ." and name[-1] not in " ." and not _DEVICE_NAME.fullmatch(name)


def _version_numbers(version: str) -> List[int]:
    """The numbers before the first "-" or "+". A part that does not start with a digit counts as 0."""
    numbers = []
    for part in re.split(r"[-+]", version, maxsplit=1)[0].split("."):
        digits = re.match(r"[0-9]*", part)
        numbers.append(int(digits.group() or 0) if digits else 0)
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return numbers


def version_older(a: str, b: str) -> bool:
    return _version_numbers(a) < _version_numbers(b)


def _newer_version(a: str, b: str) -> str:
    """The newer of two versions; '' stands for none."""
    if not a or not b:
        return a or b
    return b if version_older(a, b) else a


def _mark_installed(d: dict, sequence: int, version: str) -> None:
    """Neither the number nor the version installed ever goes down."""
    d["installed_sequence"] = max(sequence, d.get("installed_sequence", 0))
    if _is_text(version, _VERSION):
        d["installed_version"] = _newer_version(d.get("installed_version", ""), version)


_MANIFEST_RULES: Dict[str, Callable[[Any], bool]] = {
    "type": lambda v: v == "wardfix/release/v1",
    "app_id": lambda v: isinstance(v, str),
    "key_id": lambda v: isinstance(v, str),
    "version": lambda v: _is_text(v, _VERSION),
    "sequence": lambda v: _is_int(v, 1, _MAX_SEQUENCE),
    "channel": lambda v: isinstance(v, str) and v in _CHANNELS,
    "platform": lambda v: isinstance(v, str),
    "file_name": lambda v: isinstance(v, str),
    "size": lambda v: _is_int(v, 1, _MAX_SIZE),
    "sha256": lambda v: _is_text(v, _SHA256),
    "security": lambda v: type(v) is bool,
    "created_at": lambda v: _is_int(v, 1, _MAX_TIME),
    "expires_at": lambda v: _is_int(v, 1, _MAX_TIME),
}


def follow_key_changes(app_id: str, built_in: bytes, changes: Any) -> Tuple[bytes, List[dict]]:
    """(the release key that counts now, the statements that lead to it), starting from the key built into the program.

    Only the last key counts: a key is often changed because somebody else may have the old one.
    """
    if not isinstance(changes, list) or len(changes) > _MAX_KEY_CHANGES:
        raise UpdateError("BAD_KEY_CHANGE")
    current, seen, used = built_in, {built_in}, []
    for change in changes:
        try:
            raw, signature = _signed_pair(change["statement"], change["signature"], _MAX_SIGNED)
            data = _json_object(raw)
            if data.get("old_key_id") != key_id(current):
                continue  # a change from before this program was built, or of a key it never had
            new = _b64u_decode(data["new_public_key"])
            genuine = (_verified(current, signature, signed_message("release-key", raw))
                       and data["type"] == "wardfix/release-key/v1" and data["app_id"] == app_id
                       and len(new) == 32 and data["new_key_id"] == key_id(new) and new not in seen)
        except (KeyError, TypeError, ValueError):
            genuine = False
        if not genuine:
            raise UpdateError("BAD_KEY_CHANGE")
        current = new
        seen.add(new)
        used.append({"statement": change["statement"], "signature": change["signature"]})
    return current, used


def check_release(offer: Any, *, release_key: bytes, app_id: str, platform: str, channel: str, version: str,
                  highest_installed: int, now: int, installed_version: str = "") -> Tuple[str, dict]:
    """("update" or "current", manifest) for the `release` part of an answer; UpdateError for everything else."""
    if not isinstance(offer, dict):
        raise UpdateError("BAD_RELEASE")
    try:
        raw, signature = _signed_pair(offer.get("manifest"), offer.get("signature"), _MAX_SIGNED)
    except ValueError:
        raise UpdateError("BAD_RELEASE") from None
    if offer.get("key_id") != key_id(release_key):
        raise UpdateError("WRONG_KEY")
    if not _verified(release_key, signature, signed_message("release", raw)):
        raise UpdateError("BAD_SIGNATURE")
    try:
        manifest = _json_object(raw)
        sound = all(name in manifest and rule(manifest[name]) for name, rule in _MANIFEST_RULES.items())
    except ValueError:
        sound = False
    if not sound:
        raise UpdateError("BAD_RELEASE")
    for wrong, code in (
        (manifest["key_id"] != key_id(release_key), "WRONG_KEY"),
        (manifest["app_id"] != app_id, "WRONG_PRODUCT"),
        (manifest["platform"] not in (platform, "any"), "WRONG_PLATFORM"),
        (manifest["channel"] == "beta" and channel != "beta", "WRONG_CHANNEL"),
        (manifest["version"] != offer.get("version"), "WRONG_VERSION"),
        (not safe_file_name(manifest["file_name"]), "BAD_FILE_NAME"),
        # Also when this version is installed already: an old answer may be hiding a newer release.
        (manifest["expires_at"] <= now, "EXPIRED_MANIFEST"),
    ):
        if wrong:
            raise UpdateError(code)
    if manifest["version"] == version:
        return "current", manifest
    # The version decides, against this program and against the newest version this computer ever installed (an old
    # program put back must not be led to an old release). The signed number decides only between equally old versions:
    # otherwise one release with a number far too high, which a server in the wrong hands can have signed, would make
    # every later release "older" for good. Without an installed number there is nothing to compare with: an equally old
    # version (1.2.0-rc1 or an older build of 1.2.0 for a program 1.2.0) may be older, so it is not an update.
    floor = installed_version if installed_version and version_older(version, installed_version) else version
    if version_older(manifest["version"], floor) or (
            not version_older(floor, manifest["version"]) and (highest_installed < 1 or manifest["sequence"] < highest_installed)):
        raise UpdateError("OLDER_VERSION")
    return "update", manifest


def current_release_key(app_id: str, built_in: bytes, known: List[dict], received: Any) -> Tuple[bytes, List[dict]]:
    """(the key that counts now, the statements to keep). `known` were kept earlier and go first: once a program followed a
    change, no answer can lead it back to the old key."""
    if not built_in:
        raise UpdateError("NO_RELEASE_KEY")
    try:
        current, _ = follow_key_changes(app_id, built_in, known)
    except UpdateError:
        current, known = built_in, []  # the file on the disk was damaged; the server sends the statements again
    current, new = follow_key_changes(app_id, current, received)
    return current, (known + new)[-_MAX_KEY_CHANGES:]


def download_address(server_url: str, url: Any) -> Tuple[str, bool]:
    """(full address, is it on the license server) for the `url` of a download. UpdateError when it is not allowed."""
    if isinstance(url, str) and re.fullmatch(r"/api/v1/download/[A-Za-z0-9._\-]{1,300}", url):
        return server_url + url, True
    return _external_address(server_url, url), False


def _external_address(server_url: str, url: Any) -> str:
    """https:// anywhere. http:// only on this computer, and only while the license server is on this computer too."""
    try:
        if not isinstance(url, str) or len(url) > 4096 or not re.fullmatch(r"[!-~]+", url) or "\\" in url:
            raise ValueError
        parts, server = urlsplit(url), urlsplit(server_url)
        local = parts.scheme == "http" == server.scheme and _is_local(parts.hostname) and _is_local(server.hostname)
        if not (parts.scheme == "https" or local) or not parts.hostname or "@" in parts.netloc or parts.port == 0:
            raise ValueError
    except ValueError:
        raise UpdateError("BAD_LINK") from None
    return url


def open_pass(answer: Any, *, public_keys: Dict[str, bytes], app_id: str, hwid: str) -> Tuple[str, Optional[dict]]:
    """("valid", document) for a genuine offline pass of this product and device, otherwise (reason, None). No dates yet."""
    if not isinstance(answer, dict):
        return "no_pass", None
    try:
        raw, signature = _signed_pair(answer.get("pass"), answer.get("sig"), _MAX_PASS)
    except ValueError:
        return "malformed", None
    kid = answer.get("kid")
    if not isinstance(kid, str) or kid not in public_keys:
        return "unknown_key", None
    if not _verified(public_keys[kid], signature, signed_message("offline", raw)):
        return "bad_signature", None
    try:
        doc = _json_object(raw)
        sound = (doc["type"] == "wardfix/offline/v1" and isinstance(doc["app_id"], str) and isinstance(doc["hwid"], str)
                 and isinstance(doc["user"], str) and isinstance(doc["tiers"], list)
                 and _is_int(doc["issued_at"], 1, _MAX_TIME) and _is_int(doc["valid_until"], 1, _MAX_TIME)
                 and all(isinstance(t["name"], str) and _is_int(t["level"], -2 ** 31, 2 ** 31 - 1)
                         and (t["expires_at"] is None or _is_int(t["expires_at"], 0, _MAX_TIME)) for t in doc["tiers"]))
    except (KeyError, TypeError, ValueError):
        sound = False
    if not sound:
        return "malformed", None
    if doc["app_id"] != app_id:
        return "wrong_product", None
    if doc["hwid"] != hwid:
        return "wrong_device", None
    return "valid", doc


def judge_pass(doc: dict, now: int, latest_seen: Optional[int]) -> Tuple[str, int]:
    """(reason, access level) of an opened pass at this moment. Below "valid" the level is 0."""
    if now < max(doc["issued_at"], latest_seen or 0) - CLOCK_TOLERANCE:
        return "clock_turned_back", 0
    if now >= doc["valid_until"]:
        return "expired", 0
    return "valid", max((t["level"] for t in doc["tiers"] if t["expires_at"] is None or t["expires_at"] > now), default=0)


# --- what is kept on disk ----------------------------------------------------------------------------

STATE_FORMAT = "wardfix/state/v1"
_MAX_STATE = 1024 * 1024


def _default_state_folder() -> Optional[str]:
    """The usual place of each system for data that belongs to one user on one computer; None when there is none."""
    override = os.environ.get("WARDFIX_STATE_DIR", "").strip()
    if override:
        return override
    home = os.path.expanduser("~")
    home = home if os.path.isabs(home) else ""
    system = platform.system()
    if system == "Windows":
        base = os.environ.get("LOCALAPPDATA", "") or (os.path.join(home, "AppData", "Local") if home else "")
        return os.path.join(base, "Wardfix") if os.path.isabs(base) else None
    if system == "Darwin":
        return os.path.join(home, "Library", "Application Support", "Wardfix") if home else None
    base = os.environ.get("XDG_STATE_HOME", "")
    if not os.path.isabs(base):
        base = os.path.join(home, ".local", "state") if home else ""
    return os.path.join(base, "wardfix") if base else None


def _patiently(action: Callable[[], Any]) -> Any:
    """On Windows a virus scanner or a second copy can hold a file for a moment."""
    for pause in (0.02, 0.05, 0.1, 0.2, 0.4, 0):
        try:
            return action()
        except PermissionError:
            if not pause:
                raise
            time.sleep(pause)
    return None  # pragma: no cover - the last round returns or raises


class _FileLock:
    """A lock between processes that the system gives back when the process dies. `held` is False after `wait` seconds."""

    def __init__(self, path: str, wait: float):
        self._path, self._wait, self._fh, self.held = path, wait, None, False

    def _try(self) -> None:
        if os.name == "nt":
            import msvcrt
            self._fh.seek(0)
            msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def __enter__(self) -> "_FileLock":
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError:
            return self
        self._fh = os.fdopen(fd, "r+b")
        give_up = time.monotonic() + self._wait
        while True:
            try:
                self._try()
                self.held = True
                return self
            except OSError:
                if time.monotonic() >= give_up:
                    return self
                time.sleep(0.05)

    def __exit__(self, *_exc: Any) -> None:
        if self._fh is not None:
            if self.held and os.name == "nt":
                import msvcrt
                try:
                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            self._fh.close()  # gives a flock back as well


def _strings(value: Any, names: Tuple[str, ...], limit: int) -> Optional[dict]:
    if isinstance(value, dict) and all(isinstance(value.get(n), str) and len(value[n]) <= limit for n in names):
        return {n: value[n] for n in names}
    return None


class _State:
    """One small JSON file per product, user and computer. A problem with the disk never stops the program: then the
    values live in memory until it ends, and `error` says why."""

    def __init__(self, folder: Optional[str], app_id: str, hwid: str):
        self.folder = os.path.join(folder, app_id) if folder and re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", app_id) else None
        self.error = ""
        self._app_id, self._hwid = app_id, hwid
        self._mutex = threading.Lock()
        self.data: dict = self._read() or {}

    @property
    def path(self) -> str:
        return os.path.join(self.folder or "", "state.json")

    def _clean(self, raw: Any) -> dict:
        """Only what has the right shape. The file belongs to the user, so it can contain anything."""
        if not isinstance(raw, dict) or raw.get("format") != STATE_FORMAT or raw.get("app_id") != self._app_id:
            return {}
        out: dict = {}
        changes = raw.get("key_changes")
        if isinstance(changes, list) and len(changes) <= _MAX_KEY_CHANGES:
            kept = [_strings(c, ("statement", "signature"), 6000) for c in changes]
            if kept and all(kept):
                out["key_changes"] = kept
        if raw.get("hwid") != self._hwid:
            return out  # copied from another computer: only what proves itself is of use here
        for name, fields, limit in (("installation", ("id", "token"), 120), ("offline_pass", ("pass", "sig", "kid"), 100_000),
                                    ("report", ("release_id", "state", "detail"), 200)):
            value = _strings(raw.get(name), fields, limit)
            if value:
                out[name] = value
        update = raw.get("update")
        if isinstance(update, dict) and _is_int(update.get("sequence"), 1, _MAX_SEQUENCE):
            value = _strings(update, ("release_id", "version"), 64)
            if value:
                out["update"] = dict(value, sequence=update["sequence"])
        if _is_int(raw.get("latest_seen"), 1, _MAX_TIME):
            out["latest_seen"] = raw["latest_seen"]
        if _is_int(raw.get("installed_sequence"), 1, _MAX_SEQUENCE):
            out["installed_sequence"] = raw["installed_sequence"]
        if _is_text(raw.get("installed_version"), _VERSION):
            out["installed_version"] = raw["installed_version"]
        return out

    def _read(self) -> Optional[dict]:
        if self.folder is None:
            return None

        def load() -> bytes:
            with open(self.path, "rb") as fh:
                return fh.read(_MAX_STATE + 1)
        try:
            raw = _patiently(load)
            return self._clean(_json_object(raw)) if len(raw) <= _MAX_STATE else None
        except FileNotFoundError:
            return None
        except OSError as exc:
            self.error = type(exc).__name__
            return None
        except ValueError:
            return None  # damaged: start again

    def _write(self, data: dict) -> None:
        """Complete or not at all: a new file under another name, flushed to the disk, then put in place."""
        text = json.dumps({"format": STATE_FORMAT, "app_id": self._app_id, "hwid": self._hwid, **data}, indent=1)
        part = f"{self.path}.{os.getpid()}-{os.urandom(4).hex()}.tmp"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(text.encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            _patiently(lambda: os.replace(part, self.path))
        except BaseException:
            _delete(part)
            raise

    def change(self, edit: Callable[[dict], None]) -> None:
        """Read again, edit, write: a second copy of the program may have written in the meantime."""
        with self._mutex:
            memory = self.data
            if self.folder is None:
                self.data = dict(memory)
                edit(self.data)
                return
            try:
                os.makedirs(self.folder, mode=0o700, exist_ok=True)
                with _FileLock(os.path.join(self.folder, "state.lock"), 2):
                    disk = self._read()
                    data = dict(memory if disk is None else disk)
                    highest = max(memory.get("installed_sequence", 0), data.get("installed_sequence", 0))
                    if highest:
                        data["installed_sequence"] = highest  # never goes down
                    newest = _newer_version(memory.get("installed_version", ""), data.get("installed_version", ""))
                    if newest:
                        data["installed_version"] = newest    # neither does this
                    edit(data)
                    if data != disk:
                        self._write(data)
                self.error = ""
            except OSError as exc:
                self.error = type(exc).__name__
                data = dict(memory)
                edit(data)
            self.data = data


def _delete(path: str) -> None:
    try:
        _patiently(lambda: os.unlink(path))
    except OSError:
        pass


# --- hardware fingerprint ----------------------------------------------------------------

def _windows_fingerprint() -> List[str]:
    parts: List[str] = []
    try:
        import winreg  # type: ignore[import-not-found]
        flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, flags) as k:
            parts.append("guid:" + str(winreg.QueryValueEx(k, "MachineGuid")[0]))
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", 0, flags) as k:
            for name in ("Identifier", "ProcessorNameString"):
                try:
                    parts.append(f"cpu:{name}:" + str(winreg.QueryValueEx(k, name)[0]).strip())
                except OSError:
                    pass
    except (OSError, ImportError):
        pass
    try:
        import ctypes
        serial = ctypes.c_uint32(0)
        drive = os.environ.get("SystemDrive", "C:") + "\\"
        if ctypes.windll.kernel32.GetVolumeInformationW(  # type: ignore[attr-defined]
                ctypes.c_wchar_p(drive), None, 0, ctypes.byref(serial), None, None, None, 0):
            parts.append(f"vol:{serial.value:08x}")
    except (OSError, AttributeError, ImportError):
        pass
    return parts


def _linux_fingerprint() -> List[str]:
    parts = []
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"):
        try:
            with open(path, "r", encoding="ascii", errors="ignore") as fh:
                v = fh.read().strip()
            if v:
                parts.append(f"{path}:{v}")
        except OSError:
            continue
    return parts


def _mac_fingerprint() -> List[str]:
    try:
        out = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],  # nosec B603
                             capture_output=True, text=True, timeout=5, check=False).stdout
        for line in out.splitlines():
            if "IOPlatformUUID" in line:
                return ["mac:" + line.split("=", 1)[1].strip().strip('"')]
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def raw_fingerprint() -> bytes:
    system = platform.system()
    if system == "Windows":
        parts = _windows_fingerprint()
    elif system == "Darwin":
        parts = _mac_fingerprint()
    else:
        parts = _linux_fingerprint()
    if not parts:
        parts = [f"node:{uuid.getnode():012x}"]
    return "|".join(parts).encode("utf-8")


def integrity_signals() -> Dict[str, Any]:
    """Weak, easily bypassed signals; useful only as telemetry via Client.log()."""
    main = getattr(sys.modules.get("__main__"), "__file__", "") or ""
    return {
        "debugger": sys.gettrace() is not None,
        "frozen": bool(getattr(sys, "frozen", False)) or "__compiled__" in globals(),
        "running_from_source": main.endswith(".py"),
        "python": platform.python_version(),
    }


def _default_client_hash() -> Optional[str]:
    target = sys.executable if getattr(sys, "frozen", False) else getattr(sys.modules.get("__main__"), "__file__", None)
    if not target:
        return None
    try:
        h = hashlib.sha256()
        with open(target, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _default_on_invalid(reason: str) -> None:  # pragma: no cover - terminates the process
    os._exit(1)


# --- network ----------------------------------------------------------------------------------------------

_LOCAL = ("localhost", "127.0.0.1", "::1")
_SMALL = 4 * 1024 * 1024            # bytes of an ordinary answer
_LARGE = 700 * 1024 * 1024          # an answer that carries a payload
_STALL = 30                         # seconds a download may bring nothing
_SLOWEST = 16 * 1024                # bytes a second a download must reach on average, after 10 minutes of grace
_BLOCK = 64 * 1024
_THREAD = "wardfix-request"


def _is_local(host: Optional[str]) -> bool:
    return host in _LOCAL


def _bounded(call: Callable[[], Any], seconds: float) -> Any:
    """Run `call` in a thread of its own and give up after `seconds`.

    The time limits of the HTTP library count each wait for data. They do not cover a name lookup that hangs or a server
    that sends one byte now and then; this does. A thread that was given up closes what it opened and ends by itself.
    """
    box: List[tuple] = []
    done, guard, given_up = threading.Event(), threading.Lock(), []

    def run() -> None:
        try:
            result = (True, call())
        except BaseException as exc:  # noqa: BLE001 - handed to the caller, never lost in this thread
            result = (False, exc)
        with guard:
            box.append(result)
            late = bool(given_up)
        done.set()
        if late and hasattr(result[1], "close"):
            result[1].close()
    try:
        threading.Thread(target=run, name=_THREAD, daemon=True).start()
    except RuntimeError:  # the program is ending: no new threads any more
        run()
    if not done.wait(seconds):
        with guard:
            if not box:
                given_up.append(True)
                raise NetworkError("Timeout")
    ok, value = box[0]
    if ok:
        return value
    raise value


class _Adapter(requests.adapters.HTTPAdapter):
    """Trusts the certificates this system trusts as well, which include those of a company's own network."""

    def __init__(self, ca_file: Optional[str]):
        self._context = ssl.create_default_context()
        if ca_file:
            self._context.load_verify_locations(ca_file)
        super().__init__()

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **dict(kwargs, ssl_context=self._context))

    def proxy_manager_for(self, proxy: str, **kwargs: Any) -> Any:
        return super().proxy_manager_for(proxy, **dict(kwargs, ssl_context=self._context))


def _hide_addresses(record: logging.LogRecord) -> bool:
    """urllib3 writes the path of every request when a program logs at DEBUG. A download path is a private link."""
    if record.threadName == _THREAD and isinstance(record.args, tuple):
        record.args = tuple("/..." if isinstance(a, str) and a.startswith("/") else a for a in record.args)
    return True


logging.getLogger("urllib3.connectionpool").addFilter(_hide_addresses)
_BROKEN = (requests.RequestException, urllib3.exceptions.HTTPError, http.client.HTTPException, OSError, ValueError)


def _next_block(response: requests.Response) -> bytes:
    """Whatever has arrived, at most one block; b"" at the end."""
    raw = response.raw
    if raw is None:
        return b""
    try:
        if hasattr(raw, "read1"):
            return raw.read1(_BLOCK, decode_content=False) or b""
        return raw._fp.read1(_BLOCK) or b""  # urllib3 1.26
    except _BROKEN as exc:
        raise NetworkError(type(exc).__name__) from None


def _length(response: requests.Response) -> Optional[int]:
    text = response.headers.get("Content-Length", "")
    return int(text) if re.fullmatch(r"[0-9]{1,18}", text) else None


@dataclass
class _Reply:
    status_code: int
    content: bytes


# --- client ------------------------------------------------------------------------------

def _server_url(domain: str) -> str:
    """"license.example.com" -> "https://license.example.com"; plain http only on this computer."""
    domain = domain.strip().rstrip("/")
    if "://" in domain:
        return domain
    local = urlsplit("//" + domain).hostname in ("localhost", "127.0.0.1", "::1")
    return ("http://" if local else "https://") + domain


def _configured_domain() -> str:
    """DOMAIN from the top of this file, or the WARDFIX_DOMAIN environment variable."""
    return (os.environ.get("WARDFIX_DOMAIN") or DOMAIN).strip()


def _built_in_config() -> dict:
    if not APP:
        raise SDKError("APP is empty: download wardfix_sdk.py from your product's page in the dashboard, "
                       "or pass the dashboard's sdk-config.json, e.g. Client.from_file('sdk-config.json')")
    domain = _configured_domain()
    if domain in ("", "license.example.com"):
        raise SDKError("set DOMAIN at the top of wardfix_sdk.py (or WARDFIX_DOMAIN in the environment) "
                       "to the address of your Wardfix server")
    return dict(APP, server_url=_server_url(domain))


def load_config(path: str) -> dict:
    """Read the dashboard's `sdk-config.json`.

    Use this only when you did not download the filled-in `wardfix_sdk.py`. A
    `domain` or `DOMAIN`/`WARDFIX_DOMAIN` override still wins over the
    `server_url` recorded in the file, so one config file works for your test and
    production servers.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            config = json.load(fh)
    except OSError as exc:
        raise SDKError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None
    except ValueError:
        raise SDKError(f"{path} is not valid JSON") from None
    if not isinstance(config, dict):
        raise SDKError(f"{path} must contain a JSON object")
    return config


_logged_in: "weakref.WeakSet[Client]" = weakref.WeakSet()
_clients: "weakref.WeakSet[Client]" = weakref.WeakSet()


@atexit.register
def _logout_at_exit() -> None:
    # A session left open counts against the user's session limit until it times out.
    for client in list(_logged_in):
        client._end_session()


def _after_fork() -> None:
    # Two processes must never use one session: both would encrypt with the same counter.
    for client in list(_clients):
        client._lock = threading.RLock()
        client._hb_stop, client._hb_thread, client._side = threading.Event(), None, None
        client._destroy()
        client._state._mutex = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _plain(value: Any) -> str:
    """Text to show: no control or reversing characters, whatever the server sends."""
    return re.sub("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]", "", value) if isinstance(value, str) else ""


def _size(path: str) -> int:
    try:
        return os.lstat(path).st_size
    except OSError:
        return 0


def _file_problem(path: str, manifest: dict) -> Optional[str]:
    """None when the file on the disk is the signed one. Reads it from the disk, not from what was sent."""
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                size += len(block)
                if size > manifest["size"]:
                    break
                digest.update(block)
    except OSError:
        return "WRONG_SIZE"
    if size != manifest["size"]:
        return "WRONG_SIZE"
    return None if digest.hexdigest() == manifest["sha256"] else "WRONG_HASH"


def _disk_problem(exc: OSError) -> str:
    full = exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)) or getattr(exc, "winerror", None) in (39, 112)
    return "DISK_FULL" if full else "CANNOT_WRITE"


def _tidy(folder: str, keep: str) -> None:
    """Remove what earlier updates left behind. Only names this SDK makes."""
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        if re.fullmatch(r"[0-9]{1,10}-[0-9a-f]{16}(\.part)?", name) and name.replace(".part", "") != keep:
            path = os.path.join(folder, name)
            if name.endswith(".part"):
                _delete(path)
            else:
                shutil.rmtree(path, ignore_errors=True)


def finish_handshake(content: bytes, *, public_keys: Dict[str, bytes], owner_id: str, app_id: str, version: str, hwid: bytes,
                     private: X25519PrivateKey, client_nonce: bytes) -> Tuple[Optional[dict], dict]:
    """(session, body) for a handshake answer, or (None, body) for a refusal the server signed.

    The body is read only after its signature was checked. IntegrityError for everything that is not genuine.
    """
    try:
        env = _json_object(content)
        kid, body, sig = env["kid"], _b64u_decode(env["body"]), _b64u_decode(env["sig"])
        if type(env.get("v")) is not int or env["v"] != 1:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise IntegrityError("malformed init response") from None
    pub = public_keys.get(kid) if isinstance(kid, str) else None
    if pub is None:
        raise IntegrityError("init response signed with an unknown key")
    if not _verified(pub, sig, _lp((PROTO + "/init-resp").encode()) + _lp(client_nonce) + _lp(body)):
        raise IntegrityError("invalid init signature")
    try:
        data = _json_object(body)
        if data.get("ok") is not True:
            return None, data
        session_id, server_pub, server_nonce = (_b64u_decode(data[n]) for n in ("session_id", "server_pub", "server_nonce"))
        if not len(session_id) == len(server_pub) == len(server_nonce) == 32 or not isinstance(data["app"], dict):
            raise ValueError
    except (KeyError, ValueError):
        raise IntegrityError("malformed init body") from None
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(server_pub))
    except ValueError:
        raise IntegrityError("invalid server key") from None
    if shared == b"\x00" * 32:
        raise IntegrityError("invalid server key")
    client_pub = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    th = transcript_hash(owner_id, app_id, version, hwid, client_pub, client_nonce, server_pub, server_nonce, session_id)
    k_c2s, k_s2c = derive_keys(shared, client_nonce, server_nonce, th)
    return {"id": session_id, "k_c2s": k_c2s, "k_s2c": k_s2c, "counter": 0, "pub": pub}, data


_ERRORS_TO_RAISE = {"RATE_LIMITED", "BLOCKED"}
# The server is there but gave no verdict. For the offline pass this is the same as not reaching it.
_NO_VERDICT = {"BUSY", "INTERNAL_ERROR"}
# Refusals that say nothing about whether this customer may use the program: the offline pass stays.
_PASS_STAYS = _NO_VERDICT | {"RATE_LIMITED", "MAINTENANCE", "UPDATE_REQUIRED", "SESSION_LIMIT", "LIMIT_REACHED",
                             "INVALID_PARAMS", "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED",
                             "NOT_AUTHENTICATED"}
# These may be about a typing mistake. They count only when the same details were accepted before.
_MAY_BE_A_TYPO = {"INVALID_CREDENTIALS", "BLOCKED", "KEY_USED", "KEY_EXPIRED", "KEY_REQUIRED", "USERNAME_TAKEN",
                  "REGISTRATION_CLOSED"}


def _detect_platform() -> str:
    """The system this process runs as. A 32-bit program on 64-bit Windows is "windows-x86": that is the file it needs."""
    machine, bits = platform.machine().lower(), struct.calcsize("P") * 8
    if platform.system() == "Windows":
        return {"win-amd64": "windows-x64", "win32": "windows-x86", "win-arm64": "windows-arm64"}.get(
            sysconfig.get_platform(), "other")
    system = {"Linux": "linux", "Darwin": "macos"}.get(platform.system())
    kind = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    return f"{system}-{kind}" if system and kind and bits == 64 else "other"


class Client:
    """Thread-safe client. All calls on a session are serialised with a lock.

    Uses DOMAIN and APP from the top of this file unless you pass the dashboard's JSON config as a dict.

    `platform`   which file an update must have, e.g. "windows-x64". Found out by itself if you leave it out.
    `channel`    "stable" or "beta". Taken from the configuration if you leave it out.
    `state_dir`  folder for the state file. None keeps everything in memory: then nothing works offline after a restart.
    `proxy`      "system" uses the proxy set in the system, None connects directly, a URL names one.
    `ca_file`    extra certificates (PEM) to trust, for a company network. The system's own are trusted already.
    """

    def __init__(self, config: Optional[dict] = None, *, heartbeat_interval: float = 60, on_invalid: Optional[Callable[[str], None]] = None,
                 timeout: float = 10, version: str = "1.0.0", fingerprint: Optional[bytes] = None,
                 client_hash: Optional[str] = "auto", session: Optional[requests.Session] = None,
                 platform: Optional[str] = None, channel: Optional[str] = None, state_dir: Optional[str] = "auto",
                 proxy: Optional[str] = "system", ca_file: Optional[str] = None):
        if config is None:
            config = _built_in_config()
        if not isinstance(config, dict):
            raise SDKError("config must be a dict")
        else:
            # A dashboard sdk-config.json records the server it was issued from; a
            # `domain` key or WARDFIX_DOMAIN points the same config somewhere else.
            override = str(config.get("domain") or "").strip() or os.environ.get("WARDFIX_DOMAIN", "").strip()
            if override:
                config = dict(config, server_url=_server_url(override))
        try:
            self._server = str(config["server_url"]).rstrip("/")
            self._owner_id = str(config["owner_id"])
            self._app_id = str(config["app_id"])
            self._keys = {str(k["kid"]): _b64u_decode(str(k["key"])) for k in config["public_keys"]}
        except (KeyError, TypeError, ValueError):
            raise SDKError("invalid config: server_url, owner_id, app_id and public_keys are required") from None
        if int(config.get("protocol", 1)) != 1:
            raise SDKError("unsupported protocol version")
        if not self._keys or any(len(v) != 32 for v in self._keys.values()):
            raise SDKError("invalid config: public_keys must contain Ed25519 keys")
        try:
            self._release_key = _b64u_decode(str(config.get("release_public_key") or ""))
        except ValueError:
            self._release_key = b"?"
        if len(self._release_key) not in (0, 32):
            raise SDKError("invalid config: release_public_key must be an Ed25519 public key")
        parts = urlsplit(self._server)
        if parts.scheme != "https" and not (parts.scheme == "http" and _is_local(parts.hostname)):
            raise SDKError("server_url must use https://")
        if not _is_text(version, _VERSION):
            raise SDKError("version may contain letters, digits, dots, plus and minus, at most 32 characters")
        self.platform = platform or _detect_platform()
        if not _is_text(self.platform, _PLATFORM):
            raise SDKError("platform must be a name such as windows-x64")
        self.channel = channel or str(config.get("channel") or "stable")
        if self.channel not in _CHANNELS:
            raise SDKError("channel must be stable or beta")
        self._version = version
        self._timeout = timeout
        self._heartbeat_interval = heartbeat_interval
        self._on_invalid = on_invalid or _default_on_invalid
        self._hwid = compute_hwid(self._app_id, fingerprint if fingerprint is not None else raw_fingerprint())
        self._client_hash = _default_client_hash() if client_hash == "auto" else client_hash
        self._proxy = None if session is not None and proxy == "system" else proxy  # a session brings its own
        self._verify: Any = True
        if session is None:
            session = requests.Session()
            try:
                session.mount("https://", _Adapter(ca_file))
            except (OSError, ssl.SSLError):
                raise SDKError("ca_file is not a readable file with certificates") from None
        elif ca_file:
            self._verify = ca_file
        self._http = session
        self._http.trust_env = False
        self._http.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
        self._lock = threading.RLock()
        self._sess: Optional[dict] = None       # the session somebody signs in with
        self._side: Optional[dict] = None       # a session without sign-in, for updates and notices
        self._creds: Optional[tuple] = None
        self._creds_accepted = False            # False: typed in while offline, so they may be wrong
        self._typed_name: Optional[str] = None
        self._server_time: Optional[int] = None
        self._user: Optional[UserInfo] = None
        self._app: Optional[AppInfo] = None
        self._hb_thread: Optional[threading.Thread] = None
        self._hb_stop = threading.Event()
        self._offline = False
        self._held_fix: Optional[dict] = None   # the security release named in a refused sign-in
        self.notices_waiting = 0                # as of the last answer
        self.latest: Optional[dict] = None      # {"version", "sequence", "security"} of the last check: a hint, not verified
        self.support: Optional[SupportInfo] = None
        self._state = _State(_default_state_folder() if state_dir == "auto" else state_dir, self._app_id, self._hwid.hex())
        self._load_pass()
        self._notice_installed_update()
        _clients.add(self)

    @classmethod
    def from_file(cls, path: str = "sdk-config.json", **kwargs: Any) -> "Client":
        """Build a client from the dashboard's `sdk-config.json`.

        Only needed when you did not download the filled-in `wardfix_sdk.py`;
        otherwise just call `Client()`. Accepts every keyword `Client` accepts.
        """
        return cls(load_config(path), **kwargs)

    # -- properties --
    @property
    def user(self) -> Optional[UserInfo]:
        return self._user

    @property
    def app(self) -> Optional[AppInfo]:
        return self._app

    @property
    def hwid(self) -> str:
        """This device's ID as hex, the same value the dashboard shows."""
        return self._hwid.hex()

    @property
    def server_time(self) -> Optional[int]:
        """Unix time from the last signed response, or None before `init()`.

        Compare tier expiry against this rather than the local clock: it arrives
        inside the signed channel, so moving the computer's clock cannot extend a
        subscription in your own UI.
        """
        return self._server_time

    @property
    def authenticated(self) -> bool:
        """Somebody is signed in, or the offline pass stands in for that."""
        return self._user is not None and (self._sess is not None or self._offline)

    @property
    def offline(self) -> bool:
        """True while the program runs on its offline pass."""
        return self._offline

    @property
    def state_error(self) -> str:
        """Why the state file could not be read or written the last time, or "". The program works all the same, but it
        forgets the offline pass when it ends."""
        return self._state.error

    # -- transport --
    def _proxies(self, url: str) -> dict:
        if not self._proxy or _is_local(urlsplit(url).hostname):
            return {}
        if self._proxy != "system":
            return {"http": self._proxy, "https": self._proxy}
        return dict(requests.utils.get_environ_proxies(url, no_proxy=None))

    def _request(self, method: str, url: str, headers: dict, data: Optional[bytes], timeout: Any) -> requests.Response:
        try:
            return self._http.request(method, url, data=data, headers={"Accept-Encoding": "identity", **headers}, timeout=timeout,
                                      allow_redirects=False, verify=self._verify, stream=True, proxies=self._proxies(url))
        except _BROKEN as exc:  # the text of these can contain an address with a token in it
            raise NetworkError(type(exc).__name__) from None

    def _post(self, path: str, data: bytes, content_type: str, limit: int = _SMALL, total: Optional[float] = None) -> _Reply:
        total = 3 * self._timeout if total is None else total
        give_up = time.monotonic() + total

        def exchange() -> _Reply:
            response = self._request("POST", self._server + path, {"Content-Type": content_type}, data, self._timeout)
            try:
                if response.raw is None:
                    return _Reply(response.status_code, response.content[:limit])
                expected, parts, size = _length(response), [], 0
                while size <= limit:
                    block = _next_block(response)
                    if not block:
                        break
                    parts.append(block)
                    size += len(block)
                    if time.monotonic() > give_up:
                        raise NetworkError("Timeout")
                if size > limit:
                    raise NetworkError("the answer is too large")
                if expected is not None and size < expected:
                    raise NetworkError("the answer was cut short")
                return _Reply(response.status_code, b"".join(parts))
            finally:
                response.close()
        return _bounded(exchange, total)

    def _destroy(self) -> None:
        self._sess = None
        self._user = None
        self._offline = False

    # -- handshake --
    def init(self) -> AppInfo:
        """Run the signed handshake and open a session. Call it again to start over.

        Returns `AppInfo`. Raises `UpdateRequiredError` when your `version` is below
        the product's minimum, `MaintenanceError` while the product is in
        maintenance, `AuthError("APP_DISABLED")`, `IntegrityError` if the response
        is not signed by a pinned key, or `NetworkError`. You rarely need to call
        this yourself: `login`, `license` and `register` do it on demand.
        """
        with self._lock:
            self._destroy()
            self._open()
            return self._app  # type: ignore[return-value]

    def _open(self) -> None:
        self._sess = None
        self._sess = self._handshake(update=False)

    def _handshake(self, update: bool) -> dict:
        """A new session. With `update` the server lets a program in that is too old to sign in, so it can get the fix."""
        priv = X25519PrivateKey.generate()
        client_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        client_nonce = os.urandom(32)
        req = {"v": 1, "owner_id": self._owner_id, "app_id": self._app_id, "version": self._version,
               "hwid": _b64u(self._hwid), "client_pub": _b64u(client_pub), "client_nonce": _b64u(client_nonce),
               "kids": list(self._keys.keys())[:16]}
        if update:
            req["update"] = True
        resp = self._post("/api/v1/init", json.dumps(req).encode(), "application/json")
        if resp.status_code != 200:
            raise NetworkError(f"init failed with HTTP {resp.status_code}")
        sess, data = finish_handshake(resp.content, public_keys=self._keys, owner_id=self._owner_id, app_id=self._app_id,
                                      version=self._version, hwid=self._hwid, private=priv, client_nonce=client_nonce)
        if sess is None:
            self._raise_for(data)
        app = data["app"]
        self._app = AppInfo(*(str(app.get(name, "")) for name in (
            "name", "status", "latest_version", "min_version", "download_url", "message")))
        self._saw_server_time(data.get("server_time"))
        return dict(sess, opened=time.monotonic())

    @staticmethod
    def _raise_for(data: dict) -> None:
        code = str(data.get("code", "ERROR"))
        message = str(data.get("message", ""))
        extra = data.get("data") if isinstance(data.get("data"), dict) else data
        if code in _ERRORS_TO_RAISE:
            wait = extra.get("retry_after")
            raise RateLimitedError(message, wait if _is_int(wait, 0, _MAX_TIME) else 0, code=code)
        if code == "UPDATE_REQUIRED":
            raise UpdateRequiredError(message, str(extra.get("download_url", "")))
        if code == "MAINTENANCE":
            raise MaintenanceError(message)
        raise AuthError(code, message, extra)

    # -- RPC --
    def _exchange(self, sess: dict, method: str, params: dict, total: Optional[float] = None) -> dict:
        """One call on `sess`. SessionExpiredError and IntegrityError mean that this session must not be used again."""
        sess["counter"] += 1
        counter = sess["counter"]
        frame = encode_request(sess["k_c2s"], sess["id"], counter,
                               json.dumps({"m": method, "p": params}, separators=(",", ":")).encode())
        if method == "payload.get":
            resp = self._post("/api/v1/rpc", frame, "application/octet-stream", _LARGE, max(600, 3 * self._timeout))
        else:
            resp = self._post("/api/v1/rpc", frame, "application/octet-stream", total=total)
        if resp.status_code in (401, 409):
            raise SessionExpiredError(f"session rejected (HTTP {resp.status_code})")
        if resp.status_code == 400:
            raise IntegrityError("server rejected the request frame (tampered in transit?)")
        if resp.status_code != 200:
            raise NetworkError(f"rpc failed with HTTP {resp.status_code}")
        plain = decode_response(resp.content, sess["k_s2c"], sess["pub"], sess["id"], counter)
        try:
            result = _json_object(plain)
        except ValueError:
            raise IntegrityError("malformed response") from None
        if "ok" not in result:
            raise IntegrityError("malformed response")
        return result

    def _rpc_once(self, method: str, params: dict, total: Optional[float] = None) -> dict:
        with self._lock:
            if self._sess is None:
                raise SessionExpiredError("no session: call init() first")
            try:
                return self._exchange(self._sess, method, params, total)
            except (SessionExpiredError, IntegrityError):
                self._destroy()
                raise

    def _data_of(self, result: dict) -> dict:
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        if result.get("ok") is not True:
            self._raise_for({"code": result.get("code"), "message": result.get("message"), "data": data})
        return data

    def _rpc(self, method: str, params: Optional[dict] = None, *, retry: bool = True) -> dict:
        params = params or {}
        with self._lock:
            if self._creds is not None and self._sess is not None and not self._sess.get("signed_in"):
                self._sess = None  # a sign-in did not come to an end in it, so for this call it is worth nothing
            try:
                result = self._rpc_once(method, params)
            except SessionExpiredError:
                if not retry or self._creds is None:
                    raise
                self._reauthenticate()
                result = self._rpc_once(method, params)
        return self._data_of(result)

    def _reauthenticate(self) -> None:
        creds, typed = self._creds, not self._creds_accepted
        self._sess = None
        if not self._offline:
            self._user = None
        method, params = ("login", {"username": creds[1], "password": creds[2]}) if creds[0] == "login" else ("license", {"key": creds[1]})
        try:
            self._sign_in(method, params, creds, typed)
        except NetworkError:
            raise  # whoever was offline before still is: nothing new was learned
        except SDKError as exc:
            if getattr(exc, "code", "") not in _NO_VERDICT | {"RATE_LIMITED"}:
                self._destroy()
            raise

    def _sign_in(self, method: str, params: dict, creds: tuple, typed: bool) -> None:
        """One sign-in at the server. `typed`: a person just entered these details, so they may be wrong."""
        params = dict(params, platform=self.platform)
        if self._client_hash:
            params["client_hash"] = self._client_hash
        try:
            if self._sess is None:
                self._open()
            try:
                data = self._data_of(self._rpc_once(method, params))
            except SessionExpiredError:
                # The server drops a connection without login after 60 s, e.g. while the user looks for the key.
                if not typed:
                    raise
                self._open()
                data = self._data_of(self._rpc_once(method, params))
        except NetworkError:
            self._sess = None  # the server may have signed the user in and only the answer was lost: nobody can tell
            raise
        except AuthError as exc:
            self._refused(exc, typed)
            raise
        self._sess["signed_in"] = True  # type: ignore[index]
        self._absorb(data)
        self._creds, self._creds_accepted = creds, True

    def _auth(self, method: str, params: dict, creds: tuple) -> UserInfo:
        with self._lock:
            if self._offline or self._sess is None:
                self._destroy()  # somebody new may be signing in
            before, self._typed_name = self._typed_name, creds[1] if creds[0] == "login" else None
            try:
                self._sign_in(method, params, creds, typed=True)
            except (NetworkError, AuthError) as exc:
                # A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
                if method == "register" or not self._continue_offline(exc):
                    self._typed_name = before  # whoever was signed in still is
                    raise
                self._creds, self._creds_accepted = creds, False  # tried again at every heartbeat
            user = self._user
            _logged_in.add(self)
            self._start_heartbeat()
            if not self._offline:
                self._send_report()
            return user  # type: ignore[return-value]

    # -- what an answer changes --
    def _saw_server_time(self, value: Any) -> None:
        if _is_int(value, 1, _MAX_TIME):
            self._server_time = value
            self._latest_seen = value  # signed and fresh, so it also puts right a clock that once ran ahead

    def _absorb(self, data: dict) -> None:
        """Take over the answer to a successful sign-in or `check`."""
        try:
            user = UserInfo.from_dict(data["user"])
        except (KeyError, TypeError, ValueError, AttributeError):
            self._destroy()
            raise IntegrityError("malformed answer") from None
        self._user, self._offline, self._held_fix = user, False, None
        self._saw_server_time(data.get("server_time"))
        latest = data.get("latest")
        if "latest" in data:
            self.latest = {k: latest.get(k) for k in ("version", "sequence", "security")} if isinstance(latest, dict) else None
        self._absorb_installation(data)
        reason, doc = open_pass(data.get("offline_pass"), public_keys=self._keys, app_id=self._app_id, hwid=self.hwid)
        self._pass = doc
        self._pass_answer = data["offline_pass"] if doc else None
        if doc:
            self._saw_server_time(max(doc["issued_at"], self._server_time or 0))
        elif reason != "no_pass":
            log.warning("the server sent an offline pass that cannot be used: %s", reason)
        self._save_pass()

    def _absorb_installation(self, data: dict) -> None:
        inst = _strings(data.get("installation"), ("id", "token"), 120)
        waiting = data.get("notices")
        self.notices_waiting = waiting if _is_int(waiting, 0, 2 ** 31) else 0
        if inst and inst != self._state.data.get("installation"):
            self._state.change(lambda d: d.update(installation=inst))

    def _refused(self, exc: AuthError, typed: bool) -> None:
        """The real server said no. A pass must not outlive that, unless the answer was about something else."""
        if getattr(exc, "handled", False):
            return
        exc.handled = True  # type: ignore[attr-defined]
        if exc.code == "SUBSCRIPTION_EXPIRED":
            fix = exc.data.get("security_release")
            self._held_fix = fix if isinstance(fix, dict) else None
            self._absorb_installation(exc.data)
        if exc.code not in _PASS_STAYS and not (typed and exc.code in _MAY_BE_A_TYPO):
            self._drop_pass()
        # The installation token and a download link have no place in an exception that a program may log.
        exc.data = {k: v for k, v in exc.data.items() if k not in ("installation", "security_release")}

    # -- offline --
    def _load_pass(self) -> None:
        self._latest_seen: Optional[int] = self._state.data.get("latest_seen")
        answer = self._state.data.get("offline_pass")
        _, self._pass = open_pass(answer, public_keys=self._keys, app_id=self._app_id, hwid=self.hwid)
        self._pass_answer: Optional[dict] = answer if self._pass else None

    def _save_pass(self, always: bool = False) -> None:
        """Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed."""
        stored = self._state.data
        old = stored.get("offline_pass")
        if self._pass_answer is None:
            if old is not None:
                self._drop_pass()
            return
        answer, seen = {k: self._pass_answer[k] for k in ("pass", "sig", "kid")}, self._latest_seen
        if not always and old is not None:
            _, doc = open_pass(old, public_keys=self._keys, app_id=self._app_id, hwid=self.hwid)

            def rest(d: dict) -> dict:
                return {k: v for k, v in d.items() if k not in ("issued_at", "valid_until")}
            if doc and rest(doc) == rest(self._pass) and 0 <= self._pass["issued_at"] - doc["issued_at"] < 3600 \
                    and doc["valid_until"] <= self._pass["valid_until"] and (stored.get("latest_seen") or 0) <= (seen or 0):
                return
        if old != answer or stored.get("latest_seen") != seen:
            self._state.change(lambda d: d.update(offline_pass=answer, latest_seen=seen))

    def _drop_pass(self) -> None:
        self._pass = self._pass_answer = None
        if "offline_pass" in self._state.data:
            self._state.change(lambda d: d.pop("offline_pass", None))

    def offline_status(self) -> OfflineStatus:
        """Whether this program could go on without a connection, and for how long. Asks nobody."""
        if self._pass is None:
            return OfflineStatus(False, "no_pass", None, 0, 0)
        now, until = _now(), self._pass["valid_until"]
        reason, level = judge_pass(self._pass, now, self._latest_seen)
        return OfflineStatus(reason == "valid", reason, until, until - now if reason == "valid" else 0, level)

    def _continue_offline(self, exc: SDKError) -> bool:
        """After `exc`, go on with the offline pass if there is one. False: `exc` stands."""
        if not isinstance(exc, NetworkError) and getattr(exc, "code", "") not in _NO_VERDICT:
            return False
        status = self.offline_status()
        if isinstance(exc, NetworkError):
            exc.offline = "" if status.usable else status.reason
        doc = self._pass
        # The name can be compared here. A password or a key cannot be checked without the server; see SPEC, "Offline".
        if not status.usable or doc is None or (self._typed_name is not None and self._typed_name.lower() != doc["user"].lower()):
            if isinstance(exc, NetworkError) and status.usable:
                exc.offline = "other_user"
            return False
        now = _now()
        self._user = UserInfo(doc["user"], status.level, [
            TierInfo(t["name"], t["level"], t["expires_at"], t["expires_at"] is None or t["expires_at"] > now)
            for t in doc["tiers"]], None, None, offline=True)
        self._offline = True
        if now > (self._latest_seen or 0):
            self._latest_seen = now
            if now - (self._state.data.get("latest_seen") or 0) >= CLOCK_TOLERANCE:
                self._state.change(lambda d: d.update(latest_seen=now))
        return True

    def forget(self) -> None:
        """Remove the offline pass and the installation token from this computer, e.g. when somebody signs out of a shared
        one. The number of the installed release and the release key stay: they protect against old versions."""
        with self._lock:
            self._pass = self._pass_answer = None
            self._state.change(lambda d: [d.pop(k, None) for k in ("offline_pass", "installation", "report")])

    # -- public API --
    def register(self, username: str, password: str, key: Optional[str] = None) -> UserInfo:
        """Create an end-user account. `key` is required in the app's *key* mode.

        Username 3-32 characters of `[A-Za-z0-9_.-]`, password 6-128.
        """
        params: Dict[str, Any] = {"username": username, "password": password}
        if key:
            params["key"] = key
        return self._auth("register", params, ("login", username, password))

    def login(self, username: str, password: str) -> UserInfo:
        """Authenticate an existing account. Without a connection the offline pass of the same account stands in;
        the password cannot be checked then."""
        return self._auth("login", {"username": username, "password": password}, ("login", username, password))

    def license(self, key: str) -> UserInfo:
        """Authenticate with a license key alone; the account is created on first use.

        This is the simplest flow and the one most products want: the user types a
        key, nothing else. Without a connection the offline pass of this device stands in.
        """
        return self._auth("license", {"key": key}, ("license", key))

    def redeem(self, key: str) -> UserInfo:
        """Add another key's tier and time to the user who is already signed in."""
        data = self._rpc("redeem", {"key": key})
        try:
            self._user = UserInfo.from_dict(data["user"])
        except (KeyError, TypeError, ValueError, AttributeError):
            raise IntegrityError("malformed answer") from None
        return self._user

    def check(self) -> UserInfo:
        """Re-validate access now. The heartbeat calls this for you every 60 s.

        When the server cannot be reached and the offline pass is good, the user comes back with `offline` set.
        """
        with self._lock:
            try:
                self._absorb(self._rpc("check", {"platform": self.platform}))
            except (NetworkError, AuthError) as exc:
                if isinstance(exc, AuthError):
                    self._refused(exc, typed=False)
                if self._creds is None or not self._continue_offline(exc):
                    raise
            return self._user  # type: ignore[return-value]

    def get_var(self, name: str) -> str:
        """A variable of the product, which you set in the dashboard (its minimum level applies)."""
        return str(self._rpc("var.get", {"name": name}).get("value", ""))

    def get_user_var(self, name: str) -> str:
        """A variable stored per customer. Missing names raise `AuthError("NOT_FOUND")`."""
        return str(self._rpc("uservar.get", {"name": name}).get("value", ""))

    def set_user_var(self, name: str, value: str) -> None:
        """Write a variable of this customer. Only variables that the program may change accept this
        (otherwise `AuthError("FORBIDDEN")`); max 4 KiB each, 50 per customer."""
        self._rpc("uservar.set", {"name": name, "value": value})

    def get_payload(self, name: str) -> bytes:
        """Download a protected file into memory, decrypted, marked for this customer.

        Text files have every `{{TRACE_ID}}` replaced with the customer's trace ID, so
        a leaked copy can be traced back in the dashboard. Nothing touches the disk
        unless you write it there. Limit: 30 downloads per customer and hour, unless the server says otherwise.
        """
        data = self._rpc("payload.get", {"name": name})
        try:
            return base64.b64decode(data["data"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise IntegrityError("malformed payload") from None

    def load_module_from_payload(self, name: str, module_name: str) -> types.ModuleType:
        """Import Python source delivered as a protected file, in memory only (never written to disk).

        It runs whatever the server sends. A protected file is not signed with your
        release key, so whoever controls the server can put other code in its place.
        Code that must be safe even then belongs into your release.
        """
        source = self.get_payload(name).decode("utf-8")
        module = types.ModuleType(module_name)
        module.__file__ = f"<payload:{name}>"
        code = compile(source, module.__file__, "exec")
        # The company's own file, by design.
        exec(code, module.__dict__)  # nosec B102
        sys.modules[module_name] = module
        return module

    def call(self, name: str, /, **params: Any) -> ProxyResponse:
        """Call one of your proxy endpoints through the server.

        Your secrets stay on your own machine: the server checks the session, the
        user's level and a per-user rate limit, validates the parameters against
        your declaration, adds your secret headers and a signature, and relays the
        answer. Undeclared parameters are refused with `AuthError("INVALID_PARAMS")`.
        """
        data = self._rpc("proxy.call", {"name": name, "params": params})
        try:
            body = base64.b64decode(data.get("body", ""), validate=True)
        except (ValueError, TypeError):
            raise IntegrityError("malformed proxy response") from None
        return ProxyResponse(int(data.get("status", 0)), str(data.get("content_type", "")), body)

    # -- updates and notices: also without a sign-in --
    def _open_call(self, method: str, params: dict) -> dict:
        """A call that works before sign-in too. It uses the signed-in session if there is one, otherwise a session of its
        own, so that asking for an update never disturbs a sign-in."""
        with self._lock:
            if self._sess is not None and self._user is not None and not self._offline:
                try:
                    return self._data_of(self._rpc_once(method, params))
                except SessionExpiredError:
                    pass  # the next check signs in again; this call goes on without
            token = (self._state.data.get("installation") or {}).get("token")
            if token:
                params = dict(params, installation=token)
            for fresh in (False, True):
                if fresh or self._side is None or time.monotonic() - self._side["opened"] > 50:  # it lives for 60 s
                    self._side = None
                    self._side = self._handshake(update=True)
                try:
                    result = self._exchange(self._side, method, params)
                    break
                except (SessionExpiredError, IntegrityError) as exc:
                    self._side = None
                    if fresh or isinstance(exc, IntegrityError):
                        raise
            if result.get("code") == "INSTALLATION_UNKNOWN":
                self._state.change(lambda d: d.pop("installation", None))
            return self._data_of(result)

    def _judge(self, offer: Any, changes: Any) -> Tuple[str, dict]:
        """The whole check of one release, with the clock and the numbers of this moment."""
        known = self._state.data.get("key_changes", [])
        current, keep = current_release_key(self._app_id, self._release_key, known, changes)
        if keep != known:  # kept before the release is looked at: it is often still signed with the old key
            self._state.change(lambda d: d.update(key_changes=keep))
        if offer is None:
            return "none", {}
        result, manifest = check_release(
            offer, release_key=current, app_id=self._app_id, platform=self.platform, channel=self.channel, version=self._version,
            highest_installed=self._state.data.get("installed_sequence", 0), now=max(_now(), self._server_time or 0),
            installed_version=self._state.data.get("installed_version", ""))
        if result == "current":
            self._remember_installed(manifest["sequence"], manifest["version"])
        return result, manifest

    def _remember_installed(self, sequence: int, version: str = "") -> None:
        data = self._state.data
        if sequence > data.get("installed_sequence", 0) or _newer_version(data.get("installed_version", ""), version) != data.get(
                "installed_version"):
            self._state.change(lambda d: _mark_installed(d, sequence, version))

    def check_update(self, key: Optional[str] = None) -> Optional[Update]:
        """The newest release for this computer if it is newer than this program, otherwise None.

        Works without a sign-in. `key` is a license key somebody typed in; it gives access to the download on a
        computer that never signed in. Raises `UpdateError` when an update cannot be trusted. That is not "no update":
        show it, because somebody may be holding a fix back.
        """
        with self._lock:
            params: Dict[str, Any] = {"platform": self.platform, "channel": self.channel}
            if key:
                params["key"] = key
            data = self._open_call("release.latest", params)
            self._saw_server_time(data.get("server_time"))
            support = data.get("support")
            if isinstance(support, dict):
                ends = support.get("ends_at")
                self.support = SupportInfo(ends if _is_int(ends, 0, _MAX_TIME) else None, support.get("ended") is True)
            offer, changes = data.get("release"), data.get("key_changes", [])
            result, manifest = self._judge(offer, changes)
            held = self._held_fix
            if held is not None and result != "current" and not (isinstance(offer, dict) and offer.get("download")):
                # The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
                held_result, held_manifest = self._judge(held, changes)
                if held_result == "update":
                    offer, result, manifest = held, held_result, held_manifest
            self._send_report()
            return self._as_update(offer, manifest) if result == "update" else None

    @staticmethod
    def _as_update(offer: dict, manifest: dict) -> Update:
        published, download = offer.get("published_at"), offer.get("download")
        refused = "" if isinstance(download, dict) else (
            "LICENSE_EXPIRED" if offer.get("download_refused") == "LICENSE_EXPIRED" else "LOGIN_REQUIRED")
        return Update(id=str(offer.get("id", "")), notes=_plain(offer.get("notes")),
                      published_at=published if _is_int(published, 0, _MAX_TIME) else None, download_refused=refused, _offer=offer,
                      **{k: manifest[k] for k in ("version", "sequence", "channel", "security", "file_name", "size", "sha256",
                                                  "expires_at")})

    def download_update(self, update: Update, folder: Optional[str] = None,
                        progress: Optional[Callable[[int, int], None]] = None) -> str:
        """Fetch the file, check size and SHA-256, and return its path. It does not run, install or unpack anything.

        Blocks until the file is there, so call it from a worker thread. An interrupted download goes on where it stopped,
        if the server can do that. `progress(done, total)` is called now and then; an exception from it stops the download
        and reaches you. The file gets a private folder of its own under `folder` (default: next to the state file).
        """
        with self._lock:
            _, manifest = self._judge(update._offer, [])
        if update.download_refused:
            raise UpdateError(update.download_refused)
        folder = os.path.abspath(folder or (os.path.join(self._state.folder, "downloads") if self._state.folder
                                            else tempfile.mkdtemp(prefix="wardfix-")))
        name = f"{manifest['sequence']}-{manifest['sha256'][:16]}"
        final, part = os.path.join(folder, name, manifest["file_name"]), os.path.join(folder, name + ".part")
        try:
            os.makedirs(folder, mode=0o700, exist_ok=True)
            with _FileLock(os.path.join(folder, "wardfix-download.lock"), 0) as lock:
                if not lock.held:
                    raise UpdateError("DOWNLOAD_BUSY")
                if _file_problem(final, manifest) is not None:
                    _delete(final)
                    self._fetch(update, manifest, part, progress)
                    os.makedirs(os.path.dirname(final), mode=0o700, exist_ok=True)
                    _patiently(lambda: os.replace(part, final))
                _tidy(folder, keep=name)
        except UpdateError as exc:
            if exc.code in ("WRONG_SIZE", "WRONG_HASH"):
                self._report(update.id, "failed", exc.code)
            raise
        except OSError as exc:
            raise UpdateError(_disk_problem(exc)) from None
        with self._lock:
            self._state.change(lambda d: d.update(update={
                "release_id": update.id, "version": manifest["version"], "sequence": manifest["sequence"]}))
            self._report(update.id, "downloaded", "")
        return final

    def _fetch(self, update: Update, manifest: dict, part: str, progress: Optional[Callable[[int, int], None]]) -> None:
        """Bring `part` to the signed size and content, or raise and leave at most a piece that can be continued."""
        refreshed = False
        while True:
            have = _size(part)
            if have > manifest["size"]:
                _delete(part)
                have = 0
            try:
                if have < manifest["size"]:
                    self._stream(update._offer, manifest, part, have, progress)
            except UpdateError as exc:
                if exc.code != "LINK_EXPIRED" or refreshed:
                    raise
                refreshed = True
                self._refresh_link(update, manifest)
                continue
            problem = _file_problem(part, manifest)
            if problem is None:
                return
            _delete(part)
            if not have:
                raise UpdateError(problem)
            # The piece from an earlier attempt was bad. Once more from the start; then the answer counts.

    def _refresh_link(self, update: Update, manifest: dict) -> None:
        fresh = self.check_update()
        if fresh is None or fresh.sha256 != manifest["sha256"] or not fresh.can_download:
            raise UpdateError("LINK_EXPIRED")
        update._offer = fresh._offer

    def _open_download(self, offer: dict, have: int) -> requests.Response:
        download = offer.get("download")
        url, own = download_address(self._server, download.get("url") if isinstance(download, dict) else None)
        headers = {"Range": f"bytes={have}-"} if have else {}
        for _ in range(6):
            response = _bounded(lambda u=url: self._request("GET", u, headers, None, (self._timeout, _STALL)),
                                3 * self._timeout + _STALL)
            if response.status_code not in (301, 302, 303, 307, 308):
                return response
            location = response.headers.get("Location", "")
            response.close()
            if own:
                raise UpdateError("BAD_LINK")  # the license server sends the file itself
            # Other servers may send us on, also to another host: no secret goes along, and the signature decides.
            url = _external_address(self._server, urljoin(url, location))
        raise UpdateError("BAD_LINK")

    def _stream(self, offer: dict, manifest: dict, part: str, have: int, progress: Optional[Callable[[int, int], None]]) -> None:
        size = manifest["size"]
        response = self._open_download(offer, have)
        try:
            status = response.status_code
            if status == 206:
                span = re.fullmatch(r"bytes ([0-9]{1,18})-[0-9]{1,18}/([0-9]{1,18})", response.headers.get("Content-Range", ""))
                if not have or span is None or int(span[1]) != have or int(span[2]) != size:
                    _delete(part)
                    raise NetworkError("the server sent another part of the file")
            elif status == 200:
                have = 0
            elif status == 416:
                _delete(part)
                raise NetworkError("the download cannot be continued; try again")
            elif status in (404, 410):
                raise UpdateError("LINK_EXPIRED")
            elif status == 429:
                wait = response.headers.get("Retry-After", "")
                raise RateLimitedError("Too many downloads. Try again later.", int(wait) if re.fullmatch(r"[0-9]{1,9}", wait) else 0)
            else:
                raise NetworkError(f"download failed with HTTP {status}")
            expected = _length(response)
            if expected is not None and have + expected != size:
                _delete(part)
                raise UpdateError("WRONG_SIZE")
            if shutil.disk_usage(os.path.dirname(part)).free < size - have:
                raise UpdateError("DISK_FULL")
            if not have:
                _delete(part)
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(part, flags if have else flags | os.O_CREAT | os.O_EXCL, 0o600)
            give_up = time.monotonic() + 600 + (size - have) / _SLOWEST
            with os.fdopen(fd, "ab") as fh:
                while True:
                    block = _next_block(response)
                    if not block:
                        break
                    have += len(block)
                    if have > size:
                        break
                    fh.write(block)
                    if progress is not None:
                        progress(have, size)
                    if time.monotonic() > give_up:
                        raise UpdateError("DOWNLOAD_TOO_SLOW")
                fh.flush()
                os.fsync(fh.fileno())
            if have > size:
                _delete(part)
                raise UpdateError("WRONG_SIZE")
            if have < size:
                raise NetworkError("the download was cut short")
        except OSError as exc:
            if _disk_problem(exc) == "DISK_FULL":
                _delete(part)
            raise
        finally:
            response.close()

    def verify_file(self, path: str, update: Update) -> None:
        """Check a downloaded file again, e.g. right before you start it. Raises UpdateError when it is not the signed one."""
        with self._lock:
            _, manifest = self._judge(update._offer, [])
        problem = _file_problem(path, manifest)
        if problem is not None:
            raise UpdateError(problem)

    def report_update(self, update: Update, state: str, detail: str = "") -> bool:
        """Tell the company what became of an update: "downloaded", "installed" or "failed".

        `download_update` reports "downloaded" itself, and the new version reports "installed" at its first contact. Call
        this when your installer failed, or when the program goes on running after the installation. `detail` is a short
        text without personal data. False: not delivered yet; the SDK tries again at the next contact.
        """
        if state not in ("downloaded", "installed", "failed"):
            raise ValueError("state must be downloaded, installed or failed")
        with self._lock:
            if state == "installed":
                self._remember_installed(update.sequence, update.version)
                self._state.change(lambda d: d.pop("update", None))
            return self._report(update.id, state, detail)

    def _report(self, release_id: str, state: str, detail: str) -> bool:
        with self._lock:
            report = {"release_id": release_id, "state": state, "detail": str(detail)[:200]}
            self._state.change(lambda d: d.update(report=report))
            return self._send_report()

    def _send_report(self) -> bool:
        """Deliver the waiting report. Never raises: a lost report must not stop an update or a sign-in."""
        report = self._state.data.get("report")
        if report is None:
            return True
        try:
            self._open_call("update.result", dict(report))
        except AuthError as exc:
            if exc.code in _NO_VERDICT | {"RATE_LIMITED", "BLOCKED", "INSTALLATION_UNKNOWN", "MAINTENANCE"}:
                return False
        except SDKError:
            return False
        self._state.change(lambda d: d.pop("report", None) if d.get("report") == report else None)
        return True

    def _notice_installed_update(self) -> None:
        """The version that was downloaded is the one that runs now: the installation worked."""
        update = self._state.data.get("update")
        if update is not None and update["version"] == self._version:
            def edit(d: dict) -> None:
                _mark_installed(d, update["sequence"], update["version"])
                d["report"] = {"release_id": update["release_id"], "state": "installed", "detail": ""}
                d.pop("update", None)
            self._state.change(edit)

    def notices(self, language: str = "en") -> List[Notice]:
        """Security notices for this installation, oldest first. Show each one, then call `notice_shown`."""
        found = self._open_call("notice.list", {"language": str(language)[:16]}).get("notices")
        out = []
        for n in found if isinstance(found, list) else []:
            if not isinstance(n, dict) or not _is_text(n.get("id"), _ID):
                continue
            versions, created = n.get("versions"), n.get("created_at")
            out.append(Notice(n["id"], created if _is_int(created, 0, _MAX_TIME) else 0, _plain(n.get("severity")),
                              n.get("exploited") is True, _plain(n.get("subject")), _plain(n.get("body")),
                              [_plain(v) for v in versions] if isinstance(versions, list) else [], _plain(n.get("fixed_in")),
                              _plain(n.get("release_id"))))
        return out

    def notice_shown(self, notice: Notice) -> None:
        """The person has seen this notice."""
        self._open_call("notice.shown", {"id": notice.id})
        self.notices_waiting = max(0, self.notices_waiting - 1)

    def log(self, message: str) -> None:
        """Write one line (max 256 characters) to the product's event log. 10/min."""
        self._rpc("log", {"message": str(message)[:256]})

    def selfban(self, reason: str = "") -> None:
        """Ban this user and device permanently, if the app enables it.

        Intended for your own tamper checks. There is no undo from the client side.
        """
        self._rpc("selfban", {"reason": str(reason)[:256]}, retry=False)
        self._stop_heartbeat()
        self._drop_pass()
        self._destroy()
        self._creds = None

    def logout(self) -> None:
        """End the session now and stop the heartbeat. The client can log in again.

        The offline pass stays, so that a program which logs out whenever it ends can start without a connection. Use
        `forget()` as well when a person signs out for good.
        """
        self._stop_heartbeat()
        with self._lock:  # in one piece, so that a heartbeat which is still waiting cannot sign in again
            try:
                if self._sess is not None and self._sess.get("signed_in"):
                    self._rpc("logout", retry=False)
            finally:
                self._destroy()
                self._creds = None

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _end_session(self) -> None:
        """Best-effort logout that never raises and does not wait long."""
        self._hb_stop.set()
        _logged_in.discard(self)
        if not self._lock.acquire(timeout=3):
            return
        limit = self._timeout
        try:
            if self._sess is not None and self._sess.get("signed_in") and self._user is not None:
                self._save_pass(always=True)
                self._timeout = min(self._timeout, 3)
                self._rpc_once("logout", {}, total=4)
        except SDKError:
            pass
        finally:
            self._timeout = limit
            self._destroy()
            self._lock.release()

    def close(self) -> None:
        """Log out if necessary and release the connection."""
        self._end_session()
        self._stop_heartbeat()
        self._creds = None
        self._http.close()

    # -- heartbeat --
    def _start_heartbeat(self) -> None:
        if self._heartbeat_interval <= 0:
            return
        if self._hb_thread is not None and self._hb_thread.is_alive():
            return
        self._hb_stop = threading.Event()  # one for each thread: a thread that is still ending keeps its own
        self._hb_thread = threading.Thread(target=self._heartbeat_loop, args=(self._hb_stop,), name="wardfix-heartbeat", daemon=True)
        self._hb_thread.start()

    def _stop_heartbeat(self) -> None:
        self._hb_stop.set()
        t = self._hb_thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2)
        self._hb_thread = None

    def _heartbeat_loop(self, stop: threading.Event) -> None:
        failures, last = 0, _now()
        # A slightly random interval keeps thousands of programs from asking in the same second after an outage.
        while not stop.wait(self._heartbeat_interval * random.uniform(0.9, 1.1)):  # nosec B311
            if _now() - last > 2 * self._heartbeat_interval + 60:
                failures = 0  # the computer slept: give the network time to come back
            reason = self._beat()
            last = _now()
            if stop.is_set():
                return  # closed while the call was running
            if reason == "again":
                failures += 1
                if failures < 3:
                    continue
                status = self.offline_status()
                reason = {"expired": "OFFLINE_EXPIRED", "clock_turned_back": "CLOCK_TURNED_BACK"}.get(status.reason, "NETWORK")
            elif not reason:
                failures = 0
                continue
            self._invalid(reason)
            return

    def _beat(self) -> str:
        """"" = fine, "again" = nobody answered and the pass does not help, anything else = access ended for this reason."""
        try:
            self.check()
            return ""
        except NetworkError:
            return "again"
        except AuthError as exc:
            if exc.code == "RATE_LIMITED":
                return ""  # asked too often (e.g. many users behind one address), not a verdict on the license
            return "again" if exc.code in _NO_VERDICT else exc.code
        except SDKError as exc:
            return type(exc).__name__
        except Exception as exc:  # noqa: BLE001 - a mistake in here must not end the host program
            log.error("heartbeat failed: %s", type(exc).__name__)
            return "again"

    def _invalid(self, reason: str) -> None:
        self._destroy()
        self._hb_thread = None  # this thread ends here; a login inside on_invalid starts a new one
        try:
            self._on_invalid(reason)
        except Exception as exc:  # noqa: BLE001 - the program's own handler; access stays withdrawn
            log.error("on_invalid failed: %s", type(exc).__name__)
