"""Checks one Wardfix SDK: every vector, then a scenario against a real Wardfix server on this computer.

    python sdk/conformance/run.py --command "python sdk/python/conformance_driver.py"

Needs the server's Python packages (requirements.txt). The SDK under test needs only a small program that reads one JSON
command per line and answers with one JSON line: sdk/SPEC.md, section 15. Nothing leaves this computer, all data is temporary.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import queue
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
DAY = 86400


class Wrong(Exception):
    """The SDK did something else than SPEC.md says."""


def expect(what: str, got, wanted) -> None:
    if got != wanted:
        raise Wrong(f"{what}: expected {wanted!r}, got {got!r}")


class Program:
    """One running program that uses the SDK under test."""

    ALL: list["Program"] = []

    def __init__(self, command: list[str], timeout: float = 90):
        self._timeout, self._count = timeout, 0
        self.said: list[str] = []
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, encoding="utf-8", errors="replace", bufsize=1)
        self._lines: queue.Queue = queue.Queue()
        for stream, keep in ((self.process.stdout, True), (self.process.stderr, False)):
            threading.Thread(target=self._read, args=(stream, keep), daemon=True).start()
        Program.ALL.append(self)

    def _read(self, stream, answers: bool) -> None:
        for line in stream:
            self.said.append(line)
            if answers:
                self._lines.put(line)
        if answers:
            self._lines.put(None)

    def ask(self, cmd: str, **arguments) -> dict:
        self._count += 1
        try:
            self.process.stdin.write(json.dumps({"id": self._count, "cmd": cmd, **arguments}) + "\n")
            self.process.stdin.flush()
            line = self._lines.get(timeout=self._timeout)
        except queue.Empty:
            self.kill()
            raise Wrong(f"{cmd}: no answer within {self._timeout:.0f} seconds") from None
        except OSError:
            line = None
        if line is None:
            raise Wrong(f"{cmd}: the program ended. It said: {''.join(self.said)[-1500:]}")
        try:
            answer = json.loads(line)
        except ValueError:
            raise Wrong(f"{cmd}: this is not an answer: {line[:300]!r}") from None
        expect(f"{cmd}: id of the answer", answer.get("id"), self._count)
        return answer

    def do(self, cmd: str, **arguments) -> dict:
        answer = self.ask(cmd, **arguments)
        if answer.get("ok") is not True:
            raise Wrong(f"{cmd} failed: {answer.get('error')}")
        return answer["result"]

    def refuses(self, cmd: str, name: str, code: str = "", offline: str | None = None, **arguments) -> dict:
        answer = self.ask(cmd, **arguments)
        if answer.get("ok") is not False:
            raise Wrong(f"{cmd} should have failed with {name} {code}, but answered {answer.get('result')}")
        error = answer["error"]
        expect(f"{cmd}: error", (error.get("name"), error.get("code", "")), (name, code))
        if offline is not None:
            expect(f"{cmd}: why the pass did not help", error.get("offline", ""), offline)
        return error

    def kill(self) -> None:
        self.process.kill()
        self.process.wait(10)

    def end(self) -> None:
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(20)
        except subprocess.TimeoutExpired:
            self.kill()


# --- vectors -----------------------------------------------------------------------------------------------

def run_vectors(program: Program, verbose: bool) -> tuple[int, list[str]]:
    groups, bad, count = json.loads((HERE / "vectors.json").read_text("utf-8"))["groups"], [], 0
    for group, cases in groups.items():
        before = len(bad)
        for case in cases:
            count += 1
            got = program.do("vector", group=group, case=case["in"])
            if got != case["expect"]:
                bad.append(f"{case['id']}: expected {case['expect']}, got {got}")
        if verbose or len(bad) > before:
            print(f"  {'ok  ' if len(bad) == before else 'BAD '} vectors/{group}: {len(cases)} cases")
    return count, bad


# --- the scenario ------------------------------------------------------------------------------------------------

STEPS: list[tuple[str, str, object, str]] = []


def step(number: str, text: str, needs: str = ""):
    def add(fn):
        STEPS.append((number, text, fn, needs))
        return fn
    return add


class Device:
    """A computer with one program on it. `start` starts the program again, like after a restart of the computer."""

    def __init__(self, world: "World", version: str = "1.0.0", company=None, **options):
        import company as c
        self.world, self.version, self.options = world, version, options
        self.company = company or world.company
        self.gate = c.Gate(world.server.port)
        world.gates.append(self.gate)
        self.fingerprint, self.folder = os.urandom(32), Path(tempfile.mkdtemp(prefix="device-", dir=world.folder))
        self.key, self.hwid, self.program = "", "", None

    @property
    def state_file(self) -> Path:
        return self.folder / self.company.app_id / "state.json"

    def state(self) -> dict:
        data = json.loads(self.state_file.read_text("utf-8"))
        if "installation" in data:
            self.world.secrets.add(data["installation"]["token"])
        return data

    def edit_state(self, **fields) -> None:
        """Somebody edits the file by hand. None removes a field."""
        data = self.state() | fields
        self.state_file.write_text(json.dumps({k: v for k, v in data.items() if v is not None}), "utf-8")

    def start(self, version: str = "", clock: int = 0, config: dict | None = None, **options) -> Program:
        self.stop()
        self.version = version or self.version
        self.program = Program(self.world.command)
        config = self.company.config | {"server_url": self.gate.url} | (config or {})
        self.hwid = self.program.do("start", config=config, version=self.version, state_dir=str(self.folder), fingerprint_hex=self.fingerprint.hex(),
                                    platform="windows-x64", clock_offset=clock, **{"timeout": 5, "heartbeat": 0} | self.options | options)["hwid"]
        return self.program

    def signed_in(self, **options) -> Program:
        """Started, with a new license, signed in."""
        self.key = self.company.license_key()
        self.world.secrets.add(self.key)
        program = self.start(**options)
        expect("offline after signing in", program.do("license", key=self.key)["offline"], False)
        self.state()
        return program

    def stop(self, crash: bool = False) -> None:
        if self.program is not None:
            if crash:
                self.program.kill()
            else:
                with contextlib.suppress(Wrong):
                    self.program.do("close")
                self.program.end()
            self.program = None


class World:
    def __init__(self, command: list[str], folder: Path):
        import company as c
        self.command, self.folder = command, folder
        self.gates: list = []
        self.secrets: set[str] = set()
        (folder / "server").mkdir()
        self.server = c.Server(folder / "server")
        self.company = c.Company()
        self.old, self.new = os.urandom(200_000), os.urandom(300_000)
        self.five: list[Device] = []
        self.first = self.company.publish("0.9.0", self.old[:1000])
        self.current = self.company.publish("1.0.0", self.old)
        self.fix = None

    def published_fix(self):
        """1.0.1 with a real alert about it. The first step that needs it makes it."""
        if self.fix is None:
            self.flaw = self.company.confirmed_flaw("1.0.0")
            self.fix = self.company.publish("1.0.1", self.new, security=True, flaw=self.flaw)
        return self.fix

    def close(self) -> None:
        for gate in self.gates:
            gate.close()
        self.server.stop()


def downloads(device: Device) -> list[str]:
    """Every file below the device's folder that holds a program or a piece of one."""
    return sorted(str(p.relative_to(device.folder)) for p in device.folder.rglob("*")
                  if p.is_file() and p.name not in ("state.json", "state.lock", "wardfix-download.lock"))


def sha256_of(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@contextlib.contextmanager
def server_time(seconds: int):
    from app import clock
    clock.offset += seconds
    try:
        yield
    finally:
        clock.offset -= seconds


# step 3: five customers

@step("3.1", "Five programs sign in: three report 1.0.0, one 0.9.0, the fifth 1.0.0 before it goes offline")
def five_connect(w: World):
    w.five = [Device(w, version) for version in ("1.0.0", "1.0.0", "1.0.0", "0.9.0", "1.0.0")]
    for device in w.five:
        user = device.signed_in().do("check")
        expect("level", user["level"], 2)
        expect("version at the server", w.company.installation(device.hwid).version, device.version)
        expect("platform at the server", w.company.installation(device.hwid).platform, "windows-x64")


@step("3.2", "The fifth loses the connection and keeps working on its pass, also after a restart")
def fifth_offline(w: World):
    fifth = w.five[4]
    fifth.gate.mode = "down"
    expect("offline", fifth.program.do("check")["offline"], True)
    status = fifth.program.do("status")
    expect("offline in status", (status["authenticated"], status["offline"], status["pass"]["reason"]), (True, True, "valid"))
    if not 13 * DAY < status["pass"]["seconds_left"] <= 14 * DAY:
        raise Wrong(f"the pass should last 14 days, but says {status['pass']['seconds_left']} seconds")
    program = fifth.start()
    user = program.do("license", key=fifth.key)
    expect("after a restart", (user["offline"], user["level"]), (True, 2))
    fifth.gate.mode = "pass"
    expect("offline when the connection is back", program.do("check")["offline"], False)


# step 6: the notice and the update

@step("6.1", "A real alert reaches the programs with the affected version, in the language asked for, and only those")
def notice_arrives(w: World):
    w.published_fix()
    expect("installations in the alert", w.company.send_alert(w.flaw), 4)
    for device in w.five[:3]:
        device.program.do("check")
        expect("notices waiting", device.program.do("status")["notices_waiting"], 1)
        french = device.program.do("list_notices", language="fr")["notices"][0]
        notice = device.program.do("list_notices", language="en")["notices"][0]
        expect("notice", (notice["severity"], notice["versions"], notice["fixed_in"], notice["release_id"]), ("high", ["1.0.0"], "1.0.1", w.fix.public_id))
        if not notice["subject"] or not notice["body"] or french["body"] == notice["body"]:
            raise Wrong("the notice has no text, or the same text in both languages")
        device.program.do("notice_shown", notice=notice["id"])
        expect("state of the notice at the server", w.company.notice_states(device.hwid), ["shown"])
        expect("notices waiting after it was shown", device.program.do("status")["notices_waiting"], 0)
    w.five[3].program.do("check")
    expect("notices for 0.9.0", w.five[3].program.do("list_notices")["notices"], [])


@step("6.2", "The programs download 1.0.1 and get a path only for the signed file")
def download(w: World):
    w.published_fix()
    for device in w.five[:3]:
        update = device.program.do("check_update")["update"]
        expect("update", (update["version"], update["security"], update["download_refused"]), ("1.0.1", True, ""))
        path = device.program.do("download")["path"]
        expect("file", (Path(path).name, sha256_of(path)), ("setup.exe", hashlib.sha256(w.new).hexdigest()))
        device.program.do("verify_file", path=path)
        expect("state at the server", w.company.update_states(device.hwid), {"1.0.1": ("downloaded", "")})


@step("6.3", "The new version starts, signs in and is known at the server as 1.0.1, installed")
def new_version(w: World):
    for device in w.five[:3]:
        program = device.start("1.0.1")
        program.do("license", key=device.key)
        expect("version at the server", w.company.installation(device.hwid).version, "1.0.1")
        expect("state at the server", w.company.update_states(device.hwid), {"1.0.1": ("installed", "")})
        expect("update", program.do("check_update")["update"], None)
        expect("highest installed", device.state()["installed_sequence"], w.fix.sequence)


@step("6.4", "Notices and updates also work before anybody signs in")
def before_sign_in(w: World):
    w.published_fix()
    device = Device(w)
    device.signed_in()
    program = device.start()
    expect("update", program.do("check_update")["update"]["version"], "1.0.1")
    expect("signed in", program.do("status")["authenticated"], False)
    program.do("list_notices")
    stranger = Device(w).start()
    update = stranger.do("check_update")["update"]
    expect("update for a stranger", (update["version"], update["download_refused"]), ("1.0.1", "LOGIN_REQUIRED"))
    stranger.refuses("download", "UpdateError", "LOGIN_REQUIRED")


@step("6.5", "A failed installation is reported")
def report_failed(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    program.do("download")
    expect("delivered", program.do("report", state="failed", detail="exit code 5")["delivered"], True)
    expect("state at the server", w.company.update_states(device.hwid), {"1.0.1": ("failed", "exit code 5")})


# step 7: what must be refused

def refused(w: World, code: str, lie=None, **options) -> None:
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    with w.company.lie(lie, **options):
        program.refuses("check_update", "UpdateError", code)
        program.refuses("download", *NOTHING_TO_DOWNLOAD)
    expect("files on the disk", downloads(device), [])
    expect("update when the server is honest again", program.do("check_update")["update"]["version"], "1.0.1")


NOTHING_TO_DOWNLOAD = ("NoUpdate",)


@step("7.1", "A file with one changed byte is refused and deleted, and the server hears about it")
def changed_file(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    device.gate.file_mode = "changed"
    program.refuses("download", "UpdateError", "WRONG_HASH")
    expect("files on the disk", downloads(device), [])
    expect("state at the server", w.company.update_states(device.hwid), {"1.0.1": ("failed", "WRONG_HASH")})
    device.gate.file_mode = "pass"
    path = program.do("download")["path"]
    data = bytearray(Path(path).read_bytes())
    data[7] ^= 1
    Path(path).write_bytes(data)
    program.refuses("verify_file", "UpdateError", "WRONG_HASH", path=path)
    expect("file after downloading again", sha256_of(program.do("download")["path"]), hashlib.sha256(w.new).hexdigest())


@step("7.2", "A release signed with another key is refused")
def wrong_signature(w: World):
    import company as c
    stranger = c.ReleaseKey()
    refused(w, "BAD_SIGNATURE", w.company.forged(signer=stranger))
    refused(w, "WRONG_KEY", lambda offer: w.company.forged(signer=stranger, key_id=stranger.id)(offer) | {"key_id": stranger.id})


@step("7.3", "An older version offered as new is refused, whatever number it carries")
def older_version(w: World):
    refused(w, "OLDER_VERSION", w.company.forged(version="0.9.5", sequence=99))
    refused(w, "WRONG_VERSION", lambda offer: w.company.forged(version="0.9.5")(offer) | {"version": "1.0.1"})


@step("7.4", "A number below the highest installed one is refused for an equally old version, also after a restart")
def lower_number(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    program.do("report", state="installed")
    program = device.start("1.0.1")                 # it runs the installed version now
    with w.company.lie(w.company.forged(version="1.0.1-r2", sequence=w.fix.sequence - 1)):
        program.refuses("check_update", "UpdateError", "OLDER_VERSION")
    # A newer version counts whatever its number: one number far too high must not block every later release.
    with w.company.lie(w.company.forged(version="1.0.2", sequence=w.fix.sequence - 1)):
        expect("a newer version with a lower number", program.do("check_update")["update"]["version"], "1.0.2")
    program = device.start("1.0.0")                 # the old program put back: 1.0.1 was installed, so 1.0.0-r2 is old
    with w.company.lie(w.company.forged(version="1.0.0-r2", sequence=w.fix.sequence + 1)):
        program.refuses("check_update", "UpdateError", "OLDER_VERSION")


@step("7.5", "An expired manifest is refused, even when the clock of the computer was set back")
def expired_manifest(w: World):
    from app import clock
    refused(w, "EXPIRED_MANIFEST", w.company.forged(expires_at=clock.now() - 1))
    program = Device(w).signed_in(clock=-100 * DAY)
    with w.company.lie(w.company.forged(expires_at=clock.now() - 1)):
        program.refuses("check_update", "UpdateError", "EXPIRED_MANIFEST")


@step("7.6", "A release for another product, another system or another channel is refused")
def wrong_target(w: World):
    refused(w, "WRONG_PRODUCT", w.company.forged(app_id="a" * 26))
    refused(w, "WRONG_PLATFORM", w.company.forged(platform="linux-x64"))
    refused(w, "WRONG_CHANNEL", w.company.forged(channel="beta"))


@step("7.7", "A file name with a path is refused")
def bad_name(w: World):
    refused(w, "BAD_FILE_NAME", w.company.forged(file_name="..\\..\\Startup\\setup.exe"))


@step("7.8", "A broken chain of key changes is refused")
def broken_chain(w: World):
    import company as c
    evil = c.ReleaseKey()
    statement, _ = w.company.key.sign("release-key", {
        "type": "wardfix/release-key/v1", "app_id": w.company.app_id, "old_key_id": w.company.key.id, "new_key_id": evil.id,
        "new_public_key": c.b64u(evil.public), "created_at": 1})
    _, signature = evil.sign("release-key", json.loads(statement))
    refused(w, "BAD_KEY_CHANGE", key_changes=[{"statement": c.b64u(statement), "signature": c.b64u(signature)}])


@step("7.9", "A file that is longer or shorter than signed is refused")
def wrong_size(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    for mode in ("longer", "longer-unannounced", "endless"):
        device.gate.file_mode = mode
        program.refuses("download", "UpdateError", "WRONG_SIZE")
        expect(f"files on the disk after '{mode}'", downloads(device), [])
    device.gate.file_mode = "page"
    program.refuses("download", "UpdateError", "WRONG_SIZE")


@step("7.10", "An equally old version is no update before the program knows the number installed")
def equally_old_before_any_number(w: World):
    w.published_fix()
    device = Device(w, version="1.0.1")              # a fresh install: it has never seen its own release
    program = device.signed_in()
    for version in ("1.0.1-rc1", "1.0.1+1"):         # genuine, signed, and with a higher number, but maybe an older build
        with w.company.lie(w.company.forged(version=version, sequence=w.fix.sequence + 5)):
            program.refuses("check_update", "UpdateError", "OLDER_VERSION")
    expect("no update on an honest server", program.do("check_update")["update"], None)
    expect("number installed", device.state().get("installed_sequence"), w.fix.sequence)
    with w.company.lie(w.company.forged(version="1.0.1+1", sequence=w.fix.sequence + 5)):
        expect("a rebuild with a higher number once it is known", program.do("check_update")["update"]["version"], "1.0.1+1")


# step 8: the license ran out

@step("8.1", "After the license ran out the sign-in is refused, but the program still gets the security fix")
def expired_customer(w: World):
    w.published_fix()
    device = Device(w)
    device.signed_in()
    w.company.expire(device.hwid)
    program = device.start()
    program.refuses("license", "AuthError", "SUBSCRIPTION_EXPIRED", key=device.key)
    expect("pass", program.do("status")["pass"]["reason"], "no_pass")
    update = program.do("check_update")["update"]
    expect("update", (update["version"], update["security"], update["download_refused"]), ("1.0.1", True, ""))
    expect("file", sha256_of(program.do("download")["path"]), hashlib.sha256(w.new).hexdigest())


@step("8.2", "The same without a sign-in: the installation token is enough")
def expired_with_token(w: World):
    w.published_fix()
    device = Device(w)
    device.signed_in()
    w.company.expire(device.hwid)
    program = device.start()
    expect("download refused", program.do("check_update")["update"]["download_refused"], "")
    program.do("download")


@step("8.3", "On a new computer the expired license key is enough, after a refused sign-in or without one")
def expired_on_new_computer(w: World):
    import company as c
    company = c.Company("sixth")
    company.set(hwid_lock=0)  # with the lock a second computer is refused for that reason alone
    company.publish("1.0.0", b"a" * 5000)
    device = Device(w, company=company)
    device.signed_in()
    company.publish("1.0.1", b"b" * 5000, security=True)
    company.expire(device.hwid)
    program = Device(w, company=company).start()
    program.refuses("license", "AuthError", "SUBSCRIPTION_EXPIRED", key=device.key)
    expect("download refused", program.do("check_update")["update"]["download_refused"], "")
    program.do("download")
    program = Device(w, company=company).start()
    expect("with the key and no sign-in at all", program.do("check_update", key=device.key)["update"]["download_refused"], "")
    program.do("download")


@step("8.4", "A newer release that is no security fix needs a running license; the fix behind it stays available")
def expired_newer_release(w: World):
    import company as c
    company = c.Company("second")
    company.publish("1.0.0", b"a" * 5000)
    device = Device(w, company=company)
    device.signed_in()
    company.publish("1.0.1", b"b" * 5000, security=True)
    company.expire(device.hwid)
    company.publish("1.1.0", b"c" * 5000)
    program = device.start()
    update = program.do("check_update")["update"]
    expect("without the refused sign-in", (update["version"], update["download_refused"]), ("1.0.1", ""))
    program.refuses("license", "AuthError", "SUBSCRIPTION_EXPIRED", key=device.key)
    update = program.do("check_update")["update"]
    expect("after the refused sign-in", (update["version"], update["download_refused"]), ("1.0.1", ""))
    program.do("download")


# the network

def bad_network(w: World, mode: str, name: str) -> None:
    device = Device(w, timeout=1)
    device.signed_in()
    device.gate.mode = mode
    program = device.start()
    started = time.monotonic()
    if name == "NetworkError":
        expect("offline", program.do("license", key=device.key)["offline"], True)
    else:
        program.refuses("license", name, key=device.key)
        expect("signed in", program.do("status")["authenticated"], False)
    program.refuses("check_update", name)
    if time.monotonic() - started > 20:
        raise Wrong("two calls with a time limit of 1 second took longer than 20 seconds")
    fresh = Device(w, timeout=1)
    fresh.gate.mode = mode
    fresh.start().refuses("license", name, key=device.key)


@step("N.1", "No connection: the pass helps, and without a pass it is a NetworkError")
def net_down(w: World):
    bad_network(w, "down", "NetworkError")


@step("N.2", "A server that accepts and stays silent, or sends one byte now and then, does not hold the program up")
def net_silent(w: World):
    bad_network(w, "silent", "NetworkError")
    bad_network(w, "trickle", "NetworkError")


@step("N.3", "An answer without end is cut off")
def net_endless(w: World):
    bad_network(w, "endless", "NetworkError")


@step("N.4", "HTTP 502 is a NetworkError; a redirect is one too and is not followed")
def net_error(w: World):
    import company as c
    bad_network(w, "error", "NetworkError")
    target = c.Gate(w.server.port)
    w.gates.append(target)
    device = Device(w)
    device.gate.redirect_to, device.gate.mode = target.url, "redirect"
    device.start().refuses("license", "NetworkError", key=w.company.license_key())
    expect("requests at the other address", target.seen, [])


@step("N.5", "A sign-in page of a hotel with HTTP 200 is an IntegrityError, never a success, and the pass does not help")
def net_page(w: World):
    bad_network(w, "page", "IntegrityError")


@step("N.6", "Another server that answers in the right form with its own key is an IntegrityError")
def net_impostor(w: World):
    bad_network(w, "impostor", "IntegrityError")


@step("N.7", "http:// is refused except on this computer")
def net_plain_http(w: World):
    program = Program(w.command)
    for address in ("http://license.example.com", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "license"):
        program.refuses("start", "SDKError", config=w.company.config | {"server_url": address}, version="1.0.0", state_dir=str(w.folder / "none"),
                        fingerprint_hex="00")
    program.end()


# offline passes

@step("O.1", "The pass ends at its date, and a clock that was set back does not make it longer")
def pass_ends(w: World):
    device = Device(w)
    device.signed_in()
    device.gate.mode = "down"
    program = device.start(clock=13 * DAY)
    expect("on day 13", program.do("license", key=device.key)["offline"], True)
    program = device.start(clock=15 * DAY)
    program.refuses("license", "NetworkError", offline="expired", key=device.key)
    program = device.start()
    program.refuses("license", "NetworkError", offline="clock_turned_back", key=device.key)
    status = program.do("status")["pass"]
    expect("status", (status["usable"], status["reason"], status["seconds_left"]), (False, "clock_turned_back", 0))
    device.gate.mode = "pass"
    program.do("license", key=device.key)
    expect("after a contact with the server", program.do("status")["pass"]["reason"], "valid")


@step("O.2", "A state file copied to another computer gives no access there")
def pass_copied(w: World):
    device, other = Device(w), Device(w)
    device.signed_in()
    device.stop()
    shutil.copytree(device.folder, other.folder, dirs_exist_ok=True)
    other.gate.mode = "down"
    program = other.start()
    program.refuses("license", "NetworkError", offline="no_pass", key=device.key)
    other.edit_state(hwid=other.hwid)
    program = other.start()
    program.refuses("license", "NetworkError", offline="no_pass", key=device.key)


@step("O.3", "A banned customer loses the pass at the next contact")
def pass_after_ban(w: World):
    device = Device(w)
    program = device.signed_in()
    w.company.ban(device.hwid)
    error = program.ask("check")
    expect("check", (error["ok"], error.get("error", {}).get("name")), (False, "AuthError"))
    device.gate.mode = "down"
    device.start().refuses("license", "NetworkError", offline="no_pass", key=device.key)


@step("O.4", "A typing mistake in the license key does not cost the pass")
def pass_after_typo(w: World):
    device = Device(w)
    device.signed_in()
    program = device.start()
    wrong = device.key[:-1] + ("A" if device.key[-1] != "A" else "B")
    error = program.ask("license", key=wrong)
    expect("wrong key", error["ok"], False)
    expect("pass", program.do("status")["pass"]["reason"], "valid")


@step("O.5", "Without a new contact the time already seen is remembered over restarts")
def time_is_remembered(w: World):
    device = Device(w)
    device.signed_in()
    device.gate.mode = "down"
    device.start(clock=10 * DAY).do("license", key=device.key)
    device.start(clock=5 * DAY).refuses("license", "NetworkError", offline="clock_turned_back", key=device.key)
    expect("on day 11", device.start(clock=11 * DAY).do("license", key=device.key)["offline"], True)


@step("O.6", "When the program runs on after the pass ended, access is withdrawn", needs="heartbeat")
def pass_ends_while_running(w: World):
    device = Device(w)
    program = device.signed_in(heartbeat=0.3)
    device.gate.mode = "down"
    program.do("clock", offset=15 * DAY)
    give_up = time.monotonic() + 30
    while not program.do("status")["invalid"]:
        if time.monotonic() > give_up:
            raise Wrong("access was not withdrawn within 30 seconds")
        time.sleep(0.2)
    status = program.do("status")
    expect("reason", (status["invalid"], status["authenticated"]), (["OFFLINE_EXPIRED"], False))


@step("O.7", "A connection that breaks in the middle of a sign-in costs neither the pass nor the next sign-in")
def broken_sign_in(w: World):
    device = Device(w)
    device.signed_in()
    for mode in ("calls-down", "answers-lost"):
        for again in ("check", "license"):
            what = f"{mode}, then {again}"
            program = device.start()
            device.gate.mode = mode
            expect(f"{what}: offline", program.do("license", key=device.key)["offline"], True)
            expect(f"{what}: still offline", program.do("check")["offline"], True)
            device.gate.mode = "pass"
            user = program.do("check") if again == "check" else program.do("license", key=device.key)
            expect(f"{what}: when the connection is back", (user["offline"], user["level"]), (False, 2))
            status = program.do("status")
            expect(f"{what}: status", (status["authenticated"], status["pass"]["reason"]), (True, "valid"))


# state on the disk

@step("D.1", "The state file has the common form and holds no license key")
def state_form(w: World):
    device = Device(w)
    device.signed_in()
    device.stop()
    state = device.state()
    expect("format", (state["format"], state["app_id"], state["hwid"]), ("wardfix/state/v1", w.company.app_id, device.hwid))
    expect("fields", {"installation", "offline_pass", "latest_seen"} <= set(state), True)
    expect("license key in the file", device.key in device.state_file.read_text("utf-8"), False)
    if os.name != "nt":
        expect("access rights", (device.state_file.stat().st_mode & 0o777, device.state_file.parent.stat().st_mode & 0o777), (0o600, 0o700))


@step("D.2", "A damaged state file is no reason to stop")
def state_damaged(w: World):
    device = Device(w)
    device.signed_in()
    device.stop()
    good = device.state_file.read_bytes()
    for bad in (b"", b"{", good[:200], b"[]", b"\x00" * 300, good.replace(b"wardfix/state/v1", b"wardfix/state/v9"), b"[" * 200_000,
                json.dumps({"format": "wardfix/state/v1", "app_id": w.company.app_id, "hwid": device.hwid, "installation": 7, "latest_seen": "x",
                            "key_changes": [1], "installed_sequence": -1, "offline_pass": {"pass": None}, "update": [], "report": ""}).encode()):
        device.state_file.write_bytes(bad)
        expect("sign-in", device.start().do("license", key=device.key)["offline"], False)
        device.stop()
    expect("format afterwards", device.state()["format"], "wardfix/state/v1")


@step("D.3", "A folder that cannot be written is no reason to stop")
def state_not_writable(w: World):
    device = Device(w)
    device.folder.rmdir()
    device.folder.write_bytes(b"a file where the folder should be")
    device.key = w.company.license_key()
    program = device.start()
    program.do("license", key=device.key)
    status = program.do("status")
    expect("status", (status["state_ok"], status["pass"]["reason"]), (False, "valid"))


@step("D.4", "Two copies of the program at once keep one good state file")
def two_copies(w: World):
    w.published_fix()
    device = Device(w)
    first = device.signed_in()
    second, device.program = device.program, None
    second = device.start()
    second.do("license", key=device.key)
    for _ in range(5):
        for program in (first, second):
            program.do("check")
            program.do("check_update")
    second.do("report", state="installed")
    first.do("close")
    first.end()
    expect("highest installed", device.state().get("installed_sequence", 0) >= w.fix.sequence, True)


@step("D.5", "forget removes the pass and the token, but not the number of the installed release")
def forget(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    program.do("report", state="installed")
    program.do("forget")
    program.do("close")
    state = device.state()
    expect("what is left", ("installation" in state, "offline_pass" in state, state["installed_sequence"]), (False, False, w.fix.sequence))


# downloads

@step("U.1", "A download that was interrupted goes on where it stopped, also after a crash of the program")
def resume(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    with external(w, w.new) as files:
        program.do("check_update")
        files.cut_after = 100_000
        program.refuses("download", "NetworkError")
        device.stop(crash=True)
        program = device.start()
        program.do("license", key=device.key)
        program.do("check_update")
        expect("file", sha256_of(program.do("download")["path"]), hashlib.sha256(w.new).hexdigest())
        expect("ranges asked for", files.ranges[0], "")
        if not (files.ranges[-1].startswith("bytes=") and files.ranges[-1].endswith("-")):
            raise Wrong(f"the second attempt should ask only for the rest, but asked for {files.ranges[-1]!r}")


@contextlib.contextmanager
def external(w: World, content: bytes):
    """The company keeps the file on a server of its own."""
    import company as c
    files = c.FileServer(content)
    try:
        with w.company.lie(lambda offer: offer and offer | {"download": {"url": files.url, "expires_at": None}}):
            yield files
    finally:
        files.close()


@step("U.2", "A piece left from an earlier attempt that does not fit is thrown away, and the file is fetched once more")
def bad_piece(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    with external(w, w.new) as files:
        program.do("check_update")
        good, files.content = files.content, b"x" * len(files.content)
        files.cut_after = 100_000
        program.refuses("download", "NetworkError")
        files.content = good
        expect("file", sha256_of(program.do("download")["path"]), hashlib.sha256(w.new).hexdigest())


@step("U.3", "Another server may send the download on, but only to an allowed address; the license server may not")
def redirects(w: World):
    import company as c
    w.published_fix()
    device = Device(w)
    program = device.signed_in()
    with external(w, w.new) as files:
        second = c.FileServer(w.new)
        try:
            program.do("check_update")
            files.move_to = "http://files.example.com/setup.exe"
            program.refuses("download", "UpdateError", "BAD_LINK")
            files.move_to = files.url
            program.refuses("download", "UpdateError", "BAD_LINK")
            files.move_to = second.url
            expect("file", sha256_of(program.do("download")["path"]), hashlib.sha256(w.new).hexdigest())
        finally:
            second.close()
    device = Device(w)
    program = device.signed_in()
    program.do("check_update")
    device.gate.redirect_to, device.gate.file_mode = second.url, "redirect"
    program.refuses("download", "UpdateError", "BAD_LINK")


@step("U.4", "A download link that ran out is renewed once; a withdrawn release is not")
def renewed_link(w: World):
    import company as c
    company = c.Company("third")
    company.publish("1.0.0", b"a" * 5000)
    release = company.publish("1.0.1", b"b" * 5000)
    device = Device(w, company=company)
    program = device.signed_in()
    program.do("check_update")
    with server_time(2 * 3600):
        program.do("download")
    second = Device(w, company=company)
    program = second.signed_in()
    program.do("check_update")
    company.withdraw(release)
    program.refuses("download", "UpdateError", "LINK_EXPIRED")


@step("U.5", "A program below the minimum version cannot sign in, but gets the update")
def minimum_version(w: World):
    import company as c
    company = c.Company("fourth")
    company.publish("1.0.0", b"a" * 5000)
    device = Device(w, company=company)
    device.signed_in()
    company.publish("2.0.0", b"b" * 5000)
    company.set(min_version="2.0.0")
    program = device.start()
    program.refuses("license", "UpdateRequiredError", "UPDATE_REQUIRED", key=device.key)
    expect("update", program.do("check_update")["update"]["version"], "2.0.0")
    program.do("download")
    program = device.start("2.0.0")
    program.do("license", key=device.key)
    expect("state at the server", company.update_states(device.hwid), {"2.0.0": ("installed", "")})


@step("U.6", "After a key change only the new key counts, also when a later answer leaves the change out")
def key_change(w: World):
    import company as c
    company = c.Company("fifth")
    company.publish("1.0.0", b"a" * 5000)
    release = company.publish("1.0.1", b"b" * 5000)
    device, late = Device(w, company=company), Device(w, company=company)
    device.signed_in()
    late.signed_in()
    old = company.change_key()
    device.program.refuses("check_update", "UpdateError", "WRONG_KEY")  # still signed with the old key
    company.renew(release)
    expect("update signed with the new key", device.program.do("check_update")["update"]["version"], "1.0.1")
    program = device.start()
    program.do("license", key=device.key)
    with company.lie(lambda offer: company.forged(signer=old, key_id=old.id)(offer) | {"key_id": old.id}, key_changes=[]):
        program.refuses("check_update", "UpdateError", "WRONG_KEY")
    built_later = Device(w, company=company)
    built_later.start(config={"release_public_key": c.b64u(company.key.public)})
    expect("a program built with the new key", built_later.program.do("check_update")["update"]["version"], "1.0.1")


@step("U.7", "A program without a release key says so instead of trusting the server")
def no_release_key(w: World):
    w.published_fix()
    device = Device(w)
    program = device.signed_in(config={"release_public_key": ""})
    program.refuses("check_update", "UpdateError", "NO_RELEASE_KEY")


@step("X.1", "No license key, token or download link appears in what the programs wrote")
def nothing_said(w: World):
    for program in Program.ALL[1:]:  # the first one only ran the vectors, which contain addresses
        text = "".join(program.said)
        for secret in w.secrets:
            if secret in text:
                raise Wrong("a program wrote a license key or an installation token")
        if "/api/v1/download/" in text:
            raise Wrong("a program wrote a download link")


def run_scenario(command: list[str], only: list[str], missing: set[str], verbose: bool) -> tuple[int, list[str], list[str]]:
    done, bad, left_out = 0, [], []
    folder = Path(tempfile.mkdtemp(prefix="wardfix-conformance-"))
    world = World(command, folder)
    try:
        for number, text, fn, needs in STEPS:
            if only and not any(number == o or number.startswith(o + ".") for o in only) and not (number == "3.1" and "6" in {o[:1] for o in only}):
                continue
            if needs in missing:
                left_out.append(f"{number} {text} (the driver says: no {needs})")
                continue
            started = time.monotonic()
            try:
                fn(world)
                done += 1
                problem = ""
            except Wrong as exc:
                problem = str(exc)
            except Exception:  # noqa: BLE001 - a mistake in one step must not hide the others
                problem = "the step itself broke:\n" + traceback.format_exc()
            if problem:
                bad.append(f"{number} {text}\n       {problem}")
            if problem or verbose:
                print(f"  {'BAD ' if problem else 'ok  '} {number:4} {text} ({time.monotonic() - started:.1f} s)", flush=True)
                if problem:
                    print(f"       {problem}", flush=True)
    finally:
        for program in Program.ALL:
            if program.process.poll() is None:
                program.end()
        world.close()
        shutil.rmtree(folder, ignore_errors=True)
    return done, bad, left_out


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--command", required=True, help="starts the driver program of the SDK under test")
    parser.add_argument("--only", action="append", default=[], help="'vectors', a group of steps such as 7, or one step such as 7.3")
    parser.add_argument("-v", "--verbose", action="store_true", help="name every step, not only the bad ones")
    args = parser.parse_args()
    command = split_command(args.command)
    first = Program(command)
    about = first.do("hello")
    print(f"SDK {about['sdk']} {about['sdk_version']} on {about['language']}, {about['platform']}")
    bad: list[str] = []
    if not args.only or "vectors" in args.only:
        count, bad_vectors = run_vectors(first, args.verbose)
        bad += bad_vectors
        print(f"vectors: {count - len(bad_vectors)} of {count} as expected")
        for line in bad_vectors[:50]:
            print("  " + line)
    first.end()
    only = [o for o in args.only if o != "vectors"]
    if (only or not args.only) and not (HERE / "company.py").exists():
        # A copy of the SDKs without the server: the scenario needs a running Wardfix server, the vectors do not.
        print("scenario: not run. It starts a real Wardfix server and runs only in the server's repository; use --only vectors")
        print("RESULT: " + ("vectors as SPEC.md says, scenario not run" if not bad else f"{len(bad)} differences"))
        return 1 if bad else 2
    if only or not args.only:
        done, bad_steps, left_out = run_scenario(command, only, set(about.get("missing", [])), args.verbose)
        bad += bad_steps
        print(f"scenario: {done} of {done + len(bad_steps)} steps as expected" + (f", {len(left_out)} not run" if left_out else ""))
        for line in left_out:
            print("  not run: " + line)
    print("RESULT: " + ("all as SPEC.md says" if not bad else f"{len(bad)} differences"))
    return 1 if bad else 0


def split_command(text: str) -> list[str]:
    """Quotes work the same on every system, and a backslash is an ordinary character."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=False)
    lexer.whitespace_split, lexer.escape, lexer.commenters = True, "", ""
    return list(lexer)


if __name__ == "__main__":
    sys.exit(main())
