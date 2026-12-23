"""Checks the JavaScript SDK. Needs Python's standard library and Node.js; installs and fetches nothing.

    python check.py             runs the unit tests, one file after the other
    python check.py --driver    prints, as its last line, the command for `sdk/conformance/run.py --command`

Exit status: 0 passed, 1 failed, 3 Node.js is not on this computer or too old.

Nothing has to be built. WARDFIX_NODE can name another node program. The types are only checked if WARDFIX_TYPESCRIPT names a
folder in which `npm install --ignore-scripts typescript@5.9.3 @types/node@22.19.21` was run; it is not needed to use the SDK.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLDEST = (22, 15)


def find_node() -> str:
    node = shutil.which(os.environ.get("WARDFIX_NODE") or "node")
    if node is None:
        print("Node.js is not on this computer (no program `node`).")
        sys.exit(3)
    said = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    version = re.fullmatch(r"v(\d+)\.(\d+)\..*", said)
    if version is None or (int(version[1]), int(version[2])) < OLDEST:
        print(f"This Node.js is too old: {said or 'no answer'}. Needed: {OLDEST[0]}.{OLDEST[1]} or later.")
        sys.exit(3)
    print(f"Node.js {said}", flush=True)
    return node


def check_types(node: str, tools: Path) -> bool:
    compiler = tools / "node_modules" / "typescript" / "bin" / "tsc"
    if not compiler.is_file():
        print(f"There is no TypeScript in {tools}")
        return False
    with tempfile.TemporaryDirectory(prefix="wardfix-types-") as name:
        folder, modules = Path(name), Path(name) / "node_modules"
        for package in ("@types/node", "undici-types"):
            shutil.copytree(tools / "node_modules" / package, modules / package)
        (modules / "wardfix-sdk").mkdir()
        for file in ("index.d.ts", "index.d.mts", "index.js", "index.mjs", "package.json"):
            shutil.copy(HERE / file, modules / "wardfix-sdk")
        for file in ("types.mts", "types.cts"):
            shutil.copy(HERE / "test" / file, folder)
        done = subprocess.run([node, str(compiler), "--noEmit", "--strict", "--noUncheckedIndexedAccess", "--target", "es2022", "--lib", "es2023,esnext.disposable",
                               "--module", "node16", "--moduleResolution", "node16", "types.mts", "types.cts"], cwd=folder, timeout=600)
    print("types: " + ("passed" if done.returncode == 0 else "FAILED"))
    return done.returncode == 0


def main() -> int:
    node = find_node()
    if "--driver" in sys.argv[1:]:
        print(f'"{node}" "{HERE / "conformance-driver.js"}"')
        return 0
    tests = sorted(str(file) for file in (HERE / "test").glob("*.test.js"))
    good = subprocess.run([node, "--test", "--test-concurrency=1", *tests], cwd=HERE, timeout=1200).returncode == 0
    tools = os.environ.get("WARDFIX_TYPESCRIPT")
    if tools:
        good = check_types(node, Path(tools)) and good
    else:
        print("types: not checked (WARDFIX_TYPESCRIPT is not set)")
    print("RESULT: " + ("passed" if good else "failed"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
