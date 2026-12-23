"""Checks the Ruby SDK: syntax of every file, then the unit tests. Needs only the Python standard library and Ruby 3.3 or later.

    python check.py             syntax and unit tests, in a temporary folder
    python check.py --driver    only the syntax; the last line is the command for sdk/conformance/run.py --command

Exit status: 0 = passed, 1 = failed, 3 = Ruby (or a part of it that is needed) is not on this computer.
Installs nothing and fetches nothing. Another Ruby than the first one in PATH: set WARDFIX_RUBY to its full path.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLDEST = (3, 3)
# These change what Ruby loads or trusts, and would make the result depend on the computer.
NOT_PASSED_ON = ("RUBYOPT", "RUBYLIB", "BUNDLE_GEMFILE", "WARDFIX_DOMAIN")


def missing(what: str) -> int:
    print(f"NOT RUN: {what}")
    return 3


def run(command: list[str], folder: Path, env: dict[str, str], seconds: int) -> tuple[int, str]:
    try:
        done = subprocess.run(command, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=seconds, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return 1, f"no end after {seconds} seconds"
    except OSError as exc:
        return 127, f"cannot be started: {type(exc).__name__}"
    return done.returncode, done.stdout


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--driver", action="store_true", help="only check the syntax and print the command of the driver")
    args = parser.parse_args()

    ruby = shutil.which(os.environ.get("WARDFIX_RUBY") or "ruby")
    if ruby is None:
        return missing("there is no Ruby on this computer. Ruby 3.3 or later is needed (or set WARDFIX_RUBY to its path).")
    env = {name: value for name, value in os.environ.items() if name.upper() not in NOT_PASSED_ON}
    status, about = run([ruby, "-e", "require 'openssl'; puts [RUBY_VERSION, RUBY_PLATFORM, OpenSSL::VERSION, OpenSSL::OPENSSL_LIBRARY_VERSION]"],
                        HERE, env, 60)
    if status:
        return missing(f"{ruby} does not start, or has no openssl library. It said: {about[-500:]}")
    version, system, binding, library = (about.split("\n") + [""] * 4)[:4]
    if tuple(int(part) for part in version.split(".")[:2]) < OLDEST:
        return missing(f"this is Ruby {version}; 3.3 or later is needed")
    print(f"Ruby {version} ({system}), openssl {binding}, {library}")

    sources = [path for path in sorted(HERE.rglob("*.rb")) if "vendor" not in path.relative_to(HERE).parts] + [HERE / "wardfix.gemspec"]
    for path in sources:
        status, said = run([ruby, "-wc", str(path)], HERE, env, 60)
        if status:
            print(f"FAILED: {path.relative_to(HERE)}\n{said}")
            return 1
        if said.strip() != "Syntax OK":
            print(f"warning: {path.relative_to(HERE)}\n{said}")
    print(f"syntax: {len(sources)} files without errors")
    if args.driver:
        print(f'"{ruby}" "{HERE / "conformance_driver.rb"}"')
        return 0

    status, _ = run([ruby, "-e", "require 'minitest'"], HERE, env, 60)
    if status:
        return missing('the gem "minitest" is not there. It comes with Ruby; some Linux distributions have it as a package of its own.')
    with tempfile.TemporaryDirectory(prefix="wardfix-ruby-", ignore_cleanup_errors=True) as folder:
        copy = Path(folder) / "sdk"
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("vendor", ".bundle", "pkg", "__pycache__", "sdk-config.json"))
        env["WARDFIX_STATE_DIR"] = str(Path(folder) / "state")
        vectors = HERE.parent / "conformance" / "vectors.json"
        if vectors.is_file():
            env["WARDFIX_VECTORS"] = str(vectors)
        status, said = run([ruby, str(copy / "test" / "all.rb")], copy, env, 900)
    print(said)
    print("PASSED: unit tests" if status == 0 else f"FAILED: unit tests (exit status {status})")
    if not vectors.is_file():
        print("The vectors were left out: sdk/conformance/vectors.json is not here.")
    return 0 if status == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
