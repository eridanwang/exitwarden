#!/usr/bin/env python3
"""Build the release files of exitwarden from a clean git checkout.

    python3 tools/release.py [--out DIR]

Writes into DIR (default: dist/ at the top of the repository):

    exitwarden-<version>.tar.gz   the tracked files of HEAD, under the directory exitwarden-<version>/
    SHA256SUMS                    its SHA-256, in the format `sha256sum -c` reads
    RELEASE_NOTES.md              the version's entry from CHANGELOG.md

It refuses to build when the working tree has changes, when HEAD carries a tag that is not
v<version>, or when CHANGELOG.md has no entry for the version. The archive is reproducible: the
same commit gives the same bytes (git archive takes file times from the commit, and gzip is
written without a name or time).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def git(*args: str) -> str:
    result = subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True)
    if result.returncode:
        sys.exit(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def version() -> str:
    with open(os.path.join(REPO, "exitwarden", "__init__.py"), encoding="utf-8") as f:
        found = re.search(r'^__version__ = "([^"]+)"$', f.read(), re.M)
    if not found:
        sys.exit("exitwarden/__init__.py has no __version__")
    return found.group(1)


def release_notes(ver: str) -> str:
    with open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8") as f:
        text = f.read()
    found = re.search(rf"^## {re.escape(ver)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not found:
        sys.exit(f"CHANGELOG.md has no entry for {ver}")
    return f"# exitwarden {ver}\n\n{found.group(1).strip()}\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the release files of exitwarden.")
    parser.add_argument("--out", default=os.path.join(REPO, "dist"), help="output directory")
    out = parser.parse_args().out
    ver = version()
    if git("status", "--porcelain", "--untracked-files=no").strip():
        sys.exit("the working tree has changes; commit or stash them first")
    tags = git("tag", "--points-at", "HEAD").split()
    if tags and f"v{ver}" not in tags:
        sys.exit(f"HEAD is tagged {', '.join(tags)}, but the version is {ver}")
    notes = release_notes(ver)
    os.makedirs(out, exist_ok=True)
    name = f"exitwarden-{ver}.tar.gz"
    tar = subprocess.run(["git", "-C", REPO, "archive", "--format=tar", f"--prefix=exitwarden-{ver}/", "HEAD"],
                         capture_output=True, check=True).stdout
    path = os.path.join(out, name)
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
        packed.write(tar)
    with open(path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        f.write(f"{digest}  {name}\n")
    with open(os.path.join(out, "RELEASE_NOTES.md"), "w", encoding="utf-8") as f:
        f.write(notes)
    print(f"{path}\n{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
