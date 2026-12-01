#!/usr/bin/env python3
"""The network lab: exitwarden against a real mihomo, inside a sandbox that cannot reach the host.

Run it as an unprivileged user, from anywhere:

    python3 tests/netlab/run.py            # every scenario
    python3 tests/netlab/run.py --list     # their names
    python3 tests/netlab/run.py NAME ...   # only these

What happens:

 1. The pinned mihomo release is downloaded into `.netlab/` at the top of the repository (once)
    and checked against the SHA-256 in `exitwarden.mihomo` on every run.
 2. The script starts itself again inside new user, network, mount, PID, UTS and IPC namespaces.
    In there it is root over interfaces, routes and firewall tables that exist only in the
    sandbox, and an ordinary user towards everything of the host: the kernel refuses changes to
    the host's network, its settings and its system files.
 3. Inside, a tmpfs becomes /tmp and holds everything the lab writes; every other file system is
    remounted read-only. When the script ends, the kernel removes the namespaces together with
    every process, interface, firewall table and file in them.

The exit status is 0 when every check passed.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CACHE = os.path.join(REPO, ".netlab")
LAB = "/tmp/lab"

sys.path[:0] = [HERE, REPO]


def mihomo_archive() -> str:
    """Path of the pinned mihomo release in the cache, fetched on first use, verified every time."""
    from exitwarden import host, mihomo
    arch = host.detect_arch()
    if arch not in mihomo.PINNED_SHA256:
        sys.exit(f"the lab needs a mihomo release with a pinned checksum, and there is none for {arch}")
    url, _version = mihomo.pinned_url(arch)
    path = os.path.join(CACHE, os.path.basename(url))
    if not os.path.exists(path):
        os.makedirs(CACHE, exist_ok=True)
        print(f"downloading {url}", flush=True)
        part = path + ".part"
        with urllib.request.urlopen(url, timeout=300) as response, open(part, "wb") as f:
            shutil.copyfileobj(response, f)
        os.replace(part, path)
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != mihomo.PINNED_SHA256[arch]:
        os.remove(path)
        sys.exit(f"{path} did not match the pinned SHA-256 and was removed; run again to fetch it afresh")
    return path


def enter_sandbox(archive: str, arguments: list) -> None:
    """Replace this process with a copy of the script running inside fresh namespaces."""
    if os.geteuid() == 0:
        sys.exit("run the lab as an unprivileged user: its sandbox is built from user namespaces, and "
                 "that is what keeps it away from the host (as root: runuser -u USER -- python3 ...)")
    os.execvp("unshare", [
        "unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--mount-proc",
        "--kill-child", "--uts", "--ipc", "--",
        sys.executable, "-I", "-B", os.path.abspath(__file__), "--inside", archive, *arguments])


def mount_points() -> list:
    points = []
    with open("/proc/self/mountinfo", encoding="utf-8") as f:
        for line in f:
            points.append(line.split()[4].encode().decode("unicode_escape"))
    return points


def seal_filesystem() -> None:
    """Give the lab its own /tmp and /run and make everything inherited from the host read-only.
    /proc stays writable for the network settings of the lab's namespaces, which is all of
    /proc/sys that the sandbox may write; /dev and /sys are left as they are."""
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=1777", "tmpfs", "/tmp"], check=True)
    for point in mount_points():
        if point == "/tmp" or point.split("/")[1] in ("proc", "dev", "sys"):
            continue
        subprocess.run(["mount", "-o", "remount,bind,ro", point], capture_output=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/run"], check=True)
    for path in {REPO, os.environ.get("HOME") or REPO}:
        if os.access(path, os.W_OK):
            sys.exit(f"{path} is still writable inside the sandbox; not going on")


def unpack(archive: str) -> str:
    path = os.path.join(LAB, "mihomo")
    with gzip.open(archive, "rb") as source, open(path, "wb") as target:
        shutil.copyfileobj(source, target)
    os.chmod(path, 0o755)
    return path


def inside(archive: str, options) -> int:
    seal_filesystem()
    os.makedirs(LAB)
    import scenarios
    return scenarios.main(unpack(archive), archive, options)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run exitwarden against a real mihomo in an isolated lab.")
    parser.add_argument("--inside", metavar="ARCHIVE", help=argparse.SUPPRESS)
    parser.add_argument("--list", action="store_true", help="print the scenario names and stop")
    parser.add_argument("-v", "--verbose", action="store_true", help="print command output and service logs")
    parser.add_argument("names", nargs="*", metavar="NAME", help="scenarios to run (default: all)")
    options = parser.parse_args()
    if options.list:
        import scenarios
        print("\n".join(scenarios.names()))
        return 0
    if options.inside:
        return inside(options.inside, options)
    enter_sandbox(mihomo_archive(), sys.argv[1:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
