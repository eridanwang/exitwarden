"""Running commands and controlling systemd services on this host, with the general helpers next
to them: the architecture, the root check, the package's location and writing a file.

Other modules call these as attributes of this module at the time of use (`host.run`), so that
the regression suite can stand in for the host's commands.
"""

from __future__ import annotations

import os
import platform
import subprocess

from .log import get_logger

_log = get_logger("host")


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run(cmd: list[str], check: bool = False, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a command. One that does not exist, times out or cannot be executed gives a made-up
    result with a non-zero return code instead of an exception, so callers such as the status
    queries and the config check keep working on a host without systemd or under heavy load.

    Each of those cases also logs a WARNING, which carries the request ID: the return codes 127,
    124 and 126 alone do not say what went wrong."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)
    except FileNotFoundError:
        _log.warning("Command not found: %s", cmd[0])
        return subprocess.CompletedProcess(cmd, 127, "", f"Command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        _log.warning("Command timed out after %ss: %s", timeout, " ".join(cmd))
        return subprocess.CompletedProcess(
            cmd, 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}")
    except OSError as e:  # for example "Exec format error" from a binary for another architecture
        _log.warning("Cannot execute %s: %s", cmd[0], e)
        return subprocess.CompletedProcess(cmd, 126, "", f"Cannot execute {cmd[0]}: {e}")


def detect_arch() -> str:
    """The architecture as mihomo's release assets name it: arm64, amd64, armv7, armv6 or 386."""
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m.startswith("armv6"):
        # Pi Zero, Zero W and Pi 1 are ARMv6. An armv7 binary contains ARMv7 instructions and dies
        # there with SIGILL (illegal instruction), so they need the armv6 asset.
        return "armv6"
    if m.startswith("armv7") or m in ("armv8l", "armhf", "arm"):
        # armv8l is a 32-bit userland on a 64-bit kernel (a Pi 4 or CM4 running a 32-bit system);
        # armhf is Debian's ARMv7 baseline.
        return "armv7"
    if m in ("i386", "i486", "i586", "i686", "x86"):
        return "386"
    # The target is the Raspberry Pi, so an unknown machine type is taken for arm64; the `-v` run
    # in mihomo.binary_ok stops a binary that does not match.
    return "arm64"


def package_dir() -> str:
    """The directory that contains the running exitwarden package (exitwarden/ and web/ are in
    it). The systemd units take it as WorkingDirectory and PYTHONPATH, so that the services import
    exitwarden from wherever `python3 -m exitwarden install` was run, not only /opt/exitwarden."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# Sandboxing for exitwarden's own services (the panel, the watchdog, the subscription update).
# They run as root and have to call systemctl, sysctl, nft and ip and write under /etc, so the
# file system stays writable and /proc/sys too; what they never need is taken away: loading kernel
# modules, the kernel log, cgroup changes, the clock, the host name, realtime scheduling,
# set-user-id files, other personalities, non-native system calls, and socket families other
# than local, IP and netlink. ProtectHome is not set, so that a deployment run from a home
# directory keeps working.
SERVICE_HARDENING = """NoNewPrivileges=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
"""


def write_text(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def write_if_changed(path: str, content: str) -> bool:
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == content:
                return False
    except OSError:
        pass
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return True


def service_action(name: str, action: str, log=print) -> subprocess.CompletedProcess:
    r = run(["systemctl", action, name])
    if r.returncode != 0 and (r.stderr.strip()):
        log(f"systemctl {action} {name}: {r.stderr.strip()}")
    return r


def enable_start(name: str, log=print) -> None:
    service_action(name, "enable", log)
    service_action(name, "restart", log)


def wait_active(name: str, timeout: float = 6.0, settle: float = 1.5) -> bool:
    """Poll `systemctl is-active` until the unit is active or `timeout` seconds have passed
    (binding its ports after a restart takes a moment).
    A unit of Type=simple reports active as soon as its process exists, also when that process is
    about to exit (a port already in use, for instance). The unit therefore counts as started only
    if it is still active `settle` seconds after it first was."""
    import time
    deadline = time.time() + timeout
    while True:
        if run(["systemctl", "is-active", name]).stdout.strip() == "active":
            time.sleep(settle)
            return run(["systemctl", "is-active", name]).stdout.strip() == "active"
        if time.time() >= deadline:
            return False
        time.sleep(0.4)


def service_status(name: str) -> dict:
    active = run(["systemctl", "is-active", name]).stdout.strip()
    enabled = run(["systemctl", "is-enabled", name]).stdout.strip()
    return {"active": active, "enabled": enabled}


def journal(name: str, lines: int = 30) -> str:
    return run(["journalctl", "-u", name, "-n", str(lines), "--no-pager"]).stdout
