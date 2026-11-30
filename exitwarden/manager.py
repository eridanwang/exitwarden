"""System-level operations: the TUN device, the mihomo download, systemd services, applying the
config, subscriptions, the kill switch, status and self-test, backup and restore, and mihomo's
controller API.

Default paths:
    /usr/local/bin/mihomo          the mihomo binary
    /etc/mihomo/config.yaml        the config rendered by exitwarden
    /etc/exitwarden/state.json     the exitwarden state (nodes, subscriptions, rules, settings)
    /etc/systemd/system/mihomo.service
    /etc/systemd/system/exitwarden-web.service
    /etc/systemd/system/exitwarden-guard.service        kill switch watchdog (only while the kill switch is on)
    /etc/systemd/system/exitwarden-killswitch.service   loads /etc/exitwarden/killswitch.nft at boot (firewall layer)
"""

from __future__ import annotations

import copy
import glob
import gzip
import http.client
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.request
import urllib.error
import urllib.parse

from . import __version__
from .log import get_logger

_log = get_logger("manager")

MIHOMO_BIN = "/usr/local/bin/mihomo"
MIHOMO_DIR = "/etc/mihomo"
MIHOMO_CONFIG = os.path.join(MIHOMO_DIR, "config.yaml")
MIHOMO_SERVICE = "/etc/systemd/system/mihomo.service"
WEBUI_SERVICE = "/etc/systemd/system/exitwarden-web.service"
INSTALL_DIR = "/opt/exitwarden"
CLI_WRAPPER = "/usr/local/bin/exitwarden"      # the `exitwarden` command, written by install.sh
USER_AGENT = "exitwarden/" + __version__
# exitwarden's own file for loading the tun module at boot. Its name never collides with the
# host's /etc/modules-load.d/tun.conf, so uninstalling removes only this file and not a tun entry
# that another VPN depends on.
TUN_MODULE_CONF = "/etc/modules-load.d/exitwarden-tun.conf"

# Serializes apply_config. Render, write and restart act on shared host resources (config.yaml,
# the mihomo service, IP forwarding) and are not atomic, so applies running at the same time
# would interfere. One lock per process covers the panel's concurrent requests; each CLI call is a
# short process of its own, where such a race is unlikely.
_APPLY_LOCK = threading.Lock()

# The version installed when the latest release cannot be looked up or downloaded, and whenever a
# download mirror is used.
PINNED_VERSION = "v1.19.27"
# SHA-256 of the pinned version's .gz for each architecture. A download of that version is
# verified against it; through a mirror it is all that the binary's integrity rests on.
PINNED_SHA256 = {
    "arm64": "87db0c6660a9557a901b5750f997967e71d8c0af07ea1d1dd4d04c28da7f7e6f",
    "amd64": "fb3e34c55844f389ff54679e5a3aec331d5ec38006c20f8dcc476fb47768a58f",
}


# ---------------------------------------------------------------- basics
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
    # in _binary_ok stops a binary that does not match.
    return "arm64"


# ---------------------------------------------------------------- mihomo download
def resolve_download_url(arch: str | None = None, timeout: int = 20) -> tuple[str, str]:
    """Look up the download URL of the latest mihomo release through the GitHub API.
    Returns (url, version).

    The asset taken is mihomo-linux-<arch>-vX.X.X.gz; the compatible and go12 variants are skipped.
    """
    arch = arch or detect_arch()
    api = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    req = urllib.request.Request(api, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    prefix = f"mihomo-linux-{arch}-v"
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if (name.startswith(prefix) and name.endswith(".gz")
                and "compatible" not in name and "go12" not in name):
            return asset["browser_download_url"], data.get("tag_name", "")
    raise RuntimeError(f"The latest release has no {prefix}*.gz asset")


def fallback_url(arch: str | None = None) -> tuple[str, str]:
    arch = arch or detect_arch()
    url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
           f"{PINNED_VERSION}/mihomo-linux-{arch}-{PINNED_VERSION}.gz")
    return url, PINNED_VERSION


def _apply_mirror(url: str, mirror: str) -> str:
    """Put the download mirror's prefix in front of `url`. Only an https mirror whose host does
    not point to a private or local address is accepted: over plain http the binary, which runs
    as root, could be swapped on the way, and a mirror inside the local network would turn the
    download into a probe of, or a request to, internal services (SSRF)."""
    if not mirror:
        return url
    if not mirror.lower().startswith("https://"):
        raise ValueError("The download mirror must start with https://")
    mhost = urllib.parse.urlparse(mirror).hostname or ""
    try:
        _resolve_public(mhost)                 # raises unless the host has a public address
    except ValueError as e:
        raise ValueError(
            f"The download mirror's host must not point to a private or local address ({e})")
    return mirror.rstrip("/") + "/" + url


def _download_to_file(url: str, dest: str, timeout: int = 600, _max_redirects: int = 5) -> None:
    """Download `url` to the file `dest` with the SSRF protection of fetch_text: at every hop the
    host is resolved and checked and the connection is pinned to the public addresses that passed
    (no second lookup, so no DNS rebinding), redirects are followed up to a limit and checked the
    same way, and a body over the size limit is an error.

    urllib's urlopen would resolve the mirror's host a second time and follow redirects to any
    host unchecked. The check in _apply_mirror would then not stop a mirror from reaching internal
    services or a metadata endpoint, or from delivering a binary of its choice, which runs as root.
    """
    # _MAX_BIN_BYTES is defined further down, before anything calls this. A larger body is
    # aborted: an oversized file or a compression bomb.
    max_bytes = 2 * _MAX_BIN_BYTES
    for _ in range(_max_redirects + 1):
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("The download URL must start with http(s)://")
        host = parts.hostname or ""
        if not host:
            raise ValueError("The download URL has no host name")
        port = parts.port or (443 if scheme == "https" else 80)
        ips = _resolve_public(host)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, ips, port=port, timeout=timeout,
                                          context=ssl.create_default_context())
        else:
            conn = _PinnedHTTPConnection(host, ips, port=port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                               "Host": _host_header(host, port, scheme)})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError("The download redirect has no Location header")
                url = urllib.parse.urljoin(url, loc)
                continue                  # the next hop is resolved, checked and pinned again
            if resp.status != 200:
                raise ValueError(f"The download returned HTTP {resp.status}")
            total = 0
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("The download exceeds the size limit and was aborted")
                    f.write(chunk)
            return
        finally:
            conn.close()
    raise ValueError("The download URL redirects too many times")


def _download(url: str, dest: str, mirror: str = "", timeout: int = 600) -> None:
    url = _apply_mirror(url, mirror)
    _download_to_file(url, dest, timeout=timeout)


def _sha256(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _binary_ok(path: str) -> bool:
    """Whether the binary works: `-v` runs and prints mihomo's version. A truncated or damaged
    file, or one built for another architecture, does not pass."""
    r = run([path, "-v"], timeout=15)
    return r.returncode == 0 and ("Mihomo" in r.stdout or "Meta" in r.stdout)


_MAX_BIN_BYTES = 200 * 1024 * 1024     # unpacked size limit; keeps a compression bomb off the disk


def install_mihomo(mirror: str = "", log=print) -> str:
    """Download mihomo, verify it and install it atomically as MIHOMO_BIN. Returns the version, or
    'existing' when a working binary is already in place.

    Safeguards:
      * A mirror must be https and is not trusted: through a mirror only the pinned version, the
        one with a built-in SHA-256, is installed. On an architecture without a built-in checksum
        (armv7, for example) a mirror is refused, so it cannot deliver a binary of its choice.
      * The pinned version is checked against its SHA-256. A download that cannot be checked is
        reported as relying on TLS and the `-v` run alone.
      * The download goes to a unique file made by mkstemp (O_EXCL), which rules out a symlink
        planted under a fixed name in /tmp and a collision between two runs.
      * Unpacking stops at a size limit (compression bomb), and the binary is written to a
        temporary file that os.replace then moves into place.
    """
    if os.path.exists(MIHOMO_BIN):
        if _binary_ok(MIHOMO_BIN):
            log(f"{MIHOMO_BIN} is already installed and works, skipping the download")
            return "existing"
        log(f"{MIHOMO_BIN} does not run (it may be damaged), downloading it again")

    arch = detect_arch()
    log(f"Detected architecture: {arch}")

    if mirror:
        if arch not in PINNED_SHA256:
            raise RuntimeError(
                f"There is no built-in checksum for the {arch} architecture, so a download through "
                "a mirror cannot be verified. Clear the download mirror to download from GitHub "
                "directly, or install mihomo by hand as /usr/local/bin/mihomo.")
        url, ver = fallback_url(arch)
        log(f"Using the download mirror with the pinned version {ver} "
            "(its SHA-256 will be verified)")
    else:
        try:
            url, ver = resolve_download_url(arch)
            log(f"Latest version: {ver}")
        except (urllib.error.URLError, urllib.error.HTTPError, RuntimeError, OSError) as e:
            log(f"Could not look up the latest version ({e}), "
                f"falling back to the pinned version {PINNED_VERSION}")
            url, ver = fallback_url(arch)

    fd, gz = tempfile.mkstemp(prefix="mihomo-", suffix=".gz")
    os.close(fd)
    tmp_bin = MIHOMO_BIN + ".new"
    try:
        log(f"Downloading {url}")
        try:
            _download(url, gz, mirror=mirror)
        except Exception as e:
            if mirror:
                raise                              # a failing mirror is not silently bypassed
            log(f"Download failed ({e}), trying the pinned version {PINNED_VERSION}")
            url, ver = fallback_url(arch)
            _download(url, gz, mirror=mirror)

        if ver == PINNED_VERSION and arch in PINNED_SHA256:
            got = _sha256(gz)
            if got != PINNED_SHA256[arch]:
                raise RuntimeError("Download verification failed: SHA-256 mismatch (expected "
                                   f"{PINNED_SHA256[arch][:12]}..., got {got[:12]}...). Aborted, "
                                   "because the file may have been replaced.")
            log("SHA-256 verified")
        else:
            log("Note: this download was not compared against a SHA-256; it relies on GitHub's TLS "
                "and on the check that the binary runs")

        log("Unpacking and installing")
        total = 0
        with gzip.open(gz, "rb") as fin, open(tmp_bin, "wb") as fout:
            while True:
                chunk = fin.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_BIN_BYTES:
                    raise RuntimeError("Unpacking aborted: the unpacked size exceeds the limit, "
                                       "so the file looks abnormal")
                fout.write(chunk)
    except Exception:
        if os.path.exists(tmp_bin):
            os.remove(tmp_bin)
        raise
    finally:
        if os.path.exists(gz):
            os.remove(gz)

    os.chmod(tmp_bin, 0o755)
    if not _binary_ok(tmp_bin):
        r = run([tmp_bin, "-v"], timeout=15)
        os.remove(tmp_bin)
        raise RuntimeError("The downloaded binary does not run (it may be damaged or built for "
                           f"another architecture): {r.stderr.strip()}")
    os.replace(tmp_bin, MIHOMO_BIN)       # atomic
    log(run([MIHOMO_BIN, "-v"]).stdout.strip())
    return ver


# ---------------------------------------------------------------- TUN
def ensure_tun(log=print) -> bool:
    run(["modprobe", "tun"])
    try:
        with open(TUN_MODULE_CONF, "w") as f:
            f.write("tun\n")
    except OSError as e:
        log(f"Could not write the file that loads the tun module at boot: {e}")
    ok = os.path.exists("/dev/net/tun")
    log("The TUN device is ready" if ok
        else "/dev/net/tun was not found (a container may not provide it)")
    return ok


# ---------------------------------------------------------------- config
def write_config(text: str) -> None:
    os.makedirs(MIHOMO_DIR, exist_ok=True)
    # A config.yaml that exitwarden did not generate (kept by the user or the distribution) is
    # copied to config.yaml.exitwarden-bak once, so that overwriting it does not lose it.
    if os.path.exists(MIHOMO_CONFIG):
        bak = MIHOMO_CONFIG + ".exitwarden-bak"
        try:
            with open(MIHOMO_CONFIG, "r", encoding="utf-8") as f:
                head = f.read(256)
            if "exitwarden" not in head and not os.path.exists(bak):
                shutil.copy2(MIHOMO_CONFIG, bak)
        except OSError:
            pass
    # Written to a unique temporary file inside MIHOMO_DIR and then moved into place. The panel
    # and the subscription timer are separate processes and would overwrite each other's file
    # under one fixed .tmp name; the same directory keeps os.replace atomic (one file system).
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=MIHOMO_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)          # node passwords and the controller secret: root only
        os.replace(tmp, MIHOMO_CONFIG)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


_LOG_MESSAGE_RE = re.compile(r'\bmsg=("(?:[^"\\]|\\.)*"|\S+)')


def _mihomo_messages(output: str) -> str:
    """mihomo's output reduced to what it says, one message per line. A log line carries its
    message as msg="...", quoted and escaped the way Go's %q does it, behind a timestamp and a
    level; a line in another shape is kept as it is."""
    messages = []
    for line in (output or "").splitlines():
        m = _LOG_MESSAGE_RE.search(line)
        if not m:
            messages.append(line)
            continue
        value = m.group(1)
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError:               # an escape that JSON does not have, such as \x1b
                value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        messages.append(value)
    return "\n".join(messages)


def test_config(text: str | None = None) -> tuple[bool, str]:
    """Check a config with `mihomo -t`: the given text, or the config on disk when there is none.
    Returns (accepted, what mihomo said)."""
    if not os.path.exists(MIHOMO_BIN):
        return False, "mihomo is not installed"
    tmp = None
    try:
        # mihomo's home directory is always MIHOMO_DIR, so the geodata already downloaded there is
        # used instead of being fetched again for every check. A candidate text is passed with -f
        # from a private temporary directory that is removed afterwards, which leaves no copy of
        # the node passwords and the controller secret behind.
        os.makedirs(MIHOMO_DIR, exist_ok=True)
        cmd = [MIHOMO_BIN, "-d", MIHOMO_DIR, "-t"]
        if text is not None:
            tmp = tempfile.mkdtemp(prefix="exitwarden-")
            candidate = os.path.join(tmp, "config.yaml")
            with open(candidate, "w", encoding="utf-8") as f:
                f.write(text)
            cmd += ["-f", candidate]
        r = run(cmd, timeout=120)
        out = _mihomo_messages(r.stdout + r.stderr).strip()
        return (r.returncode == 0 and "test is successful" in out), out
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- systemd
def _write(path: str, content: str) -> None:
    with open(path, "w") as f:
        f.write(content)


def package_dir() -> str:
    """The directory that contains the running exitwarden package (exitwarden/ and web/ are in
    it). The systemd units take it as WorkingDirectory and PYTHONPATH, so that the services import
    exitwarden from wherever `python3 -m exitwarden install` was run, not only /opt/exitwarden."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def install_services(log=print) -> None:
    """Write the systemd units of mihomo and of the panel (exitwarden-web), and reload systemd."""
    # A mihomo.service that is not exitwarden's (the user's or the distribution's) is copied to
    # mihomo.service.exitwarden-bak before it is overwritten; uninstall removes only the unit
    # written here and, unless it purges, puts that copy back. The unit written here is told
    # apart by the word "exitwarden", which its line "Description=mihomo (exitwarden)" carries.
    if os.path.exists(MIHOMO_SERVICE):
        try:
            existing = open(MIHOMO_SERVICE, encoding="utf-8", errors="ignore").read()
            bak = MIHOMO_SERVICE + ".exitwarden-bak"
            if "exitwarden" not in existing and not os.path.exists(bak):
                shutil.copy2(MIHOMO_SERVICE, bak)
                log(f"Backed up the existing mihomo.service to {bak}")
        except OSError:
            pass
    _write(MIHOMO_SERVICE, f"""[Unit]
Description=mihomo (exitwarden)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={MIHOMO_BIN} -d {MIHOMO_DIR}
Restart=on-failure
RestartSec=5
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
""")

    py = sys.executable or "/usr/bin/python3"
    pkg = package_dir()
    # No port in the unit: the web subcommand reads port and listen address from state.json, so
    # a port changed in the panel takes effect with `systemctl restart exitwarden-web`.
    # After=mihomo.service fixes the start order (routing first, then the panel). The panel is
    # reached at a private address, and private ranges always go direct, so access from the LAN
    # does not depend on the TUN device and the panel stays usable for troubleshooting while
    # mihomo is down.
    # Hardening is moderate. The panel runs as root and is exposed to the LAN, but it has to call
    # systemctl and sysctl and write under /etc, so only options that leave those alone are set:
    # NoNewPrivileges (no gaining of privileges) and PrivateTmp (temporary files of its own).
    # ProtectHome would block a development deployment run from /home, and
    # ProtectKernelTunables would make sysctl -w fail.
    _write(WEBUI_SERVICE, f"""[Unit]
Description=exitwarden management panel
After=network.target mihomo.service

[Service]
Type=simple
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden web
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
""")
    run(["systemctl", "daemon-reload"])
    log("Wrote the systemd units")


def install_services_with_timer(hours: int = 12, log=print) -> None:
    install_services(log)
    install_sub_timer(hours, log)


def service_action(name: str, action: str, log=print) -> subprocess.CompletedProcess:
    r = run(["systemctl", action, name])
    if r.returncode != 0 and (r.stderr.strip()):
        log(f"systemctl {action} {name}: {r.stderr.strip()}")
    return r


def enable_start(name: str, log=print) -> None:
    service_action(name, "enable", log)
    service_action(name, "restart", log)


# ---------------------------------------------------------------- applying the config
SYSCTL_FILE = "/etc/sysctl.d/99-exitwarden.conf"


def set_ip_forward(on: bool, log=print) -> None:
    """Set or release the kernel parameters gateway mode needs: IP forwarding, loose reverse-path
    filtering and no ICMP redirects.
    rp_filter=2 (loose) is essential for a transparent gateway: with the TUN proxy the path in
    and the path out differ, and strict filtering would drop the replies.

    ip_forward and rp_filter are global kernel parameters that Docker, Kubernetes, other VPNs and
    software routers depend on too, so they are set only when gateway mode is switched on.
    Switching it off removes exitwarden's own sysctl file and leaves the running values to the
    system and other software. Forcing them back to 0 on every apply, the subscription timer's
    included, would undo forwarding that something else had switched on and cut off containers
    and downstream devices."""
    # Only conf.all.rp_filter is set. The kernel takes max(all, interface) for each interface, so
    # all=2 makes every interface loose, including later ones such as a Docker veth or another
    # VPN. This loosens the whole host, which the asymmetric routing of a transparent gateway
    # requires.
    # No ICMP redirects. While mihomo is not running, a packet from a LAN device is forwarded
    # back out of the interface it arrived on, and the kernel would tell the device to use the
    # real router itself. Devices keep such a redirect for minutes and send that traffic past
    # this host, still after mihomo is back. An interface sends redirects if either its own
    # switch or the one for "all" is on, so every one of them is turned off.
    desired = ("net.ipv4.ip_forward=1\n"
               "net.ipv4.conf.all.rp_filter=2\n"
               "net.ipv4.conf.all.send_redirects=0\n"
               "net.ipv4.conf.default.send_redirects=0\n"
               "net.ipv4.conf.*.send_redirects=0\n")
    try:
        if on:
            cur = ""
            if os.path.exists(SYSCTL_FILE):
                with open(SYSCTL_FILE) as f:
                    cur = f.read()
            if cur != desired:                 # written only when it differs, not on every apply
                with open(SYSCTL_FILE, "w") as f:
                    f.write(desired)
        elif os.path.exists(SYSCTL_FILE):
            os.remove(SYSCTL_FILE)             # only exitwarden's own file; the running values stay
    except OSError as e:
        log(f"Could not persist the kernel parameters for gateway mode: {e}")
    # The running values are set only when gateway mode is switched on. Switching it off calls no
    # sysctl -w, which would break forwarding for Docker and whatever else relies on it.
    if on:
        run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        run(["sysctl", "-w", "net.ipv4.conf.all.rp_filter=2"])
        switches = sorted(glob.glob("/proc/sys/net/ipv4/conf/*/send_redirects"))
        if switches:
            run(["sysctl", "-w"] + [path[len("/proc/sys/"):] + "=0" for path in switches])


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


def apply_config(store, restart: bool = True, log=print) -> tuple[bool, str]:
    """Render the config, check it, write it, restart mihomo and confirm that it really runs, and
    only then touch the host's IP forwarding.
    A config that fails the check is not written, and forwarding is left as it is. A config
    identical to the one on disk is not written again and mihomo is not restarted.
    _APPLY_LOCK serializes the applies of this process, so that two of them cannot interleave
    their render, write and restart.
    A node or user rule that mihomo rejects is left out and named in the returned message (see
    validated_render). The kill switch's watchdog and firewall are brought in line last."""
    with _APPLY_LOCK:
        text = store.render_config()
        current = ""
        if os.path.exists(MIHOMO_CONFIG):
            try:
                with open(MIHOMO_CONFIG, "r", encoding="utf-8") as f:
                    current = f.read()
            except OSError:
                pass
        gw = bool(store.data["settings"].get("gateway_mode"))
        for w in host_conflict_warnings(store.data["settings"]):
            log("Warning: " + w)

        def _commit_forward():
            # IP forwarding for gateway mode is switched on only once mihomo is confirmed to run.
            # Otherwise LAN traffic would be forwarded while no proxy takes it, and leave
            # unproxied or go nowhere. That matters most with restart=False, as in the wizard's
            # first apply. Switching gateway mode off (gw=False) only removes exitwarden's own
            # sysctl file, leaves the running values alone and is safe at any time.
            if not gw:
                set_ip_forward(False, log)
            elif run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active":
                set_ip_forward(True, log)
            else:
                log("Note: mihomo is not running, so IP forwarding for gateway mode is not "
                    "switched on yet. Apply again once mihomo runs.")

        settings = store.data["settings"]
        if text == current:
            # No restart, but the kernel parameters for gateway mode are still brought in line.
            _commit_forward()
            sync_kill_switch(settings, log)
            return True, "The config has not changed, so mihomo was not restarted"
        ok, text, skipped, out = validated_render(store)
        if not ok:
            # Check failed: the config is not written and forwarding stays as it is, so that
            # forwarding is never on without the gateway config in effect.
            _log.warning("The config check failed and nothing was written:\n%s", (out or "")[-500:])
            return False, f"The config check failed and the existing config was kept:\n{out}"
        note = skipped_note(skipped)
        if skipped:
            _log.warning("mihomo rejected %d item(s), applied without them%s", len(skipped), note)
        if text == current:                  # the config on disk already leaves these items out
            _commit_forward()
            sync_kill_switch(settings, log)
            return True, "The config has not changed, so mihomo was not restarted" + note
        if not firewall_wanted(settings):
            remove_firewall(log)             # before the restart: mihomo comes back without its firewall mark
        write_config(text)
        if restart and os.path.exists(MIHOMO_SERVICE):
            r = service_action("mihomo", "restart", log)
            # -t binds no ports: only a real start shows a problem such as a port that is in use
            # (9090, 7890 or 1053).
            if not (r.returncode == 0 and wait_active("mihomo")):
                # mihomo did not come up, so forwarding is not switched on: in gateway mode the
                # traffic would have no running proxy to go through.
                _log.warning("mihomo did not become active after the restart; "
                             "the config has been written")
                return False, ("The config was written, but mihomo did not start. A common cause "
                               "is that the controller, proxy or DNS port is in use (9090, 7890 "
                               "or 1053, for example). Recent log:\n" + journal("mihomo", 12))
            if store.data["nodes"] and not select_exit(settings):
                _log.warning("Could not confirm the selected exit with the mihomo controller")
        _commit_forward()                    # checks that mihomo runs, so restart=False is safe
        # Without a restart the running mihomo still has the previous config, which may lack the
        # mark the firewall rules look for; they are then loaded by a later apply.
        sync_kill_switch(settings, log, load_firewall_now=bool(restart and os.path.exists(MIHOMO_SERVICE)))
        restarted = restart and os.path.exists(MIHOMO_SERVICE)
        return True, "Config applied" + (" (mihomo restarted)" if restarted else "") + note


_MAX_REJECTED = 25
_PROXY_ERROR_RE = re.compile(r"\bproxy (\d+):\s*(.*)")
_RULE_ERROR_RE = re.compile(r"\brules\[(\d+)\]\s*(.*)")


def validated_render(store) -> tuple[bool, str, list, str]:
    """Render the config and check it with mihomo. mihomo names the proxy ("proxy 3: ...") or rule
    ("rules[7] ...") it cannot accept; when that is a node or a user rule, the item is left out
    and the rest is checked again. One unusable entry, such as a subscription node with a cipher
    mihomo does not know, then costs only that entry instead of every later apply.
    Returns (ok, config text, skipped, mihomo output). `skipped` holds one
    {"kind": "node" | "rule", "name", "reason"} per item left out."""
    from . import config_gen
    settings = store.data["settings"]
    nodes = store.nodes_active_first()
    rules = list(store.data["rules"])
    drop_nodes, drop_rules, skipped = set(), set(), []
    while True:
        use_nodes = [n for n in nodes if n.get("id") not in drop_nodes]
        rule_index = [i for i in range(len(rules)) if i not in drop_rules]
        cfg, origin = config_gen.build_config_with_origin(
            use_nodes, [rules[i] for i in rule_index], settings, store.auto_first())
        text = config_gen.dump(cfg)
        ok, out = test_config(text)
        if ok or len(skipped) >= _MAX_REJECTED:
            return ok, text, skipped, out
        m = _PROXY_ERROR_RE.search(out or "")
        if m and int(m.group(1)) < len(origin["proxies"]):
            node_id = origin["proxies"][int(m.group(1))]
            node = next((n for n in use_nodes if node_id and n.get("id") == node_id), None)
            if node is not None:
                drop_nodes.add(node_id)
                skipped.append({"kind": "node", "name": str(node.get("name") or node_id),
                                "reason": m.group(2).strip()[:160]})
                continue
        m = _RULE_ERROR_RE.search(out or "")
        if m and int(m.group(1)) < len(origin["rules"]) and origin["rules"][int(m.group(1))] is not None:
            i = rule_index[origin["rules"][int(m.group(1))]]
            drop_rules.add(i)
            skipped.append({"kind": "rule", "name": str(rules[i].get("value")),
                            "reason": m.group(2).strip()[:160]})
            continue
        return False, text, skipped, out


def skipped_note(skipped: list) -> str:
    """One line for the apply result that names what validated_render left out; "" if nothing."""
    if not skipped:
        return ""
    items = "; ".join(f"{s['kind']} '{s['name']}' ({s['reason']})" for s in skipped)
    return f" — skipped {len(skipped)} item(s) that mihomo rejected: {items}"


# ---------------------------------------------------------------- subscriptions
SUB_SERVICE = "/etc/systemd/system/exitwarden-sub-update.service"
SUB_TIMER = "/etc/systemd/system/exitwarden-sub-update.timer"


# Carrier-grade NAT (CGNAT, RFC 6598). Flags such as is_private do not cover this range, so it is
# refused explicitly.
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _validate_ip(ipstr: str) -> str:
    """Check that a resolved address is not private, local, reserved or CGNAT, and return it; an
    IPv4-mapped IPv6 address is judged and returned as the IPv4 address in it."""
    ip = ipaddress.ip_address(ipstr)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified or ip in _CGNAT):
        raise ValueError("The host must not point to a private, local or reserved address")
    return str(ip)


def _host_header(host: str, port: int, scheme: str) -> str:
    """Value of the Host header: it carries the port unless that is the scheme's default, and an
    IPv6 literal goes in brackets."""
    name = f"[{host}]" if ":" in host else host
    return name if port == (443 if scheme == "https" else 80) else f"{name}:{port}"


def _load_settings(settings: dict | None) -> dict:
    if settings is not None:
        return settings
    from .store import Store
    return Store().data["settings"]


def _is_fake_ip(addr: str, settings: dict) -> bool:
    """Whether `addr` is a placeholder mihomo hands out in fake-ip mode: inside the configured
    range, or inside 198.18.0.0/15, the benchmark range that holds the default one."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    nets = [ipaddress.ip_network("198.18.0.0/15")]
    try:
        nets.append(ipaddress.ip_network(str(settings.get("fake_ip_range") or ""), strict=False))
    except ValueError:
        pass
    return any(ip.version == n.version and ip in n for n in nets)


def _real_addresses(host: str, settings: dict) -> list:
    """The real A records of `host` (and AAAA ones when IPv6 is on) as (family, address) pairs,
    asked from mihomo's resolver through its controller. Raises ValueError if mihomo cannot be
    asked; a name without records gives an empty list."""
    wanted = [("A", 1, socket.AF_INET)]
    if settings.get("ipv6"):
        wanted.append(("AAAA", 28, socket.AF_INET6))
    found, errors = [], []
    for qtype, code, family in wanted:
        try:
            reply = _clash_request(
                "GET", f"/dns/query?name={urllib.parse.quote(host, safe='')}&type={qtype}", settings, timeout=8)
        except Exception as e:
            errors.append(str(e))
            continue
        for answer in (reply.get("Answer") or []) if isinstance(reply, dict) else []:
            if isinstance(answer, dict) and answer.get("type") == code and answer.get("data"):
                found.append((family, str(answer["data"]).strip()))
    if not found and len(errors) == len(wanted):
        raise ValueError(f"Cannot look up the real address of {host} through mihomo: {errors[0]}")
    return found


def _resolve_public(host: str, settings: dict | None = None) -> list[str]:
    """Resolve `host` and return the public addresses to pin a connection to: IPv4 first, without
    duplicates, in the order they were returned.
    Private and reserved addresses are filtered out and never connected to, which is the defence
    against DNS rebinding. The host is refused only when no public address is left. A dual-stack
    host with a public A record and a placeholder or ULA AAAA record (as some CDNs return) is
    therefore not refused over that one address, and the connection can fall back to another
    public address when the first one cannot be reached."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        raise ValueError("The host name cannot be resolved")
    addrs = [(fam, sa[0]) for fam, _, _, _, sa in infos]
    settings = _load_settings(settings)
    if any(_is_fake_ip(addr, settings) for _, addr in addrs):
        # The system resolver is mihomo in fake-ip mode, so these are placeholders, not the host's
        # addresses. The real records are validated and pinned instead; the pinned connection
        # still enters the tunnel and is routed by mihomo, by address.
        addrs = _real_addresses(host, settings)
    v4, v6 = [], []
    rejected = 0
    for fam, addr in addrs:
        try:
            ok = _validate_ip(addr)           # a private or reserved address raises and is skipped
        except ValueError:
            rejected += 1
            continue
        (v4 if fam == socket.AF_INET else v6).append(ok)
    ips = list(dict.fromkeys(v4 + v6))
    if not ips:
        # No public address at all: either every address is private or reserved (rebinding, or a
        # target inside the network; refused), or the name resolved to nothing.
        raise ValueError("The host must not point to a private, local or reserved address"
                         if rejected else "The host name did not resolve to any address")
    return ips


def _create_pinned_sock(ips, port, timeout):
    """Try the validated addresses in order and return the first socket that connects; when none
    does, raise the last error."""
    last = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as e:
            last = e
    raise last or OSError("No address to connect to")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to the validated addresses it was given (a list, tried in order) and never
    resolves the host again, which shuts out DNS rebinding between the check and the connect."""

    def __init__(self, host, ips, **kw):
        super().__init__(host, **kw)
        self._ips = ips if isinstance(ips, list) else [ips]

    def connect(self):
        self.sock = _create_pinned_sock(self._ips, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ips, **kw):
        super().__init__(host, **kw)
        self._ips = ips if isinstance(ips, list) else [ips]

    def connect(self):
        sock = _create_pinned_sock(self._ips, self.port, self.timeout)
        # SNI and certificate verification use the real host name, while the connection goes to
        # the pinned, validated address.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _decode_body(data: bytes) -> str:
    """Decode a subscription response: UTF-8 first, then GB18030 (it covers GBK and GB2312,
    which providers in China often use), and last UTF-8 with replacement characters. Replacing
    keeps damage visible (U+FFFD in the text), where 'ignore' would drop bytes silently and turn
    an encoding problem into a truncated base64 block or a mangled node name."""
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def fetch_text(url: str, timeout: int = 30, max_bytes: int = 8 * 1024 * 1024,
               _max_redirects: int = 5) -> str:
    """Fetch the content of a subscription. This is a server-side request made by a root process,
    so it is guarded against SSRF:

    at every hop the host is resolved and checked, and the connection is pinned to the public
    addresses that passed, so nothing can be resolved differently between the check and the
    connect (DNS rebinding). Redirects are followed up to a limit and each target is checked
    again. A body over the size limit is an error; it is not cut off silently.
    """
    for _ in range(_max_redirects + 1):
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("The subscription URL must start with http(s)://")
        host = parts.hostname or ""
        if not host:
            raise ValueError("The subscription URL has no host name")
        port = parts.port or (443 if scheme == "https" else 80)
        ips = _resolve_public(host)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, ips, port=port, timeout=timeout,
                                          context=ssl.create_default_context())
        else:
            conn = _PinnedHTTPConnection(host, ips, port=port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                               "Host": _host_header(host, port, scheme)})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError("The subscription redirect has no Location header")
                url = urllib.parse.urljoin(url, loc)
                continue                       # the next hop is resolved, checked and pinned again
            if resp.status != 200:
                raise ValueError(f"The subscription returned HTTP {resp.status}")
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("The subscription content exceeds the size limit")
            return _decode_body(data)
        finally:
            conn.close()
    raise ValueError("The subscription URL redirects too many times")


def fetch_sub_nodes(url: str) -> tuple[list, list]:
    """Fetch a subscription and parse it into nodes, without touching the store.
    Returns (nodes, errors).

    Network I/O is kept apart from changing the store, so the panel can fetch while holding
    neither its process lock nor the state lock, and a slow or hanging subscription does not
    freeze every write the panel makes.
    """
    from . import parser
    try:
        text = fetch_text(url)
    except Exception as e:
        _log.warning("Could not fetch the subscription %s: %s", url, e)
        return [], [f"Fetch failed: {e}"]
    try:
        return parser.parse_many(text)
    except Exception as e:                    # no bad data may bring down the scheduled update
        _log.exception("Could not parse the subscription %s", url)
        return [], [f"Parse failed: {e}"]


def refresh_subscription(store, sid: str, log=print) -> tuple[int, list]:
    """Fetch and parse one subscription and replace the nodes that belong to it.
    Returns (number of nodes, errors)."""
    sub = store.get_subscription(sid)
    if not sub:
        return 0, ["The subscription does not exist"]
    nodes, errors = fetch_sub_nodes(sub["url"])
    if not nodes:
        return 0, (errors or ["The subscription has no node that can be parsed (it may have "
                              "returned a login page or nothing, or only protocols that are not "
                              "supported)"])
    n = store.set_subscription_nodes(sid, nodes)
    log(f"Subscription '{sub['name']}' updated with {n} node(s)")
    return n, errors


def install_sub_timer(hours: int = 12, log=print) -> None:
    """Write the service and the timer that update the subscriptions every `hours` hours, then
    enable and start the timer."""
    py = sys.executable or "/usr/bin/python3"
    pkg = package_dir()
    _write(SUB_SERVICE, f"""[Unit]
Description=exitwarden subscription update
After=network-online.target mihomo.service

[Service]
Type=oneshot
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden sub update all --apply
""")
    _write(SUB_TIMER, f"""[Unit]
Description=exitwarden scheduled subscription update

[Timer]
OnBootSec=10min
OnUnitActiveSec={max(1, int(hours))}h

[Install]
WantedBy=timers.target
""")
    run(["systemctl", "daemon-reload"])
    service_action("exitwarden-sub-update.timer", "enable", log)
    service_action("exitwarden-sub-update.timer", "start", log)


# ---------------------------------------------------------------- status and troubleshooting
def dns_conflict_warning(settings: dict | None = None) -> str:
    """A warning when the TUN device hijacks DNS broadly (any:53) while a service that uses port
    53 runs on this host (systemd-resolved, dnsmasq or Pi-hole); '' otherwise.

    With tun_dns_hijack limited to the TUN interface, or empty, port 53 is not taken over and
    there is no warning."""
    hijack = (settings or {}).get("tun_dns_hijack", ["any:53"])
    if not isinstance(hijack, list):
        hijack = ["any:53"]
    if not any(str(h).strip().lower() == "any:53" for h in hijack):
        return ""                                  # :53 is not hijacked broadly: no conflict
    for svc, label in (("systemd-resolved", "systemd-resolved"),
                       ("dnsmasq", "dnsmasq"),
                       ("pihole-FTL", "Pi-hole")):
        if run(["systemctl", "is-active", svc]).stdout.strip() == "active":
            return (f"{label} is running on this host and uses port 53. The TUN setting "
                    "dns-hijack=any:53 takes over the DNS queries of this host and of the LAN, "
                    "which can keep that service from working (Pi-hole would stop blocking ads, "
                    "for example). To keep both, change the TUN DNS hijack setting to the TUN "
                    "interface only, or clear it.")
    return ""


def vpn_conflict_warning() -> str:
    """A warning when this host has a WireGuard or Tailscale tunnel interface; '' otherwise.
    Next to exitwarden's auto-route TUN device such a tunnel can compete for the default route or
    end in a black hole. Only wg* and tailscale* are matched: those are never mihomo's own TUN
    device, so exitwarden's interface cannot set off the warning."""
    r = run(["ip", "-o", "link"], timeout=5)
    if r.returncode != 0:
        return ""
    hits = set()
    for ln in r.stdout.splitlines():
        parts = ln.split(":", 2)              # a line looks like "3: wg0: <...>"
        if len(parts) < 2:
            continue
        name = parts[1].strip().split("@")[0]
        if name.startswith(("wg", "tailscale")):
            hits.add(name)
    if hits:
        return ("This host already has the tunnel interface(s) " + ", ".join(sorted(hits)) +
                ". The TUN device of exitwarden uses auto-route and takes over the default route, "
                "which can interfere with the existing VPN or black-hole traffic. If something "
                "goes wrong, switch off auto-redirect in the settings, or stop the other tunnel "
                "first.")
    return ""


def host_conflict_warnings(settings: dict | None = None) -> list:
    """The warnings about what may conflict with this host's existing setup (a DNS service on
    port 53, another VPN tunnel). apply_config logs them and /api/status returns them, so that a
    conflict found during an unattended apply by the timer also shows in the panel."""
    return [w for w in (dns_conflict_warning(settings), vpn_conflict_warning()) if w]


def service_status(name: str) -> dict:
    active = run(["systemctl", "is-active", name]).stdout.strip()
    enabled = run(["systemctl", "is-enabled", name]).stdout.strip()
    return {"active": active, "enabled": enabled}


def journal(name: str, lines: int = 30) -> str:
    return run(["journalctl", "-u", name, "-n", str(lines), "--no-pager"]).stdout


def current_ip(timeout: int = 8, retries: int = 3) -> str:
    """Look up the exit IP, the public address this host's traffic comes from. Right after mihomo
    has started its connections are not up yet, so the lookup is retried with a growing pause."""
    import time
    last = ""
    for i in range(max(1, retries)):
        try:
            req = urllib.request.Request("https://api.ipify.org",
                                         headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode().strip()
        except Exception as e:
            last = str(e)
            if i + 1 < retries:
                time.sleep(2 * (i + 1))
    _log.warning("Exit IP lookup failed after %s attempt(s): %s", retries, last)
    return f"(lookup failed: {last})"


# ---------------------------------------------------------------- mihomo controller API
def _controller_base(settings: dict) -> str:
    """Base URL of mihomo's controller, which must be a loopback address.

    external_controller can be changed in the panel. A request to an address that is not loopback
    would be SSRF and would send the controller secret there, so every request passes through
    this check: only 127.0.0.1, ::1 and localhost are accepted.
    """
    base = settings.get("external_controller") or "127.0.0.1:9090"
    if not base.startswith("http"):
        base = "http://" + base
    host = urllib.parse.urlparse(base).hostname or ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("The mihomo controller must be on a loopback address (127.0.0.1)")
    return base


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The controller is on loopback and has no reason to redirect. Redirects are not followed, so
    the Bearer secret is never sent on to a redirect target."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CLASH_OPENER = urllib.request.build_opener(_NoRedirect)


def _clash_request(method: str, path: str, settings: dict, body=None, timeout: int = 10):
    url = _controller_base(settings).rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if settings.get("secret"):
        req.add_header("Authorization", "Bearer " + settings["secret"])
    with _CLASH_OPENER.open(req, timeout=timeout) as resp:   # no redirects (see _NoRedirect)
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


def clash_select(group: str, name: str, settings: dict) -> tuple[bool, str]:
    """Switch the proxy group `group` to `name` through the controller. On success the change is
    in effect without a restart."""
    try:
        _clash_request("PUT", f"/proxies/{urllib.parse.quote(group)}",
                       settings, body={"name": name})
        return True, "Switched"
    except Exception as e:
        return False, str(e)


def select_exit(settings: dict, attempts: int = 12, pause: float = 0.5) -> bool:
    """Point the PROXY selector of the running mihomo at its first entry, the place the rendered
    config gives to the exit the state names: the selected node, or AUTO. mihomo keeps the last
    selection made through its controller and restores it at start, and that is another exit
    whenever the choice was made while mihomo was stopped or ran a config without that entry.
    The controller is asked up to `attempts` times, `pause` seconds apart, because it starts
    answering a moment after the service counts as started. Returns whether the selector is on
    that entry."""
    import time
    for attempt in range(max(1, attempts)):
        try:
            group = _clash_request("GET", "/proxies/PROXY", settings, timeout=3)
            names = group.get("all") or []
            if not names:
                return False
            if group.get("now") == names[0] or clash_select("PROXY", names[0], settings)[0]:
                return True
        except Exception:
            pass
        if attempt + 1 < attempts:
            time.sleep(pause)
    return False


DELAY_TEST_URL = "http://www.gstatic.com/generate_204"


def clash_delay(name: str, settings: dict, timeout: int = 5000, url: str = DELAY_TEST_URL) -> int | None:
    """Measure the delay of a node in milliseconds. None on failure."""
    try:
        path = (f"/proxies/{urllib.parse.quote(name, safe='')}/delay"
                f"?timeout={timeout}&url={urllib.parse.quote(url, safe='')}")
        r = _clash_request("GET", path, settings, timeout=timeout / 1000 + 3)
        return r.get("delay")
    except Exception:
        return None


def clash_connections(settings: dict, timeout: int = 5) -> dict | None:
    """A snapshot of the current connections, with the total bytes up and down and the list of
    active connections. None on failure."""
    try:
        return _clash_request("GET", "/connections", settings, timeout=timeout)
    except Exception:
        return None


def clash_close_all(settings: dict) -> bool:
    try:
        _clash_request("DELETE", "/connections", settings)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- kill switch
# The kill switch has two parts outside the mihomo config (see config_gen for the part inside it):
#   * the watchdog service, which checks the exit node and steers the KILL-SWITCH selector;
#   * a firewall table, which keeps traffic from leaving directly while mihomo is not running.
GUARD_SERVICE = "/etc/systemd/system/exitwarden-guard.service"
KILLSWITCH_SERVICE = "/etc/systemd/system/exitwarden-killswitch.service"
NFT_TABLE = "exitwarden"


def killswitch_rules_file() -> str:
    from .store import STATE_DIR
    return os.path.join(STATE_DIR, "killswitch.nft")


def firewall_wanted(settings: dict) -> bool:
    return bool(settings.get("kill_switch")) and bool(settings.get("kill_switch_firewall", True))


def killswitch_ruleset(settings: dict | None = None) -> str:
    """nftables rules of the firewall layer. Packets this host sends or forwards to anything but
    local networks are accepted only if they enter the mihomo tunnel device, carry the mark of
    mihomo's own connections (`routing-mark` in the rendered config), answer a connection that
    was opened from outside, or are NTP. Everything else is rejected, so nothing else leaves
    directly while mihomo is stopped, restarting or has crashed.
    NTP is let through because a Raspberry Pi has no battery-backed clock: with a clock that is
    far off, the TLS handshake to the node fails, and the clock could never be corrected.
    With Cloudflare Tunnel coexistence on, the tunnel's port on the edge ranges is let through as
    well: those ranges are direct for every program while mihomo runs, and a tunnel that is the
    way into this host should not go down with mihomo.
    ICMP redirects from this host are dropped: with gateway mode on they would tell a LAN device
    to send around this host what the rules here have just refused to forward.
    The first two lines make loading the file repeatable."""
    from .config_gen import EDGE_PORT, GUARD_MARK, TUN_DEVICE, _EDGE_DIRECT_CIDRS
    edge = ""
    if (settings or {}).get("cloudflared_coexist"):
        ranges = ", ".join(_EDGE_DIRECT_CIDRS)
        edge = (f"        ip daddr {{ {ranges} }} tcp dport {EDGE_PORT} accept\n"
                f"        ip daddr {{ {ranges} }} udp dport {EDGE_PORT} accept\n")
    return f"""#!/usr/sbin/nft -f
# Generated by exitwarden (kill switch). Change it through the exitwarden settings, not by hand.
table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
    chain wan {{
        oifname "{TUN_DEVICE}" accept
        meta mark {GUARD_MARK:#010x} accept
        ct direction reply accept
        udp dport 123 accept
{edge}        reject with icmpx type admin-prohibited
    }}
    chain egress {{
        oifname "lo" accept
        ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 }} accept
        ip6 daddr {{ ::1, fc00::/7, fe80::/10, ff00::/8 }} accept
        jump wan
    }}
    chain output {{
        type filter hook output priority 0; policy accept;
        icmp type redirect drop
        icmpv6 type nd-redirect drop
        jump egress
    }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
        jump egress
    }}
}}
"""


def _write_if_changed(path: str, content: str) -> bool:
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == content:
                return False
    except OSError:
        pass
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return True


def load_firewall(settings: dict | None = None, log=print) -> bool:
    """Load the firewall table now and have it loaded at every boot before the network is up."""
    nft = shutil.which("nft")
    if not nft:
        log("Kill switch: the nft command is not installed, so direct traffic is not blocked "
            "while mihomo is stopped (install nftables, then apply again)")
        return False
    rules = killswitch_rules_file()
    os.makedirs(os.path.dirname(rules), mode=0o700, exist_ok=True)
    _write_if_changed(rules, killswitch_ruleset(settings))
    r = run([nft, "-f", rules])
    if r.returncode != 0:
        log(f"Kill switch: loading the firewall rules failed: {(r.stderr or r.stdout).strip()}")
        return False
    # Not stopped at shutdown (no Conflicts=shutdown.target): the table stays until the kernel halts.
    unit = f"""[Unit]
Description=exitwarden kill switch firewall (no direct internet traffic outside the proxy)
DefaultDependencies=no
After=local-fs.target
Wants=network-pre.target
Before=network-pre.target mihomo.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft} -f {rules}
ExecStop={nft} delete table inet {NFT_TABLE}

[Install]
WantedBy=sysinit.target
"""
    if _write_if_changed(KILLSWITCH_SERVICE, unit):
        run(["systemctl", "daemon-reload"])
    service_action("exitwarden-killswitch", "enable", log)
    service_action("exitwarden-killswitch", "start", log)
    return True


def remove_firewall(log=print) -> None:
    """Remove the firewall table, its rules file and the unit that loads it. Does nothing, and
    runs no command, when the firewall layer was never set up."""
    rules = killswitch_rules_file()
    if not (os.path.exists(KILLSWITCH_SERVICE) or os.path.exists(rules)):
        return
    if os.path.exists(KILLSWITCH_SERVICE):
        service_action("exitwarden-killswitch", "disable", log)
        service_action("exitwarden-killswitch", "stop", log)
        os.remove(KILLSWITCH_SERVICE)
        run(["systemctl", "daemon-reload"])
    nft = shutil.which("nft")
    if nft:
        run([nft, "delete", "table", "inet", NFT_TABLE])
    if os.path.exists(rules):
        os.remove(rules)


def sync_kill_switch(settings: dict, log=print, load_firewall_now: bool = True) -> None:
    """Bring the watchdog service and the firewall layer in line with the settings. Repeatable;
    with the kill switch off and never set up it runs no command.
    The firewall rules accept mihomo's own traffic by its mark, which mihomo carries only once it
    runs the config rendered with the kill switch on. A caller that has not restarted mihomo with
    that config passes load_firewall_now=False; rules loaded earlier stay loaded either way."""
    if settings.get("kill_switch"):
        py = sys.executable or "/usr/bin/python3"
        pkg = package_dir()
        unit = f"""[Unit]
Description=exitwarden exit-node watchdog (kill switch)
After=mihomo.service
PartOf=mihomo.service

[Service]
Type=simple
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden guard
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""
        if _write_if_changed(GUARD_SERVICE, unit):
            run(["systemctl", "daemon-reload"])
        service_action("exitwarden-guard", "enable", log)
        service_action("exitwarden-guard", "restart", log)
    elif os.path.exists(GUARD_SERVICE):
        service_action("exitwarden-guard", "disable", log)
        service_action("exitwarden-guard", "stop", log)
        os.remove(GUARD_SERVICE)
        run(["systemctl", "daemon-reload"])
    if not firewall_wanted(settings):
        remove_firewall(log)
    elif load_firewall_now:
        load_firewall(settings, log)
    else:
        log("Kill switch: the firewall rules are loaded by the next apply after mihomo has been "
            "restarted with this config")


def kill_switch_status(settings: dict) -> dict:
    """What the panel, `exitwarden status` and the self-test report about the kill switch."""
    if not settings.get("kill_switch"):
        return {"enabled": False}
    from . import guard
    info = {"enabled": True,
            "gate": {guard.OPEN: "open", guard.BLOCKED: "blocked"}.get(guard.gate(settings), "unknown"),
            "watchdog": service_status("exitwarden-guard")["active"] or "unknown"}
    if firewall_wanted(settings):
        info["firewall"] = run(["systemctl", "is-active", "exitwarden-killswitch"]).stdout.strip() or "unknown"
    return info


# ---------------------------------------------------------------- uninstall
def uninstall(purge: bool = False, log=print) -> None:
    # The kill switch goes first: a host must not stay blocked by a firewall table whose proxy is gone.
    sync_kill_switch({"kill_switch": False}, log)
    for svc in ("exitwarden-sub-update.timer", "exitwarden-web", "mihomo"):
        service_action(svc, "disable", log)
        service_action(svc, "stop", log)
    for path in (MIHOMO_SERVICE, WEBUI_SERVICE, SUB_SERVICE, SUB_TIMER):
        if not os.path.exists(path):
            continue
        # mihomo.service is removed only if exitwarden wrote it; a unit that is the user's or the
        # distribution's stays in place.
        if path == MIHOMO_SERVICE:
            try:
                is_ours = "exitwarden" in open(path, encoding="utf-8", errors="ignore").read()
            except OSError:
                is_ours = True
            if not is_ours:
                log("mihomo.service was not written by exitwarden and is left in place")
                continue
        os.remove(path)
        bak = path + ".exitwarden-bak"
        if os.path.exists(bak):
            if purge:
                # A purge deletes everything, so the user's own unit is not put back: the binary
                # and config its ExecStart points to are deleted further down, and the unit would
                # only be left dangling and failed. Its backup is deleted.
                try:
                    os.remove(bak)
                except OSError:
                    pass
            else:
                try:                         # without purge the user's own unit is put back
                    os.replace(bak, path)
                    log(f"Restored the unit that exitwarden had replaced: {path}")
                except OSError:
                    pass
    # Without purge the config.yaml that was backed up when exitwarden took over is put back;
    # otherwise a config the user keeps by hand would still be the generated one afterwards.
    cfg_bak = MIHOMO_CONFIG + ".exitwarden-bak"
    if not purge and os.path.exists(cfg_bak):
        try:
            os.replace(cfg_bak, MIHOMO_CONFIG)
            log(f"Restored the mihomo config that exitwarden had replaced: {MIHOMO_CONFIG}")
        except OSError:
            pass
    # exitwarden's own file that loads tun at boot is removed by an uninstall without purge too,
    # so that the module is not loaded at every boot on exitwarden's account.
    if os.path.exists(TUN_MODULE_CONF):
        try:
            os.remove(TUN_MODULE_CONF)
        except OSError:
            pass
    set_ip_forward(False, log)            # only the sysctl file goes; the running values stay
    run(["systemctl", "daemon-reload"])
    if purge:
        from .store import STATE_DIR
        # The CLI wrapper goes too, or the `exitwarden` command would outlive the purge and point
        # at a deleted installation. /etc/modules-load.d/tun.conf is not removed: it may be the
        # host's own or needed by another VPN, and exitwarden keeps its entry in its own file.
        for path in (MIHOMO_BIN, CLI_WRAPPER):
            if os.path.exists(path):
                os.remove(path)
        shutil.rmtree(MIHOMO_DIR, ignore_errors=True)
        shutil.rmtree(STATE_DIR, ignore_errors=True)  # the state in /etc/exitwarden
        # The standard installation directory /opt/exitwarden goes as well, and last: the modules
        # are already in memory, so deleting the source does not disturb this run. Only
        # INSTALL_DIR is removed, never a git checkout that exitwarden is run from directly.
        shutil.rmtree(INSTALL_DIR, ignore_errors=True)
    log("Uninstalled"
        + (" (with the binary, the config, the state and the installation directory)" if purge
           else " (the state in /etc/exitwarden is kept for a later reinstall)")
        + ". Note: the running values of net.ipv4.ip_forward and rp_filter are not changed back, "
        "so that Docker and other software are not affected. To reset them, reboot or use "
        "sysctl -w.")


def _uninstall_argv(purge: bool = False) -> list:
    """The command line of a subprocess that does what `exitwarden uninstall [--purge]` does. It
    is a function of its own so that it can be reused and tested."""
    py = sys.executable or "/usr/bin/python3"
    argv = [py, "-m", "exitwarden", "uninstall"]
    if purge:
        argv.append("--purge")
    return argv


def spawn_uninstall(purge: bool = False, delay: int = 1, log=print) -> tuple[bool, str]:
    """Start the uninstall that the panel asks for. It has to run in a process outside the cgroup
    of exitwarden-web.

    Uninstalling runs `systemctl stop exitwarden-web`. In a request thread of the panel, or in a
    direct child of it, the uninstall would be killed together with the service by systemd's
    default KillMode=control-group, half way through, leaving services and files behind. So
    `systemd-run` starts the CLI uninstall as a transient service with a cgroup and a lifetime of
    its own; `--collect` has the unit cleaned up when it ends, and the start is delayed by `delay`
    seconds so that the HTTP response reaches the browser first.
    Without systemd-run a detached background process is used. It stays in the same cgroup, where
    the default KillMode can still reach it, so it is only a fallback.
    Returns (whether the uninstall process was started, message)."""
    pkg = package_dir()
    argv = _uninstall_argv(purge)
    # sleep leaves time for the response to go out; exec replaces sh with python, which keeps the
    # process tree simple.
    inner = f"sleep {int(max(0, delay))}; exec " + " ".join(shlex.quote(a) for a in argv)
    sr = shutil.which("systemd-run")
    if sr:
        # No --unit: the transient unit gets a generated name, so a unit left over from an earlier
        # run cannot cause a "unit already exists" conflict.
        r = run([sr, "--collect", f"--setenv=PYTHONPATH={pkg}", "/bin/sh", "-c", inner],
                timeout=20)
        if r.returncode == 0:
            return True, ("The uninstall has started in a separate background process "
                          "(systemd-run); the panel is about to go offline")
        log(f"systemd-run could not start the uninstall: {((r.stderr or r.stdout) or '').strip()}; "
            "falling back to a detached process")
    try:
        # Fallback: start_new_session detaches the process from this session. It inherits root's
        # environment, with PYTHONPATH set explicitly so that `python3 -m exitwarden` imports from
        # the installation directory, as in the unit of the web service.
        subprocess.Popen(
            ["/bin/sh", "-c", inner], cwd=pkg,
            env={**os.environ, "PYTHONPATH": pkg},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        return True, "The uninstall has started in the background; the panel is about to go offline"
    except OSError as e:
        return False, f"Could not start the uninstall process: {e}"


# ---------------------------------------------------------------- backup, restore, update, alerts
def backup_state(path: str | None = None) -> dict:
    """The complete state: nodes, subscriptions, rules, settings and panel access. It holds node
    passwords and the controller secret in plain text, so a backup has to be kept safe."""
    from .store import Store
    return Store(path).data if path else Store().data


def _replace_state(data, path: str | None, kind: str) -> tuple[dict | None, str]:
    """Put `data` in place of the state. Returns (the state as it is stored, "") or
    (None, the reason it was refused); `kind` says what the data was expected to be.
    restore_state describes what is checked and what stays from the current state."""
    from .store import Store, state_lock, migrate_state, hash_password, password_is_hashed
    if isinstance(data, dict) and isinstance(data.get("state"), dict) and "nodes" not in data:
        data = data["state"]
    if not isinstance(data, dict):
        return None, f"Not {kind}: the content is not a JSON object"
    if not isinstance(data.get("nodes"), list) or not isinstance(data.get("settings"), dict):
        return None, f"Not {kind}: it has no node list and settings"
    try:
        migrated = migrate_state(copy.deepcopy(data))
    except (ValueError, TypeError, AttributeError) as e:
        return None, f"The content cannot be used as {kind}: {e}"
    with state_lock():
        store = Store(path) if path else Store()
        if store.data["webui"].get("password"):
            migrated["webui"] = dict(store.data["webui"])
        password = migrated["webui"].get("password")
        if password and not password_is_hashed(password):
            migrated["webui"]["password"] = hash_password(password)
        secret = store.data["settings"].get("secret")
        if secret:
            migrated["settings"]["secret"] = secret
        if os.path.exists(store.path):
            shutil.copy2(store.path, store.path + ".pre-restore")
        store.data = migrated
        store.save()
    return migrated, ""


def restore_state(data, path: str | None = None) -> tuple[bool, str]:
    """Replace the state with a backup. Returns (ok, message); `path` selects another state file
    (used by the tests), the default is the live state.json.

    The backup is the state object, or the `/api/backup` response that carries it under "state".
    It is accepted only if it has a node list and settings and passes the same clean-up as a
    normal load; anything else is refused and the state stays as it is.
    Two things are kept from the current state: panel access (port, address, password) whenever a
    password is set, so a restore can neither lock the panel nor open it; and the controller
    secret, which the running mihomo was started with. A panel password that the backup holds as
    plain text is stored as a hash. The state file as it was before is copied to
    `<state file>.pre-restore`."""
    state, why = _replace_state(data, path, "an exitwarden backup")
    if state is None:
        return False, why
    return True, (f"State restored: nodes {len(state.get('nodes', []))}, "
                  f"subscriptions {len(state.get('subscriptions', []))}, "
                  f"rules {len(state.get('rules', []))}")


# ---------------------------------------------------------------- taking over from pi-hy2
# pi-hy2 is the tool exitwarden is derived from. Its state file has the layout that
# migrate_state reads, so an installation can be carried over. Both tools manage the one mihomo
# service of a host, which is why they cannot be deployed side by side.
PIHY2_STATE = "/etc/pihy2/state.json"
PIHY2_UNITS = ("/etc/systemd/system/pihy2-web.service",
               "/etc/systemd/system/pihy2-sub-update.timer")


def pihy2_conflict() -> str:
    """What stands in the way of deploying while pi-hy2 is installed on this host; "" when it is
    not installed."""
    units = [os.path.basename(p) for p in PIHY2_UNITS if os.path.exists(p)]
    if not units:
        return ""
    return ("pi-hy2 is installed on this host (" + ", ".join(units) + "). It manages the same "
            "mihomo service, so only one of the two can be deployed. Remove it first with "
            "`pihy2 uninstall`; without --purge its state file stays and can be imported.")


def import_pihy2(source: str | None = None, path: str | None = None) -> tuple[bool, str]:
    """Make the state of a pi-hy2 installation the state of exitwarden: its nodes, subscriptions,
    rules and settings. Returns (ok, message). `source` is the pi-hy2 state file, PIHY2_STATE by
    default, and is only read; `path` selects another exitwarden state file (used by the tests).

    The file is checked and stored the way restore_state does it for a backup, including what
    stays from the current state: panel access when a panel password is set here, and the
    controller secret."""
    source = source or PIHY2_STATE
    kind = "a pi-hy2 state file"
    try:
        with open(source, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        return False, f"Cannot read {source}: {e.strerror or e}"
    except ValueError as e:
        return False, f"{source} is not {kind}: {e}"
    state, why = _replace_state(data, path, kind)
    if state is None:
        return False, f"{source}: {why}"
    return True, (f"State imported from {source}: nodes {len(state.get('nodes', []))}, "
                  f"subscriptions {len(state.get('subscriptions', []))}, "
                  f"rules {len(state.get('rules', []))}")


def update_exitwarden(log=print, mihomo: bool = True, code: bool = False) -> tuple[bool, str]:
    """Update the installation. With `mihomo`, run install_mihomo, which keeps a binary that works
    and installs one otherwise. With `code`, and only if INSTALL_DIR is a git repository, copy it
    to INSTALL_DIR + ".bak" and then run `git pull --ff-only`. Returns (ok, message).

    Updating its own code is risky for a tool that runs as root and manages the host's network,
    so it is done only in a git repository and only after the copy that allows going back."""
    if mihomo:
        try:
            ver = install_mihomo(log=log)   # keeps a working binary; else download, verify, install
            log(f"mihomo: {ver}")
        except Exception as e:
            _log.exception("Updating mihomo failed")
            return False, f"Updating mihomo failed: {e}"
    if code:
        if not os.path.isdir(os.path.join(INSTALL_DIR, ".git")):
            return True, ("Code update skipped: the installation directory is not a git "
                          "repository. To update the code, run install.sh from the version "
                          "you want.")
        bak = INSTALL_DIR + ".bak"
        try:
            shutil.rmtree(bak, ignore_errors=True)
            shutil.copytree(INSTALL_DIR, bak)   # the copy to go back to if the pull goes wrong
            try:
                # Root only: fixtures or credentials that someone put in the code directory must
                # not become readable by everyone through the copy.
                os.chmod(bak, 0o700)
            except OSError:
                pass
        except OSError as e:
            return False, f"Could not back up the installation directory for the code update: {e}"
        r = run(["git", "-C", INSTALL_DIR, "pull", "--ff-only"], timeout=120)
        if r.returncode != 0:
            return False, f"The code update failed in git pull: {(r.stderr or r.stdout).strip()}"
        log("Code updated; restart the services to put it into effect: "
            "systemctl restart exitwarden-web mihomo")
    return True, "Update complete"


def notify(settings: dict, title: str, msg: str) -> None:
    """Send an alert. It is always logged as a WARNING; when webhook_url is set it is also POSTed
    there as JSON, best effort. The webhook address is set by the user, so the request uses the
    pinned, SSRF-checked connection of the subscription fetch. The timeout is short and nothing is
    raised: a failed alert does not affect the caller."""
    _log.warning("Alert %s: %s", title, msg)
    url = str((settings or {}).get("webhook_url") or "").strip()
    if not url:
        return
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return
        scheme = parts.scheme.lower()
        ips = _resolve_public(parts.hostname, settings)  # SSRF check: no private or local target
        port = parts.port or (443 if scheme == "https" else 80)
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        body = json.dumps({"title": title, "message": msg}).encode()
        cls = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
        conn = cls(parts.hostname, ips, port=port, timeout=8)
        try:
            conn.request("POST", path, body=body,
                         headers={"Content-Type": "application/json",
                                  "Host": _host_header(parts.hostname, port, scheme)})
            conn.getresponse().read()
        finally:
            conn.close()
    except Exception as e:
        _log.debug("Sending the webhook alert failed (ignored): %s", e)


# ---------------------------------------------------------------- self-test
def self_test(store, probe_ip: bool = True) -> dict:
    """The self-test: checks this deployment item by item (mihomo installed and runnable, the TUN
    device, whether the config passes mihomo's check, nodes, services, the controller, the exit
    IP, host conflicts, UDP leaks, the kill switch, geodata, state file permissions, the log) and
    returns the result in a structured form for the CLI and the panel.

    Neither the state nor the config is changed. The offline regression suite is the counterpart
    for development (parsing and rendering); this function examines whether the deployment on
    this host is installed, running and validly configured at this moment.
    Each probe catches its own errors, so one that fails does not take the others down.
    probe_ip=False skips the exit IP lookup, which is the slow one.
    Returns {ok, checks: [{key, label, status, detail}], summary: {ok, warn, fail, skip}}; status
    is one of ok, warn, fail and skip, and ok is True only when nothing failed."""
    checks = []

    def add(key, label, status, detail=""):
        checks.append({"key": key, "label": label, "status": status, "detail": str(detail)})

    add("root", "Root privileges", "ok" if is_root() else "warn",
        "" if is_root() else "Not running as root, so some system checks may be inaccurate")

    installed = os.path.exists(MIHOMO_BIN)
    add("binary_installed", "mihomo is installed", "ok" if installed else "fail",
        MIHOMO_BIN if installed
        else f"{MIHOMO_BIN} does not exist; run the deployment wizard again: exitwarden install")
    bin_ok = False
    if installed:
        try:
            bin_ok = _binary_ok(MIHOMO_BIN)
        except Exception as e:                       # a failing probe must not end the self-test
            bin_ok = False
            add("binary_runnable", "mihomo binary runs", "fail", f"The probe raised an error: {e}")
        else:
            add("binary_runnable", "mihomo binary runs", "ok" if bin_ok else "fail",
                "" if bin_ok else "The binary fails to run `-v` (it may be damaged or built for "
                                  "another architecture). Consider setting a download mirror in "
                                  "the settings and installing it again.")
    else:
        add("binary_runnable", "mihomo binary runs", "skip", "Not installed")

    tun = os.path.exists("/dev/net/tun")
    add("tun", "TUN device", "ok" if tun else "warn",
        "/dev/net/tun" if tun else "/dev/net/tun was not found (a container or a minimal kernel "
                                   "may not support transparent proxying)")

    if installed and bin_ok:
        skipped = []
        try:
            ok_cfg, _text, skipped, out = validated_render(store)
        except Exception as e:
            ok_cfg, out = False, f"Rendering or checking raised an error: {e}"
        if ok_cfg and skipped:
            add("config", "Config passes mihomo's check", "warn",
                "mihomo -t passed" + skipped_note(skipped))
        else:
            add("config", "Config passes mihomo's check", "ok" if ok_cfg else "fail",
                "mihomo -t passed" if ok_cfg else (out or "mihomo -t failed")[-400:])
    else:
        add("config", "Config passes mihomo's check", "skip", "Skipped: mihomo is not usable")

    n = len(store.data.get("nodes", []))
    add("nodes", "Configured nodes", "ok" if n else "warn",
        f"{n} node(s)" if n
        else "No nodes yet; add one in the panel or the wizard before anything can be proxied")
    act = store.active_node()
    add("active", "Selected exit", "ok" if act else "warn",
        (act or {}).get("name", "") if act else "No exit selected")

    mst = service_status("mihomo")
    running = mst.get("active") == "active"
    add("service_active", "mihomo service is running", "ok" if running else "fail",
        f"active={mst.get('active') or 'unknown'}")
    add("service_enabled", "mihomo starts at boot",
        "ok" if mst.get("enabled") == "enabled" else "warn",
        f"enabled={mst.get('enabled') or 'unknown'}")
    wst = service_status("exitwarden-web")
    add("web_service", "Panel service", "ok" if wst.get("active") == "active" else "warn",
        f"active={wst.get('active') or 'unknown'}, enabled={wst.get('enabled') or 'unknown'}")

    settings = store.data.get("settings", {})
    if running:
        try:
            reachable = clash_connections(settings) is not None
        except Exception:
            reachable = False
        add("clash_api", "mihomo controller is reachable", "ok" if reachable else "warn",
            "" if reachable else "Live switching, delay tests and traffic figures in the panel "
                                 "will not work; check external_controller and secret")
    else:
        add("clash_api", "mihomo controller is reachable", "skip", "mihomo is not running")

    try:
        warns = host_conflict_warnings(settings)
    except Exception:
        warns = []
    add("conflicts", "No host conflicts", "warn" if warns else "ok",
        " ".join(warns) if warns else "No DNS or VPN conflict found")

    if running and probe_ip:
        ip = current_ip(timeout=5, retries=1)
        good = bool(ip) and not ip.startswith("(")    # a failure reads "(lookup failed: ...)"
        add("egress", "Exit IP lookup", "ok" if good else "warn",
            ip if good else (ip or "The exit IP could not be determined"))
    else:
        add("egress", "Exit IP lookup", "skip",
            "mihomo is not running" if not running else "Skipped as requested")

    # UDP leak protection. When any exit cannot carry UDP (a chained http or socks5 exit, or
    # udp: false from disable_proxy_udp or the node's own setting), the config must hold the
    # NETWORK,udp fallback rule: without it UDP falls through to DIRECT and exposes the real public
    # IP (mihomo issues #2426 and #1573). The udp field of the selected exit alone does not tell,
    # since an http exit has no such field, so the check renders the config and tests this
    # invariant.
    if running:
        from . import config_gen
        _uerr = ""
        try:
            _ucfg = config_gen.build_config(
                store.nodes_active_first(), store.data.get("rules", []), settings)
        except Exception as e:
            _ucfg = {}
            _uerr = str(e)
        _incapable = [p.get("name", "?") for p in _ucfg.get("proxies", [])
                      if config_gen.proxy_udp_incapable(p)]
        _netudp = [r for r in _ucfg.get("rules", []) if r.startswith("NETWORK,udp,")]
        if not _ucfg:
            add("udp_guard", "UDP leak protection", "warn",
                f"Rendering the config failed, so this could not be checked: {_uerr}")
        elif not _incapable:
            add("udp_guard", "UDP leak protection", "ok",
                "Every exit carries UDP, so UDP goes through the proxy and the real IP is not "
                "exposed")
        elif _netudp:
            _t = _netudp[0].split(",", 2)[2]
            add("udp_guard", "UDP leak protection", "ok",
                (f"{len(_incapable)} exit(s) cannot carry UDP; the NETWORK,udp rule sends UDP to "
                 f"{_t}, so it does not go direct and expose the real IP"))
        else:
            add("udp_guard", "UDP leak protection", "warn",
                "Some exits cannot carry UDP and the NETWORK,udp fallback rule is missing: UDP may "
                "go direct and expose the real IP (apply the config to generate the rule)")
    else:
        add("udp_guard", "UDP leak protection", "skip", "mihomo is not running")

    # Kill switch: the selector position, the watchdog that steers it, and the firewall layer.
    try:
        ks = kill_switch_status(settings)
    except Exception as e:
        ks = {"enabled": True, "gate": "unknown", "watchdog": f"error: {e}"}
    if not ks["enabled"]:
        add("kill_switch", "Kill switch", "skip", "Off")
    else:
        parts = [f"Gate {ks['gate']}", f"watchdog {ks['watchdog']}"]
        if "firewall" in ks:
            parts.append(f"firewall {ks['firewall']}")
        healthy = (ks["gate"] == "open" and ks["watchdog"] == "active"
                   and ks.get("firewall", "active") == "active")
        add("kill_switch", "Kill switch", "ok" if healthy else "warn",
            ", ".join(parts) + ("" if ks["gate"] != "blocked"
                                else " — the exit node does not answer, non-LAN traffic is blocked"))

    # Geodata is needed only when GEOIP or GEOSITE rules are in use. mihomo downloads it by itself
    # while it runs (through the proxy), so it can be missing before the first deployment.
    try:
        uses_geo = ("GEOIP," in store.render_config() or "GEOSITE," in store.render_config())
        geo_files = [f for f in ("geoip.metadb", "geosite.dat", "GeoIP.dat", "GeoSite.dat", "country.mmdb")
                     if os.path.exists(os.path.join(MIHOMO_DIR, f))]
        if not uses_geo:
            add("geodata", "Geodata", "skip",
                "No GEOIP or GEOSITE rule is in use, so no geodata is needed")
        elif geo_files:
            add("geodata", "Geodata", "ok", "Present: " + ", ".join(geo_files))
        elif running:
            add("geodata", "Geodata", "ok",
                "mihomo is running and downloads the geodata by itself (through the proxy)")
        else:
            add("geodata", "Geodata", "warn",
                "GEOIP or GEOSITE rules are in use, but the geodata has not been downloaded and "
                "mihomo is not running. On a first deployment, leave such rules out and add them "
                "once the proxy works.")
    except Exception as e:
        add("geodata", "Geodata", "skip", str(e))

    from .store import STATE_FILE
    try:
        if os.path.exists(STATE_FILE):
            mode = stat.S_IMODE(os.stat(STATE_FILE).st_mode)
            tight = (mode & 0o077) == 0               # no permission at all for group and others
            add("state_perm", "State file permissions", "ok" if tight else "warn",
                f"{STATE_FILE} {oct(mode)}"
                + ("" if tight else "; it holds node passwords and the controller secret in plain "
                                    "text, chmod 600 is recommended"))
        else:
            add("state_perm", "State file permissions", "skip", "The state file does not exist yet")
    except OSError as e:
        add("state_perm", "State file permissions", "skip", str(e))

    # The log file: whether it is in place and whether it holds ERROR lines (every unexpected
    # error is logged there, so that it can be traced).
    try:
        from .log import current_log_file, read_logs
        log_path = current_log_file()
        if log_path and os.path.exists(log_path):
            errs = [ln for ln in read_logs(500, "ERROR") if "Cannot read the log file" not in ln]
            add("logs", "Log file", "warn" if errs else "ok",
                f"{log_path} holds {len(errs)} ERROR line(s) (at most 500 are counted)" if errs
                else f"{log_path} holds no ERROR lines")
        else:
            add("logs", "Log file", "warn",
                "The log file is not in place; when not running as root it may not be writable")
    except OSError as e:
        add("logs", "Log file", "skip", str(e))

    summary = {"ok": 0, "warn": 0, "fail": 0, "skip": 0}
    for c in checks:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    return {"ok": summary["fail"] == 0, "checks": checks, "summary": summary}
