"""The mihomo binary and its config file: downloading, verifying and installing the binary,
preparing the TUN device, writing config.yaml, and checking a config with `mihomo -t`.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from . import host, net, paths
from .log import get_logger

_log = get_logger("mihomo")

# The version installed when the latest release cannot be looked up or downloaded, and whenever a
# download mirror is used.
PINNED_VERSION = "v1.19.27"
# SHA-256 of the pinned version's .gz for each architecture. A download of that version is
# verified against it; through a mirror it is all that the binary's integrity rests on.
PINNED_SHA256 = {
    "arm64": "87db0c6660a9557a901b5750f997967e71d8c0af07ea1d1dd4d04c28da7f7e6f",
    "amd64": "fb3e34c55844f389ff54679e5a3aec331d5ec38006c20f8dcc476fb47768a58f",
}


def resolve_download_url(arch: str | None = None, timeout: int = 20) -> tuple[str, str]:
    """Look up the download URL of the latest mihomo release through the GitHub API.
    Returns (url, version).

    The asset taken is mihomo-linux-<arch>-vX.X.X.gz; the compatible and go12 variants are skipped.
    """
    arch = arch or host.detect_arch()
    api = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    req = urllib.request.Request(api, headers={"User-Agent": net.USER_AGENT})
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
    arch = arch or host.detect_arch()
    url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
           f"{PINNED_VERSION}/mihomo-linux-{arch}-{PINNED_VERSION}.gz")
    return url, PINNED_VERSION


def apply_mirror(url: str, mirror: str) -> str:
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
        net.resolve_public(mhost)              # raises unless the host has a public address
    except ValueError as e:
        raise ValueError(
            f"The download mirror's host must not point to a private or local address ({e})")
    return mirror.rstrip("/") + "/" + url


def _download(url: str, dest: str, mirror: str = "", timeout: int = 600) -> None:
    url = apply_mirror(url, mirror)
    net.download_to_file(url, dest, timeout=timeout)


def _sha256(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def binary_ok(path: str) -> bool:
    """Whether the binary works: `-v` runs and prints mihomo's version. A truncated or damaged
    file, or one built for another architecture, does not pass."""
    r = host.run([path, "-v"], timeout=15)
    return r.returncode == 0 and ("Mihomo" in r.stdout or "Meta" in r.stdout)


_MAX_BIN_BYTES = 200 * 1024 * 1024     # unpacked size limit; keeps a compression bomb off the disk


def install(mirror: str = "", log=print) -> str:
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
    if os.path.exists(paths.MIHOMO_BIN):
        if binary_ok(paths.MIHOMO_BIN):
            log(f"{paths.MIHOMO_BIN} is already installed and works, skipping the download")
            return "existing"
        log(f"{paths.MIHOMO_BIN} does not run (it may be damaged), downloading it again")

    arch = host.detect_arch()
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
    tmp_bin = paths.MIHOMO_BIN + ".new"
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
    if not binary_ok(tmp_bin):
        r = host.run([tmp_bin, "-v"], timeout=15)
        os.remove(tmp_bin)
        raise RuntimeError("The downloaded binary does not run (it may be damaged or built for "
                           f"another architecture): {r.stderr.strip()}")
    os.replace(tmp_bin, paths.MIHOMO_BIN)  # atomic
    log(host.run([paths.MIHOMO_BIN, "-v"]).stdout.strip())
    return ver


def ensure_tun(log=print) -> bool:
    host.run(["modprobe", "tun"])
    try:
        with open(paths.TUN_MODULE_CONF, "w") as f:
            f.write("tun\n")
    except OSError as e:
        log(f"Could not write the file that loads the tun module at boot: {e}")
    ok = os.path.exists("/dev/net/tun")
    log("The TUN device is ready" if ok
        else "/dev/net/tun was not found (a container may not provide it)")
    return ok


def write_config(text: str) -> None:
    os.makedirs(paths.MIHOMO_DIR, exist_ok=True)
    # A config.yaml that exitwarden did not generate (kept by the user or the distribution) is
    # copied to config.yaml.exitwarden-bak once, so that overwriting it does not lose it.
    if os.path.exists(paths.MIHOMO_CONFIG):
        bak = paths.MIHOMO_CONFIG + ".exitwarden-bak"
        try:
            with open(paths.MIHOMO_CONFIG, "r", encoding="utf-8") as f:
                head = f.read(256)
            if "exitwarden" not in head and not os.path.exists(bak):
                shutil.copy2(paths.MIHOMO_CONFIG, bak)
        except OSError:
            pass
    # Written to a unique temporary file inside MIHOMO_DIR and then moved into place. The panel
    # and the subscription timer are separate processes and would overwrite each other's file
    # under one fixed .tmp name; the same directory keeps os.replace atomic (one file system).
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=paths.MIHOMO_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)          # node passwords and the controller secret: root only
        os.replace(tmp, paths.MIHOMO_CONFIG)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


_LOG_MESSAGE_RE = re.compile(r'\bmsg=("(?:[^"\\]|\\.)*"|\S+)')


def messages(output: str) -> str:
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
    if not os.path.exists(paths.MIHOMO_BIN):
        return False, "mihomo is not installed"
    tmp = None
    try:
        # mihomo's home directory is always MIHOMO_DIR, so the geodata already downloaded there is
        # used instead of being fetched again for every check. A candidate text is passed with -f
        # from a private temporary directory that is removed afterwards, which leaves no copy of
        # the node passwords and the controller secret behind.
        os.makedirs(paths.MIHOMO_DIR, exist_ok=True)
        cmd = [paths.MIHOMO_BIN, "-d", paths.MIHOMO_DIR, "-t"]
        if text is not None:
            tmp = tempfile.mkdtemp(prefix="exitwarden-")
            candidate = os.path.join(tmp, "config.yaml")
            with open(candidate, "w", encoding="utf-8") as f:
                f.write(text)
            cmd += ["-f", candidate]
        r = host.run(cmd, timeout=120)
        out = messages(r.stdout + r.stderr).strip()
        return (r.returncode == 0 and "test is successful" in out), out
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
