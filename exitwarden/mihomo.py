"""The mihomo binary and its config file: downloading, verifying and installing the binary and
telling its version, preparing the TUN device, writing config.yaml and keeping the last good one,
checking a config with `mihomo -t`, reloading the running mihomo through its controller, and
telling whether mihomo is up.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from . import config_gen, controller, host, installed, net, paths

# The version exitwarden is tested with, and the one it installs unless told to take the latest.
PINNED_VERSION = "v1.19.27"
# SHA-256 of the pinned version's .gz for each architecture. A download of that version is
# verified against it, from GitHub and through a mirror alike.
PINNED_SHA256 = {
    "arm64": "87db0c6660a9557a901b5750f997967e71d8c0af07ea1d1dd4d04c28da7f7e6f",
    "amd64": "fb3e34c55844f389ff54679e5a3aec331d5ec38006c20f8dcc476fb47768a58f",
    "armv7": "29c8dfb219247f9a9bde94c01fe2b911a2e94e8e2e67fa30c04b4905ed3ef5d0",
    "armv6": "4a2d0d824a33ffa555a95166c6f5ce92d78401774a6156b14a2c9af1ef34568d",
    "386": "1e2ad000be038ea17b8960f283be34674b1fbd3774a8365bd2bafe3f78dc394b",
}
# Seconds mihomo has to come up after a restart or a reload (see wait_up).
UP_TIMEOUT = 30.0


def pinned_url(arch: str | None = None) -> tuple[str, str]:
    """(download URL, version) of the pinned version's release for `arch`."""
    arch = arch or host.detect_arch()
    url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
           f"{PINNED_VERSION}/mihomo-linux-{arch}-{PINNED_VERSION}.gz")
    return url, PINNED_VERSION


def latest_release(arch: str | None = None, timeout: int = 20) -> tuple[str, str, str]:
    """The latest mihomo release for `arch`, from GitHub's API: (download URL, version, SHA-256).

    The asset taken is mihomo-linux-<arch>-<version>.gz, not one of the compatible, go12x or
    amd64-v<n> variants. GitHub reports a digest for each release asset, and a download is
    verified against it; an asset without one is refused, because nothing could verify it.
    Raises RuntimeError, or the error of the request."""
    arch = arch or host.detect_arch()
    api = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    req = urllib.request.Request(api, headers={"User-Agent": net.USER_AGENT,
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    version = str(data.get("tag_name") or "")
    if not re.fullmatch(r"v\d+(?:\.\d+)+", version):
        raise RuntimeError(f"GitHub names the latest release {version!r}, which is not a version")
    name = f"mihomo-linux-{arch}-{version}.gz"
    asset = next((a for a in data.get("assets", []) if a.get("name") == name), None)
    if asset is None:
        raise RuntimeError(f"The latest release {version} has no asset {name}")
    digest = str(asset.get("digest") or "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise RuntimeError(f"GitHub reports no SHA-256 digest for {name}, so its download cannot "
                           "be verified, and it was not installed")
    return asset["browser_download_url"], version, digest.split(":", 1)[1]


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


def version_of(path: str) -> str:
    """The version a mihomo binary reports with `-v`, such as v1.19.27; "" when it reports none
    or does not run."""
    r = host.run([path, "-v"], timeout=15)
    m = re.search(r"\bv\d+(?:\.\d+)+\b", r.stdout) if r.returncode == 0 else None
    return m.group(0) if m else ""


_MAX_BIN_BYTES = 200 * 1024 * 1024     # unpacked size limit; keeps a compression bomb off the disk


def release(latest: bool = False) -> tuple[str, str, str]:
    """The release to install on this host: (download URL, version, SHA-256 of the download). The
    pinned version with its built-in SHA-256, or with `latest` the latest release with the SHA-256
    that GitHub's API reports for it (latest_release)."""
    arch = host.detect_arch()
    if latest:
        return latest_release(arch)
    if arch not in PINNED_SHA256:
        raise RuntimeError(f"There is no checksum for the {arch} architecture, so a download "
                           "cannot be verified. Install mihomo by hand as /usr/local/bin/mihomo.")
    url, version = pinned_url(arch)
    return url, version, PINNED_SHA256[arch]


def download(url: str, version: str, sha256: str, mirror: str = "", log=print) -> str:
    """Download a release (see release), verify it against `sha256` and unpack it next to
    MIHOMO_BIN, without putting it in place. Returns the path of the downloaded binary; place()
    puts it in place. A mirror can be used for any release: what it delivers is verified by a checksum
    that did not come through it.
    Safeguards: the download goes to a unique file made by mkstemp (O_EXCL), which rules out a
    symlink planted under a fixed name in /tmp and a collision between two runs; unpacking stops
    at a size limit (compression bomb); and the binary must run `-v`."""
    fd, gz = tempfile.mkstemp(prefix="mihomo-", suffix=".gz")
    os.close(fd)
    os.makedirs(os.path.dirname(paths.MIHOMO_BIN), exist_ok=True)
    tmp_bin = paths.MIHOMO_BIN + ".new"
    try:
        log(f"Downloading mihomo {version} from {url}"
            + (f" through the mirror {mirror}" if mirror else ""))
        _download(url, gz, mirror=mirror)
        got = _sha256(gz)
        if got != sha256:
            raise RuntimeError("Download verification failed: SHA-256 mismatch (expected "
                               f"{sha256[:12]}..., got {got[:12]}...). Aborted, because the file "
                               "may have been replaced.")
        log("SHA-256 verified")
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
        os.chmod(tmp_bin, 0o755)
        if not binary_ok(tmp_bin):
            r = host.run([tmp_bin, "-v"], timeout=15)
            raise RuntimeError("The downloaded binary does not run (it may be damaged or built "
                               f"for another architecture): {r.stderr.strip()}")
    except Exception:
        if os.path.exists(tmp_bin):
            os.remove(tmp_bin)
        raise
    finally:
        if os.path.exists(gz):
            os.remove(gz)
    return tmp_bin


def place(new_binary: str) -> None:
    """Put a binary from download() in place of MIHOMO_BIN, atomically."""
    installed.creating(paths.MIHOMO_BIN)
    os.replace(new_binary, paths.MIHOMO_BIN)


def install(mirror: str = "", log=print) -> str:
    """Make sure that a working mihomo is installed as MIHOMO_BIN. A binary that is there and runs
    is kept, whatever its version (the self-test warns about one other than PINNED_VERSION, and
    `exitwarden update` replaces it); otherwise the pinned version is downloaded, verified and
    installed. Returns the version installed, or 'existing'."""
    if os.path.exists(paths.MIHOMO_BIN):
        if binary_ok(paths.MIHOMO_BIN):
            log(f"{paths.MIHOMO_BIN} is already installed and works, skipping the download")
            return "existing"
        log(f"{paths.MIHOMO_BIN} does not run (it may be damaged), downloading it again")
    url, version, sha256 = release()
    place(download(url, version, sha256, mirror=mirror, log=log))
    log(host.run([paths.MIHOMO_BIN, "-v"]).stdout.strip())
    return version


def ensure_tun(log=print) -> bool:
    host.run(["modprobe", "tun"])
    try:
        installed.creating(paths.TUN_MODULE_CONF)
        with open(paths.TUN_MODULE_CONF, "w") as f:
            f.write("tun\n")
    except OSError as e:
        log(f"Could not write the file that loads the tun module at boot: {e}")
    ok = os.path.exists(paths.TUN_DEVICE_NODE)
    log("The TUN device is ready" if ok
        else f"{paths.TUN_DEVICE_NODE} was not found (a container may not provide it)")
    return ok


def _write_private(path: str, text: str) -> None:
    """Write `text` to `path` with mode 0600 (node passwords and the controller secret), through a
    unique temporary file in the same directory that is then moved into place. The panel and the
    subscription timer are separate processes and would overwrite each other's file under one
    fixed .tmp name; the same directory keeps os.replace atomic (one file system)."""
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _make_dir() -> None:
    installed.creating(paths.MIHOMO_DIR)
    os.makedirs(paths.MIHOMO_DIR, exist_ok=True)


def write_config(text: str) -> None:
    _make_dir()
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
    installed.creating(paths.MIHOMO_CONFIG)
    _write_private(paths.MIHOMO_CONFIG, text)


def last_good_file() -> str:
    """The copy of the config that mihomo last ran with success, which an apply puts back when
    mihomo does not come up with the config it wrote."""
    return paths.MIHOMO_CONFIG + ".last-good"


def keep_last_good(text: str) -> None:
    _make_dir()
    _write_private(last_good_file(), text)


def last_good() -> str | None:
    """The text of the last good config, or None when there is none."""
    try:
        with open(last_good_file(), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def forget_last_good() -> None:
    try:
        os.remove(last_good_file())
    except OSError:
        pass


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


def test_config(text: str | None = None, binary: str | None = None) -> tuple[bool, str]:
    """Check a config with `mihomo -t`: the given text, or the config on disk when there is none;
    with the installed binary, or with `binary`. Returns (accepted, what mihomo said)."""
    binary = binary or paths.MIHOMO_BIN
    if not os.path.exists(binary):
        return False, "mihomo is not installed"
    tmp = None
    try:
        # mihomo's home directory is always MIHOMO_DIR, so the geodata already downloaded there is
        # used instead of being fetched again for every check. A candidate text is passed with -f
        # from a private temporary directory that is removed afterwards, which leaves no copy of
        # the node passwords and the controller secret behind.
        _make_dir()
        cmd = [binary, "-d", paths.MIHOMO_DIR, "-t"]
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


def reload_config(settings: dict) -> tuple[bool, str]:
    """Have the running mihomo load the config on disk through its controller (PUT /configs),
    without a restart. mihomo then re-creates only what changed: its TUN device only when the TUN
    settings did, and the listeners only when their addresses did, so open connections keep going.
    It does not touch its controller, so the controller's address and secret must not have
    changed (apply restarts mihomo for that). force=true has it apply the listener settings, such
    as allow-lan and the mixed port, as well. Returns (whether mihomo took the config, why not)."""
    try:
        controller.request("PUT", "/configs?force=true", settings,
                           body={"path": paths.MIHOMO_CONFIG}, timeout=60)
        return True, ""
    except urllib.error.HTTPError as e:
        try:
            said = json.loads(e.read().decode("utf-8", "replace") or "{}").get("message", "")
        except (ValueError, AttributeError):
            said = ""
        return False, f"HTTP {e.code}" + (f": {said}" if said else "")
    except Exception as e:
        return False, str(e) or type(e).__name__


def tun_device_present() -> bool:
    """Whether mihomo's TUN device exists. On a host without the TUN driver mihomo cannot make
    one, and where the ip command is missing nothing can tell: both count as present, so that
    they leave the decision to the other checks of is_up."""
    if not os.path.exists(paths.TUN_DEVICE_NODE):
        return True
    r = host.run(["ip", "-o", "link", "show", "dev", config_gen.TUN_DEVICE], timeout=5)
    if r.returncode == 127:
        return True
    return r.returncode == 0 and bool(r.stdout.strip())


def is_up(settings: dict) -> bool:
    """Whether mihomo is up: its service is active, its controller answers GET /version, and its
    TUN device exists."""
    if host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active":
        return False
    try:
        answer = controller.request("GET", "/version", settings, timeout=3)
    except Exception:
        return False
    return isinstance(answer, dict) and bool(answer.get("version")) and tun_device_present()


def wait_up(settings: dict, timeout: float | None = None) -> bool:
    """Poll is_up until mihomo is up or `timeout` seconds (UP_TIMEOUT) have passed. mihomo
    answers on its controller a moment after its process starts, and makes its TUN device after
    that."""
    deadline = time.monotonic() + (UP_TIMEOUT if timeout is None else timeout)
    while not is_up(settings):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)
    return True
