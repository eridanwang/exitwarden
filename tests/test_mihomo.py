"""The mihomo binary: the command that checks a config, what is made of mihomo's output, the
TUN device, and the release installed: the pinned version with its checksum for every
architecture, the latest one with the digest GitHub reports, and the version of a binary."""

import gzip
import hashlib
import io
import json
import os
import subprocess
import urllib.request

from tests import support
from exitwarden import host, installed, mihomo, net, paths


class ConfigCheckTest(support.TestCase):

    def test_command_that_checks_a_candidate(self):
        """mihomo checks a candidate from a temporary file, with its own directory as home.

        The geodata is in that directory, and the temporary file is gone afterwards."""
        with open(paths.MIHOMO_BIN, "w"):
            pass
        commands = []

        def run(cmd, check=False, timeout=60):
            commands.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "configuration file x test is successful", "")

        self.patch(host, "run", run)
        ok, _ = mihomo.test_config("mixed-port: 7890\n")
        self.check("validation runs in mihomo's home directory and passes the candidate with -f",
                   ok and commands[0][:5] == [paths.MIHOMO_BIN, "-d", paths.MIHOMO_DIR, "-t", "-f"]
                   and not os.path.exists(commands[0][5]), str(commands))

    def test_messages_of_mihomos_output(self):
        output = ('time="2026-11-29T23:30:26-09:00" level=error msg="proxy 1: ss s.example.com:8388 cipher: '
                  'nope initialize error: unknown method: nope"\n'
                  'time="2026-11-29T23:30:27-09:00" level=error msg="can\'t download MMDB: Get '
                  '\\"https://example.com/geoip.metadb\\": dns resolve failed"\n'
                  'time="2026-11-29T23:30:28-09:00" level=info msg=ready\n'
                  'configuration file /tmp/x/config.yaml test failed')
        self.check("mihomo's log lines are reduced to their messages",
                   mihomo.messages(output).splitlines() == [
                       "proxy 1: ss s.example.com:8388 cipher: nope initialize error: unknown method: nope",
                       'can\'t download MMDB: Get "https://example.com/geoip.metadb": dns resolve failed',
                       "ready", "configuration file /tmp/x/config.yaml test failed"], mihomo.messages(output))


class TunDeviceTest(support.TestCase):

    def test_tun_device(self):
        logged = []
        self.check("without the device node the TUN device is not ready, and the message names it",
                   mihomo.ensure_tun(log=logged.append) is False and paths.TUN_DEVICE_NODE in logged[-1], str(logged))
        with open(paths.TUN_MODULE_CONF) as f:
            self.check("the tun module is loaded now and at every boot",
                       ["modprobe", "tun"] in support.HOST_CALLS and f.read() == "tun\n")
        open(paths.TUN_DEVICE_NODE, "w").close()
        self.check("with the device node it is ready", mihomo.ensure_tun(log=logged.append) is True)


def release_answer(digest="sha256:" + "ab" * 32, version="v1.19.99"):
    """What GitHub's API answers for the latest release, with one asset per variant of arm64."""
    names = [f"mihomo-linux-arm64-{version}.gz", f"mihomo-linux-arm64-compatible-{version}.gz",
             f"mihomo-linux-amd64-v1-{version}.gz", f"mihomo-linux-arm64-go120-{version}.gz"]
    assets = [{"name": n, "browser_download_url": "https://github.com/x/" + n, "digest": digest} for n in names]
    if digest is None:
        for asset in assets:
            del asset["digest"]
    return {"tag_name": version, "assets": assets}


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class PinnedReleaseTest(support.TestCase):

    def test_every_architecture_has_a_checksum(self):
        """Every architecture that detect_arch names has the pinned version's SHA-256."""
        self.check("arm64, amd64, armv7, armv6 and 386 have a checksum",
                   sorted(mihomo.PINNED_SHA256) == ["386", "amd64", "arm64", "armv6", "armv7"]
                   and all(len(v) == 64 for v in mihomo.PINNED_SHA256.values()))
        self.patch(host, "detect_arch", lambda: "armv7")
        url, version, sha256 = mihomo.release()
        self.check("by default the pinned version is the release to install, with its checksum",
                   version == mihomo.PINNED_VERSION and url.endswith(f"mihomo-linux-armv7-{mihomo.PINNED_VERSION}.gz")
                   and sha256 == mihomo.PINNED_SHA256["armv7"], url)

    def test_latest_release_needs_a_digest(self):
        """The latest release is verified against the digest GitHub reports, and refused without one."""
        answers = []
        self.patch(urllib.request, "urlopen", lambda req, timeout=20: Answer(json.dumps(answers[-1]).encode()))
        answers.append(release_answer())
        url, version, sha256 = mihomo.latest_release("arm64")
        self.check("the plain asset of the architecture is taken, with its digest",
                   url.endswith("mihomo-linux-arm64-v1.19.99.gz") and version == "v1.19.99" and sha256 == "ab" * 32,
                   url)
        answers.append(release_answer(digest=None))
        with self.assertRaises(RuntimeError) as refused:
            mihomo.latest_release("arm64")
        self.check("an asset without a digest is refused, and the message says why",
                   "no SHA-256 digest" in str(refused.exception), str(refused.exception))
        answers.append(release_answer(digest="md5:0123"))
        with self.assertRaises(RuntimeError):
            mihomo.latest_release("arm64")

    def test_download_is_verified(self):
        """A download whose SHA-256 differs is refused and leaves nothing behind."""
        payload = gzip.compress(b"#!/bin/sh\necho 'Mihomo Meta v1.19.99 linux arm64'\n")

        def download_to_file(url, dest, timeout=600):
            with open(dest, "wb") as f:
                f.write(payload)

        self.patch(net, "download_to_file", download_to_file)
        with self.assertRaises(RuntimeError) as refused:
            mihomo.download("https://github.com/x/m.gz", "v1.19.99", "00" * 32, log=lambda m: None)
        self.check("a checksum mismatch is refused", "SHA-256 mismatch" in str(refused.exception))
        self.check("and leaves no file behind", not os.path.exists(paths.MIHOMO_BIN + ".new"))
        new = mihomo.download("https://github.com/x/m.gz", "v1.19.99", hashlib.sha256(payload).hexdigest(),
                              log=lambda m: None)
        self.check("a verified download is unpacked next to the binary and runs",
                   new == paths.MIHOMO_BIN + ".new" and mihomo.version_of(new) == "v1.19.99")
        mihomo.place(new)
        self.check("placing it installs it, and the record says that exitwarden created it",
                   mihomo.version_of(paths.MIHOMO_BIN) == "v1.19.99" and installed.created(paths.MIHOMO_BIN))

    def test_version_of_a_binary(self):
        self.check("a binary that does not run has no version", mihomo.version_of(paths.MIHOMO_BIN) == "")
        with open(paths.MIHOMO_BIN, "w") as f:
            f.write("#!/bin/sh\necho 'Mihomo Meta v1.19.27 linux arm64 with go1.24.4 Mon Jan 1'\n")
        os.chmod(paths.MIHOMO_BIN, 0o755)
        self.check("the version is read from -v", mihomo.version_of(paths.MIHOMO_BIN) == "v1.19.27")
