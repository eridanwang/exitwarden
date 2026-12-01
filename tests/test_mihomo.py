"""The mihomo binary: the command that checks a config, what is made of mihomo's output, and the
architectures with a pinned checksum."""

import os
import subprocess

from tests import support
from exitwarden import host, mihomo, paths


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


class PinnedReleaseTest(support.TestCase):

    def test_architectures_with_a_checksum(self):
        """A download mirror is offered only for an architecture with a pinned checksum."""
        self.check("arch gate: arm64 supported, armv7 not",
                   "arm64" in mihomo.PINNED_SHA256 and "armv7" not in mihomo.PINNED_SHA256)
