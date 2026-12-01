"""The self-test of a deployment: on a host where nothing is deployed, the version of the mihomo
binary, and the UDP leak check on the config that mihomo runs."""

import os
import subprocess

from tests import support
from exitwarden import health, host, mihomo, paths, store


def check_of(result, key):
    """The row of the self-test result with this key."""
    return next(c for c in result["checks"] if c["key"] == key)


class SelfTestTest(support.TestCase):

    def test_result_is_complete_and_consistent(self):
        """Every probe gives a row, and the summary and the verdict follow from the rows."""
        result = health.self_test(store.Store(support.tmp_path()), probe_ip=False)
        self.check("self_test returns non-empty checks",
                   isinstance(result.get("checks"), list) and bool(result["checks"]))
        self.check("self_test summary totals match", sum(result["summary"].values()) == len(result["checks"]))
        self.check("self_test rows well-formed",
                   all({"key", "label", "status", "detail"} <= set(c)
                       and c["status"] in ("ok", "warn", "fail", "skip") for c in result["checks"]))
        self.check("self_test ok flag reflects fails", result["ok"] == (result["summary"]["fail"] == 0))
        self.check("self_test covers core checks",
                   {"binary_installed", "config", "service_active", "egress", "state_perm", "logs", "udp_guard",
                    "geodata"} <= {c["key"] for c in result["checks"]})

    def test_tun_device(self):
        st = store.Store(support.tmp_path())
        tun = check_of(health.self_test(st, probe_ip=False), "tun")
        self.check("without the device node the self-test warns and names it",
                   tun["status"] == "warn" and paths.TUN_DEVICE_NODE in tun["detail"], str(tun))
        open(paths.TUN_DEVICE_NODE, "w").close()
        tun = check_of(health.self_test(st, probe_ip=False), "tun")
        self.check("with the device node the TUN check passes", tun["status"] == "ok", str(tun))


class DeploymentChecksTest(support.TestCase):

    def test_version_of_the_binary(self):
        st = store.Store(support.tmp_path())
        for version, status in (("v1.18.0", "warn"), (mihomo.PINNED_VERSION, "ok")):
            with open(paths.MIHOMO_BIN, "w") as f:
                f.write(f"#!/bin/sh\necho 'Mihomo Meta {version} linux arm64'\n")
            os.chmod(paths.MIHOMO_BIN, 0o755)
            row = check_of(health.self_test(st, probe_ip=False), "binary_version")
            self.check(f"version {version}: {status}", row["status"] == status, str(row))
        with open(paths.MIHOMO_BIN, "w") as f:
            f.write("#!/bin/sh\necho 'Mihomo Meta v1.18.0 linux arm64'\n")
        row = check_of(health.self_test(st, probe_ip=False), "binary_version")
        self.check("the warning names both versions and the update command",
                   "v1.18.0" in row["detail"] and mihomo.PINNED_VERSION in row["detail"]
                   and "exitwarden update" in row["detail"], row["detail"])

    def test_udp_check_reads_the_config_on_disk(self):
        """The UDP leak check examines what mihomo runs: the config on disk, not a render."""
        def run(cmd, check=False, timeout=60):
            active = cmd[:3] == ["systemctl", "is-active", "mihomo"]
            return subprocess.CompletedProcess(cmd, 0 if active else 3, "active" if active else "", "")

        self.patch(host, "run", run)
        st = store.Store(support.tmp_path())
        front = st.add_node(support.node(name="front"))
        st.add_node({"type": "socks5", "name": "home exit", "server": "203.0.113.9", "port": 1080,
                     "dialer_proxy": front["id"]})
        rendered = st.render_config()
        self.check("the state renders the NETWORK,udp rule", "NETWORK,udp," in rendered)
        with open(paths.MIHOMO_CONFIG, "w") as f:
            f.write("\n".join(line for line in rendered.splitlines() if "NETWORK,udp," not in line))
        row = check_of(health.self_test(st, probe_ip=False), "udp_guard")
        self.check("a config on disk without the rule is reported, although a render has it",
                   row["status"] == "warn" and "NETWORK,udp" in row["detail"], str(row))
        with open(paths.MIHOMO_CONFIG, "w") as f:
            f.write(rendered)
        row = check_of(health.self_test(st, probe_ip=False), "udp_guard")
        self.check("with the rule on disk the check passes", row["status"] == "ok", str(row))
        os.remove(paths.MIHOMO_CONFIG)
        row = check_of(health.self_test(st, probe_ip=False), "udp_guard")
        self.check("without a config on disk it says that it could not check",
                   row["status"] == "warn" and paths.MIHOMO_CONFIG in row["detail"], str(row))
