"""Applying a config: what mihomo rejects is left out, the kernel parameters of gateway mode, and
the order in which mihomo, the watchdog and the firewall are handled."""

import os
import shutil
import subprocess
from unittest import mock

from tests import support
from exitwarden import apply, config_gen, host, killswitch, mihomo, paths, store, yaml_lite

GATE = "MATCH,%s" % config_gen.KILL_SWITCH_GROUP


def check_like_mihomo(text=None):
    """Answers like `mihomo -t`: names the first proxy or rule it does not accept."""
    doc = yaml_lite.load(text)
    for i, p in enumerate(doc.get("proxies") or []):
        if p["name"] == "bad-cipher":
            return False, ('level=error msg="proxy %d: ss bad-cipher.example.com:8388 cipher: foo '
                           'initialize error"' % i)
    for i, r in enumerate(doc.get("rules") or []):
        if "geo-missing" in r:
            return False, 'level=error msg="rules[%d] [%s] error: geosite: list not found"' % (i, r)
    return True, "configuration file test is successful"


def config_on_disk():
    with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
        return f.read()


class RejectedEntriesTest(support.TestCase):

    def test_entry_that_mihomo_rejects_is_left_out(self):
        """A node or rule that mihomo names as unacceptable costs that entry, not the apply."""
        st = store.Store(support.tmp_path())
        for name in ("good-1", "bad-cipher", "good-2"):
            st.add_node({"type": "ss", "name": name, "server": name + ".example.com", "port": 8388,
                         "cipher": "aes-256-gcm", "password": "p"})
        st.set_rules([{"value": "ok.example", "type": "domain-suffix", "policy": "PROXY"},
                      {"value": "geo-missing", "type": "geosite", "policy": "PROXY"}])
        self.patch(mihomo, "test_config", check_like_mihomo)
        ok, text, skipped, out = apply.validated_render(st)
        self.check("valid once the rejected entries are left out",
                   ok and "bad-cipher" not in text and "geo-missing" not in text, out)
        self.check("everything else is kept", all(x in text for x in ("good-1", "good-2", "ok.example")))
        self.check("what was left out is named",
                   [(s["kind"], s["name"]) for s in skipped] == [("node", "bad-cipher"), ("rule", "geo-missing")],
                   str(skipped))
        self.check("the apply result mentions it",
                   "bad-cipher" in apply.skipped_note(skipped) and apply.skipped_note([]) == "")
        self.patch(mihomo, "test_config",
                   lambda text=None: (False, "yaml: line 3: mapping values are not allowed in this context"))
        self.check("an error that names no entry fails the whole config", apply.validated_render(st)[0] is False)


class GatewayModeTest(support.TestCase):

    def test_kernel_parameters(self):
        apply.set_ip_forward(True, log=lambda m: None)
        with open(paths.SYSCTL_FILE) as f:
            kept = f.read().split()
        sysctl = [c for c in support.HOST_CALLS if c[0] == "sysctl"]
        self.check("gateway mode keeps forwarding, loose reverse-path filtering and no redirects across a reboot",
                   kept == ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2",
                            "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.default.send_redirects=0",
                            "net.ipv4.conf.*.send_redirects=0"], str(kept))
        self.check("gateway mode turns redirects off for all, default and every interface",
                   any({"net/ipv4/conf/all/send_redirects=0", "net/ipv4/conf/default/send_redirects=0",
                        "net/ipv4/conf/lo/send_redirects=0"} <= set(c) for c in sysctl), str(sysctl))
        apply.set_ip_forward(False, log=lambda m: None)
        self.check("switching gateway mode off removes what it keeps across a reboot",
                   not os.path.exists(paths.SYSCTL_FILE))


class ApplyTest(support.TestCase):

    def test_apply_with_the_kill_switch(self):
        """apply_config from end to end, with the kill switch switched on and then off.

        The host has mihomo installed and its service set up, nft is there and every command
        succeeds. The firewall accepts mihomo's traffic by a mark that mihomo carries only once
        it runs the config with the kill switch, so the rules are loaded after a restart and
        never for a config that mihomo does not run yet."""
        st = store.Store(support.tmp_path())
        for node in support.two_nodes():
            st.add_node(node)
        st.data["settings"]["kill_switch"] = True
        for path, text in ((paths.MIHOMO_BIN, ""), (paths.MIHOMO_SERVICE, "Description=mihomo (exitwarden)\n")):
            with open(path, "w") as f:
                f.write(text)
        events = []

        def run(cmd, check=False, timeout=60):
            events.append(" ".join([os.path.basename(str(cmd[0]))] + [str(c) for c in cmd[1:]]))
            return subprocess.CompletedProcess(
                cmd, 0, "active" if cmd[:2] == ["systemctl", "is-active"] else "", "")

        self.patch(host, "run", run)
        self.patch(host, "wait_active", lambda *a, **k: True)
        self.patch(mihomo, "test_config", lambda text=None: (True, "configuration file test is successful"))
        self.patch(shutil, "which", support.which_with_nft)

        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("apply writes the config with the gate and the mark",
                   ok and GATE in config_on_disk()
                   and "routing-mark: %d" % config_gen.GUARD_MARK in config_on_disk(), message)
        restart = events.index("systemctl restart mihomo")
        self.check("the watchdog starts and the firewall loads after mihomo has restarted",
                   restart < events.index("systemctl restart exitwarden-guard")
                   and restart < events.index("nft -f " + killswitch.rules_file()), str(events))
        events.clear()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("applying the same state again does not restart mihomo",
                   ok and "systemctl restart mihomo" not in events, message)
        self.check("nor the watchdog", "systemctl restart exitwarden-guard" not in events, str(events))

        # A config written without a restart is not what mihomo runs: the firewall waits for it.
        st.data["settings"]["mixed_port"] = 7999
        events.clear()
        ok, message = apply.apply_config(st, restart=False, log=lambda m: None)
        self.check("apply without a restart writes the config and leaves mihomo and the firewall alone",
                   ok and "mixed-port: 7999" in config_on_disk() and "systemctl restart mihomo" not in events
                   and not any(e.startswith("nft -f") for e in events), f"{message} {events}")
        events.clear()
        ok, message = apply.apply_config(st, restart=False, log=lambda m: None)
        self.check("applying it again without a restart still loads no firewall rules",
                   ok and not any(e.startswith("nft -f") for e in events), str(events))
        events.clear()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the next apply restarts mihomo for the config that is waiting, then loads the firewall",
                   ok and "mihomo restarted" in message and "systemctl restart mihomo" in events
                   and events.index("systemctl restart mihomo") < events.index("nft -f " + killswitch.rules_file()),
                   f"{message} {events}")
        events.clear()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("after that the config counts as loaded",
                   ok and "systemctl restart mihomo" not in events, message)

        # A restart after which mihomo is not running leaves the config waiting as well.
        st.data["settings"]["mixed_port"] = 7998
        with mock.patch.object(host, "wait_active", lambda *a, **k: False):
            failed, failure = apply.apply_config(st, log=lambda m: None)
        events.clear()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("when mihomo did not start, the next apply tries the restart again",
                   not failed and ok and "systemctl restart mihomo" in events, f"{failure} / {message}")

        st.data["settings"]["kill_switch"] = False
        events.clear()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("switching off removes the firewall table before mihomo restarts",
                   ok and events.index("nft delete table inet exitwarden")
                   < events.index("systemctl restart mihomo"), str(events))
        self.check("switching off removes the units and the gate",
                   not os.path.exists(paths.GUARD_SERVICE) and not os.path.exists(paths.KILLSWITCH_SERVICE)
                   and GATE not in config_on_disk())
