"""Applying a config: what mihomo rejects is left out, the kernel parameters of gateway mode, a
reload or a restart, the last good config put back when mihomo does not come up, one apply at a
time, and the order in which mihomo, the watchdog and the firewall are handled."""

import io
import os
import shutil
import subprocess
import threading
import time
import unittest
import urllib.error

try:
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

from tests import support
from exitwarden import apply, config_gen, controller, host, killswitch, mihomo, notify, paths, store, yaml_lite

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
                   ["sysctl", "-w"] + ["net/ipv4/conf/%s/send_redirects=0" % name for name in support.INTERFACES]
                   in sysctl, str(sysctl))
        apply.set_ip_forward(False, log=lambda m: None)
        self.check("switching gateway mode off removes what it keeps across a reboot",
                   not os.path.exists(paths.SYSCTL_FILE))


class FakeMihomo:
    """The host as an apply sees it: systemd, mihomo with its controller, ip and nft. Every command
    and controller request is recorded in `events` and answered. mihomo runs the config it was
    last started or reloaded with, and is up with it (its controller answers and its TUN device
    exists) when `comes_up(text)` says so; by default it comes up with any config."""

    def __init__(self, test, running=False):
        self.events = []
        self.running = running
        self.alive = running
        self.config = None                  # the config text mihomo runs
        self.reload_error = None            # an exception the reload request raises
        self.comes_up = lambda text: True
        self.journal = "level=error msg=\"start failed\"\n"
        self.alerts = []
        for path, text in ((paths.MIHOMO_BIN, ""), (paths.MIHOMO_SERVICE, "Description=mihomo (exitwarden)\n"),
                           (paths.TUN_DEVICE_NODE, "")):
            with open(path, "w") as f:
                f.write(text)
        test.patch(host, "run", self.run)
        test.patch(controller, "request", self.request)
        test.patch(mihomo, "test_config",
                   lambda text=None, binary=None: (True, "configuration file test is successful"))
        test.patch(mihomo, "UP_TIMEOUT", 0.2)
        test.patch(shutil, "which", support.which_with_nft)
        test.patch(notify, "notify", lambda settings, title, msg, event="general": self.alerts.append((event, msg)))

    def _start(self):
        self.running = True
        with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
            self.config = f.read()
        self.alive = self.comes_up(self.config)

    def run(self, cmd, check=False, timeout=60):
        self.events.append(" ".join([os.path.basename(str(cmd[0]))] + [str(c) for c in cmd[1:]]))
        if os.path.isabs(str(cmd[0])) and support.inside_scratch(cmd[0]):
            return support._real_run(cmd, check, timeout)       # a stand-in binary of a test
        answer, code = "", 0
        if cmd[:2] == ["systemctl", "is-active"]:
            active = self.running if cmd[2] == "mihomo" else cmd[2].startswith("exitwarden")
            answer, code = ("active", 0) if active else ("inactive", 3)
        elif cmd[:3] == ["systemctl", "restart", "mihomo"]:
            self._start()
        elif cmd[:3] == ["systemctl", "stop", "mihomo"]:
            self.running = self.alive = False
        elif cmd[:5] == ["ip", "-o", "link", "show", "dev"]:
            answer, code = ("7: Meta: <POINTOPOINT,UP>", 0) if self.running and self.alive else ("", 1)
        elif cmd[0] == "journalctl":
            answer = self.journal
        return subprocess.CompletedProcess(cmd, code, answer, "")

    def request(self, method, path, settings, body=None, timeout=10):
        self.events.append(f"controller {method} {path}")
        if not (self.running and self.alive):
            raise OSError("connection refused")
        if path == "/version":
            return {"version": "v1.19.27"}
        if method == "PUT" and path.startswith("/configs"):
            if self.reload_error is not None:
                raise self.reload_error
            with open(body["path"], encoding="utf-8") as f:
                self.config = f.read()
            self.alive = self.comes_up(self.config)
            return {}
        raise OSError("not answered by the stand-in")

    def count(self, event):
        return sum(1 for e in self.events if e == event)


RESTART = "systemctl restart mihomo"
RELOAD = "controller PUT /configs?force=true"


def deployed_store():
    """A state with two nodes, saved, and mihomo running it after a first apply."""
    st = store.Store(support.tmp_path())
    for node in support.two_nodes():
        st.add_node(node)
    st.save()
    return st


class ApplyTest(support.TestCase):

    def test_apply_with_the_kill_switch(self):
        """apply_config from end to end, with the kill switch switched on and then off.

        The firewall accepts mihomo's traffic by a mark that mihomo carries only once it runs the
        config with the kill switch, so the rules go in when mihomo loads that config, just
        before, so that nothing leaves directly while it restarts; never for a config that
        mihomo is not going to load."""
        st = deployed_store()
        st.data["settings"]["kill_switch"] = True
        fake = FakeMihomo(self)
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("apply writes the config with the gate and the mark",
                   ok and GATE in config_on_disk()
                   and "routing-mark: %d" % config_gen.GUARD_MARK in config_on_disk(), message)
        events = fake.events
        restart = events.index(RESTART)
        self.check("the firewall loads before mihomo restarts, the watchdog starts after it",
                   events.index("nft -f " + killswitch.rules_file()) < restart
                   < events.index("systemctl restart exitwarden-guard"), str(events))
        del events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("applying the same state again neither reloads nor restarts mihomo",
                   ok and RESTART not in events and RELOAD not in events, message)
        self.check("nor the watchdog", "systemctl restart exitwarden-guard" not in events, str(events))

        # A config written without loading it is not what mihomo runs: the firewall waits for it.
        st.data["settings"]["mixed_port"] = 7999
        del events[:]
        ok, message = apply.apply_config(st, restart=False, log=lambda m: None)
        self.check("apply without a restart writes the config and leaves mihomo and the firewall alone",
                   ok and "mixed-port: 7999" in config_on_disk() and RESTART not in events
                   and RELOAD not in events and not any(e.startswith("nft -f") for e in events),
                   f"{message} {events}")
        del events[:]
        ok, message = apply.apply_config(st, restart=False, log=lambda m: None)
        self.check("applying it again without a restart still loads no firewall rules",
                   ok and not any(e.startswith("nft -f") for e in events), str(events))
        del events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the next apply restarts mihomo for the config that is waiting, with the firewall in first",
                   ok and "mihomo restarted" in message and RESTART in events and RELOAD not in events
                   and events.index("nft -f " + killswitch.rules_file()) < events.index(RESTART),
                   f"{message} {events}")
        del events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("after that the config counts as loaded", ok and RESTART not in events, message)

        st.data["settings"].update(kill_switch=False, ipv6_guard=False)
        del events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("switching off removes the firewall table before mihomo loads the config",
                   ok and events.index("nft delete table inet exitwarden") < events.index(RELOAD), str(events))
        self.check("switching off removes the units and the gate",
                   not os.path.exists(paths.GUARD_SERVICE) and not os.path.exists(paths.KILLSWITCH_SERVICE)
                   and GATE not in config_on_disk())


class ReloadTest(support.TestCase):
    """A reload keeps mihomo's process, and with it the open connections; a restart is used where
    a reload cannot do."""

    def test_reload_when_mihomo_runs_the_config_before(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the first apply starts mihomo", ok and "mihomo restarted" in message and fake.count(RESTART) == 1,
                   message)
        st.set_rules([{"value": "example.org", "type": "domain-suffix", "policy": "DIRECT"}])
        del fake.events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("a rule change is loaded by a reload, without a restart",
                   ok and message.startswith("Config applied (mihomo reloaded)") and RELOAD in fake.events
                   and RESTART not in fake.events, f"{message} {fake.events}")
        self.check("mihomo runs the config with the change", "DOMAIN-SUFFIX,example.org,DIRECT" in fake.config)
        self.check("the reload names the config on disk", fake.config == config_on_disk())
        self.check("and the config counts as loaded", not os.path.exists(apply._unloaded_marker()))
        st.update_node(st.data["nodes"][0]["id"], {"name": "renamed"})
        del fake.events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("a node change is loaded by a reload too",
                   ok and RELOAD in fake.events and RESTART not in fake.events, message)

    def test_restart_where_a_reload_cannot_do(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        apply.apply_config(st, log=lambda m: None)
        for label, change, prepare in (
                ("the controller's address changes",
                 lambda: st.data["settings"].update(external_controller="127.0.0.1:9091"), None),
                ("its secret changes", lambda: st.data["settings"].update(secret="another"), None),
                ("mihomo does not run", lambda: st.data["settings"].update(mixed_port=7001),
                 lambda: setattr(fake, "running", False)),
                ("the reload is refused", lambda: st.data["settings"].update(mixed_port=7002),
                 lambda: setattr(fake, "reload_error", urllib.error.HTTPError(
                     "http://127.0.0.1:9090/configs", 400, "Bad Request", {},
                     io.BytesIO(b'{"message": "path is not subpath of home directory"}'))))):
            change()
            if prepare:
                prepare()
            del fake.events[:]
            logged = []
            ok, message = apply.apply_config(st, log=logged.append)
            fake.reload_error = None
            self.check(f"mihomo is restarted when {label}",
                       ok and "mihomo restarted" in message and fake.count(RESTART) == 1, f"{message} {fake.events}")
            if label == "the reload is refused":
                self.check("after trying the reload, and the log says why it was refused",
                           RELOAD in fake.events and any("path is not subpath" in m for m in logged), logged)
            elif label != "mihomo does not run":
                self.check(f"without a reload when {label}", RELOAD not in fake.events, str(fake.events))


class TransactionTest(support.TestCase):
    """When mihomo does not come up with the config an apply wrote, the last good one goes back."""

    def test_last_good_config_is_put_back(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        apply.apply_config(st, log=lambda m: None)
        good = config_on_disk()
        fake.comes_up = lambda text: "external-controller: \"127.0.0.1:9091\"" not in text
        st.data["settings"]["external_controller"] = "127.0.0.1:9091"
        del fake.events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the apply fails and says that the last good config is back",
                   not ok and "the last good config was put back and mihomo restarted with it" in message, message)
        self.check("with mihomo's log", "start failed" in message, message)
        self.check("mihomo was restarted with the config written, then with the last good one",
                   fake.count(RESTART) == 2 and fake.config == good, str(fake.events))
        self.check("the last good config is on disk again and counts as loaded",
                   config_on_disk() == good and not os.path.exists(apply._unloaded_marker()))
        self.check("the failure is an alert of the event apply",
                   [event for event, _ in fake.alerts] == ["apply"], str(fake.alerts))
        self.check("comes up is decided by polling the controller, not by a fixed wait",
                   "controller GET /version" in fake.events, str(fake.events))

    def test_mihomo_that_comes_up_without_its_tun_device_has_not_come_up(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        apply.apply_config(st, log=lambda m: None)
        good = config_on_disk()
        original = fake.run

        def run(cmd, check=False, timeout=60):
            if cmd[:5] == ["ip", "-o", "link", "show", "dev"] and "mixed-port: 7003" in (fake.config or ""):
                fake.events.append("ip link: no TUN device")
                return subprocess.CompletedProcess(cmd, 1, "", 'Device "Meta" does not exist.')
            return original(cmd, check, timeout)

        self.patch(host, "run", run)
        st.data["settings"]["mixed_port"] = 7003
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("a reload after which the TUN device is missing is rolled back",
                   not ok and RELOAD in fake.events and config_on_disk() == good, f"{message} {fake.events}")
        os.remove(paths.TUN_DEVICE_NODE)
        self.check("on a host without the TUN driver there is no device to wait for",
                   mihomo.is_up(st.data["settings"]) is True)

    def test_first_config_that_does_not_come_up(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        fake.comes_up = lambda text: False
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("without an earlier config there is nothing to put back, and the apply says so",
                   not ok and "no earlier config to put back" in message and "start failed" in message, message)
        self.check("the config stays written, waiting to be loaded",
                   os.path.exists(paths.MIHOMO_CONFIG) and os.path.exists(apply._unloaded_marker()))

    def test_firewall_goes_with_a_config_put_back_without_the_mark(self):
        st = deployed_store()
        st.data["settings"]["ipv6_guard"] = False      # no firewall part: the first config has no mark
        fake = FakeMihomo(self)
        apply.apply_config(st, log=lambda m: None)
        fake.comes_up = lambda text: "routing-mark" not in text
        st.data["settings"]["kill_switch"] = True
        del fake.events[:]
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the firewall went in before the restart and out again with the config put back",
                   not ok and fake.events.index("nft -f " + killswitch.rules_file())
                   < fake.events.index("nft delete table inet exitwarden"), f"{message} {fake.events}")

    def test_config_mihomo_never_ran_is_not_kept_as_good(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        apply.apply_config(st, log=lambda m: None)
        good = config_on_disk()
        st.data["settings"]["mixed_port"] = 7004
        apply.apply_config(st, restart=False, log=lambda m: None)
        st.data["settings"]["mixed_port"] = 7005
        fake.comes_up = lambda text: "mixed-port: 7005" not in text
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("a config written without loading it is not the last good one: the one mihomo ran is",
                   not ok and config_on_disk() == good, message)


class OneApplyAtATimeTest(support.TestCase):

    def hold_lock(self):
        """Take the apply lock as another process would; returns the function that lets it go."""
        os.makedirs(os.path.dirname(apply.lock_file()), exist_ok=True)
        f = open(apply.lock_file(), "a")
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        return f.close

    @unittest.skipUnless(fcntl, "no fcntl on this system")
    def test_apply_waits_for_another_one(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        release = self.hold_lock()
        logged, results = [], []
        worker = threading.Thread(target=lambda: results.append(apply.apply_config(st, log=logged.append)))
        worker.start()
        time.sleep(0.6)
        self.check("while another apply holds the lock, this one waits and says so",
                   not results and RESTART not in fake.events
                   and any("Another apply is running" in m for m in logged), str(logged))
        release()
        worker.join(10)
        self.check("once it is free, the apply runs", results and results[0][0] is True, str(results))

    @unittest.skipUnless(fcntl, "no fcntl on this system")
    def test_apply_gives_up_after_the_timeout(self):
        st = deployed_store()
        fake = FakeMihomo(self)
        self.patch(apply, "LOCK_TIMEOUT", 0.5)
        release = self.hold_lock()
        self.addCleanup(release)
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("after the timeout the apply gives up with a message that names the lock file",
                   not ok and apply.lock_file() in message and "Another apply" in message
                   and RESTART not in fake.events and not os.path.exists(paths.MIHOMO_CONFIG), message)

    def test_apply_renders_the_state_saved_meanwhile(self):
        """An apply that waited renders what another writer saved in the meantime."""
        st = deployed_store()
        fake = FakeMihomo(self)
        other = store.Store(st.path)
        other.set_rules([{"value": "saved-meanwhile.example", "type": "domain-suffix", "policy": "DIRECT"}])
        other.save()
        ok, message = apply.apply_config(st, log=lambda m: None)
        self.check("the state saved by the other writer is the one applied",
                   ok and "saved-meanwhile.example" in config_on_disk(), message)
        unsaved = store.Store(support.tmp_path())
        unsaved.add_node(support.node(name="in memory only"))
        apply.apply_config(unsaved, log=lambda m: None)
        self.check("a state that was never saved is applied as it is in memory", "in memory only" in config_on_disk())
