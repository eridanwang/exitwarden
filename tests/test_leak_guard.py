"""The watchdog's leak protection: its check options, failing over to another node, the pause, the
gate's history, the exit IP; and the commands `exitwarden guard --once` and `exitwarden
killswitch`."""

import contextlib
import io
import ipaddress
import os
import shutil
import subprocess
import urllib.parse

from tests import support
from exitwarden import __main__ as cli
from exitwarden import config_gen, controller, guard, health, host, killswitch, paths, store


class FakeMihomo:
    """The controller endpoints the watchdog uses: the PROXY group with its nodes, the gate, the
    delay of one node and of the whole group. A node answers while it is in `up`."""

    def __init__(self, nodes=("node-a",)):
        self.gate, self.now, self.all, self.up = guard.BLOCKED, nodes[0], list(nodes), set(nodes)
        self.urls = []                  # the test URLs of the delay requests, in order

    def request(self, method, path, settings, body=None, timeout=10):
        parts = urllib.parse.urlsplit(path)
        segments = [urllib.parse.unquote(s) for s in parts.path.split("/")]
        query = urllib.parse.parse_qs(parts.query)
        if segments[1] == "group":
            found = {name: 42 for name in self.all if name in self.up}
            if not found:
                raise OSError("get delay: all proxies timeout")
            return found
        name = segments[2]
        if segments[-1] == "delay":
            self.urls.append(query["url"][0])
            if name in self.up:
                return {"delay": 42}
            raise OSError("timeout")
        if name == "PROXY":
            if method == "PUT":
                self.now = body["name"]
                return {}
            return {"name": "PROXY", "now": self.now, "all": self.all + ["AUTO"]}
        if name == config_gen.KILL_SWITCH_GROUP:
            if method == "PUT":
                self.gate = body["name"]
                return {}
            return {"name": name, "now": self.gate}
        raise OSError("not found: " + path)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class WatchdogTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.notes, self.clock = [], Clock()
        self.mihomo = FakeMihomo(("node-a", "node-b"))
        self.patch(controller, "request", self.mihomo.request)

    def dog(self):
        return guard.Watchdog(notify=lambda settings, title, msg, event="general": self.notes.append((event, msg)),
                              clock=self.clock)

    def test_checks_follow_the_settings(self):
        on = support.settings(kill_switch=True, kill_switch_fails=1, exit_ip_check_minutes=0,
                              kill_switch_probe_urls=["http://probe.example/204"])
        dog = self.dog()
        self.check("the gate opens", dog.step(on)["action"] == guard.OPEN)
        self.mihomo.up.clear()
        self.check("with kill_switch_fails 1 one failed check blocks", dog.step(on)["action"] == guard.BLOCKED)
        self.check("the test URLs of the settings are used", set(self.mihomo.urls) == {"http://probe.example/204"},
                   self.mihomo.urls)
        self.check("an empty list means the default URLs",
                   guard.probe_urls(dict(on, kill_switch_probe_urls=[])) == ["http://www.gstatic.com/generate_204",
                                                                         "http://cp.cloudflare.com/generate_204"])

    def test_failover(self):
        on = support.settings(kill_switch=True, kill_switch_failover=True, exit_ip_check_minutes=0)
        dog = self.dog()
        dog.step(on)
        self.mihomo.up.discard("node-a")
        self.check("one failed check changes nothing", dog.step(on)["action"] is None and self.mihomo.now == "node-a")
        seen = dog.step(on)
        self.check("then another node that answers is selected, and the gate stays open",
                   self.mihomo.now == "node-b" and self.mihomo.gate == guard.OPEN and seen["action"] is None, seen)
        self.check("the notification says so", self.notes and self.notes[-1][0] == "kill_switch"
                   and "node-a does not answer" in self.notes[-1][1] and "node-b is now the exit" in self.notes[-1][1]
                   and "failover" in self.notes[-1][1], self.notes)
        self.check("and the history", "node-b is now the exit" in killswitch.history()[-1]["reason"])
        self.mihomo.up.clear()
        dog.step(on)
        self.check("when no node answers the gate closes", dog.step(on)["action"] == guard.BLOCKED
                   and "does not answer" in killswitch.history()[-1]["reason"])

    def test_no_failover_by_default(self):
        on = support.settings(kill_switch=True, exit_ip_check_minutes=0)
        dog = self.dog()
        dog.step(on)
        self.mihomo.up.discard("node-a")
        dog.step(on)
        self.check("the gate closes, the exit stays", dog.step(on)["action"] == guard.BLOCKED
                   and self.mihomo.now == "node-a")

    def test_history_of_the_gate(self):
        on = support.settings(kill_switch=True, exit_ip_check_minutes=0)
        dog = self.dog()
        dog.step(on)
        self.mihomo.up.clear()
        dog.step(on)
        dog.step(on)
        self.mihomo.up.add("node-a")
        dog.step(on)
        self.check("each change with its states and reason", [(e["from"], e["to"], e["reason"])
                                                              for e in killswitch.history()] == [
            ("blocked", "open", "Exit node node-a answers"),
            ("open", "blocked", "Exit node node-a does not answer (2 failed checks in a row)"),
            ("blocked", "open", "Exit node node-a answers")], killswitch.history())
        self.check("the outage is reported once, when it ends",
                   len(self.notes) == 1 and "answers again" in self.notes[0][1])

    def test_pause(self):
        on = support.settings(kill_switch=True, exit_ip_check_minutes=0)
        dog = self.dog()
        killswitch.set_pause(5, now=self.clock.now)
        self.mihomo.up.clear()
        seen = dog.step(on)
        self.check("while paused the gate opens, also with the node down",
                   seen.get("paused") and self.mihomo.gate == guard.OPEN and seen["action"] == guard.OPEN, seen)
        for _ in range(3):
            dog.step(on)
        self.check("and stays open", self.mihomo.gate == guard.OPEN and dog.fails == 0)
        self.clock.now += 5 * 60
        dog.step(on)
        self.check("when the pause ends the watchdog ends it", killswitch.pause_record() == {}
                   and ("paused", "open", "The pause ended") in [(e["from"], e["to"], e["reason"])
                                                                 for e in killswitch.history()])
        self.check("and moves the gate again", dog.step(on)["action"] == guard.BLOCKED)


class PauseCommandTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.ran = []

        def run(cmd, check=False, timeout=60):
            self.ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.patch(shutil, "which", support.which_with_nft)
        self.patch(host, "run", run)
        self.mihomo = FakeMihomo()
        self.patch(controller, "request", self.mihomo.request)

    def test_pause_and_resume(self):
        off = support.settings()
        self.check("nothing to pause with the kill switch off", guard.pause(off, 10, log=lambda m: None)[0] is False)
        on = support.settings(kill_switch=True)
        self.check("a pause lasts 1 to 1440 minutes", not guard.pause(on, 0, log=lambda m: None)[0]
                   and not guard.pause(on, 1441, log=lambda m: None)[0] and killswitch.pause_record() == {})
        killswitch.load_firewall(on, log=lambda m: None)
        del self.ran[:]
        ok, message = guard.pause(on, 15, log=lambda m: None)
        self.check("pausing opens the gate and loads the paused rules",
                   ok and self.mihomo.gate == guard.OPEN
                   and ["/usr/sbin/nft", "-f", killswitch.paused_rules_file()] in self.ran
                   and "paused for 15 minutes" in message, f"{message} {self.ran}")
        self.check("and is in the history", (killswitch.history()[-1]["from"], killswitch.history()[-1]["to"])
                   == ("blocked", "paused"))
        del self.ran[:]
        ok, message = guard.resume(on, log=lambda m: None)
        self.check("resuming loads the full rules again", ok and killswitch.pause_record() == {}
                   and ["/usr/sbin/nft", "-f", killswitch.rules_file()] in self.ran
                   and not os.path.exists(killswitch.paused_rules_file()), f"{message} {self.ran}")
        self.check("and is in the history", (killswitch.history()[-1]["from"], killswitch.history()[-1]["to"],
                                             killswitch.history()[-1]["reason"]) == ("paused", "open", "Resumed by the user"))
        self.check("resuming without a pause says so", guard.resume(on, log=lambda m: None) == (
            False, "The kill switch is not paused"))


class ExitIdentityTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.notes, self.clock, self.answers = [], Clock(), []
        self.mihomo = FakeMihomo()
        self.patch(controller, "request", self.mihomo.request)
        self.lookups = []

        def exit_ip(settings, timeout=10):
            self.lookups.append(self.mihomo.gate)
            answer = self.answers.pop(0) if self.answers else "203.0.113.7"
            return (answer, "") if answer else ("", "no answer")

        self.patch(health, "exit_ip", exit_ip)

    def dog(self):
        return guard.Watchdog(notify=lambda settings, title, msg, event="general": self.notes.append((event, msg)),
                              clock=self.clock)

    def test_exit_ip_is_recorded_and_a_change_reported(self):
        on = support.settings(kill_switch=True, exit_ip_check_minutes=1)
        dog = self.dog()
        dog.step(on)
        self.check("without an expected exit the lookup waits for the open gate", self.lookups == [])
        self.clock.now += 5
        seen = dog.step(on)
        self.check("then the exit IP is looked up and recorded", self.lookups == [guard.OPEN]
                   and seen.get("exit_ip") == "203.0.113.7" and killswitch.exit_ip_record()["ip"] == "203.0.113.7")
        self.clock.now += 30
        dog.step(on)
        self.check("not again before the minutes are up", len(self.lookups) == 1)
        self.answers = ["198.51.100.9"]
        self.clock.now += 60
        dog.step(on)
        self.check("a changed exit IP is reported as an exit_ip event", self.notes == [
            ("exit_ip", "The exit IP changed from 203.0.113.7 to 198.51.100.9")], self.notes)
        self.answers = [""]
        self.clock.now += 60
        dog.step(on)
        self.check("a failed lookup changes nothing", killswitch.exit_ip_record()["ip"] == "198.51.100.9"
                   and self.mihomo.gate == guard.OPEN)

    def test_expected_exit(self):
        on = support.settings(kill_switch=True, exit_ip_check_minutes=10, expected_exit=["203.0.113.0/24"])
        dog = self.dog()
        self.answers = ["198.51.100.9"]
        seen = dog.step(on)
        self.check("an exit IP outside the expected ranges keeps the gate closed, the lookup made while it is",
                   self.lookups == [guard.BLOCKED] and self.mihomo.gate == guard.BLOCKED and seen["action"] is None)
        self.answers = ["203.0.113.7"]
        self.clock.now += 5
        seen = dog.step(on)
        self.check("it is looked up at every check while it is outside, and inside again opens the gate",
                   len(self.lookups) == 2 and seen["action"] == guard.OPEN, seen)
        self.check("the history says why", killswitch.history()[-1]["reason"]
                   == "Exit node node-a answers and the exit IP 203.0.113.7 is in the expected exit")
        self.answers = ["198.51.100.9"]
        self.clock.now += 600
        seen = dog.step(on)
        self.check("an exit IP that moves outside closes the gate, with the reason",
                   seen["action"] == guard.BLOCKED and killswitch.history()[-1]["reason"]
                   == "The exit IP 198.51.100.9 is outside the expected exit")
        self.check("and the change is reported first", self.notes[-1] == (
            "exit_ip", "The exit IP changed from 203.0.113.7 to 198.51.100.9, which is outside the expected exit"))
        self.answers = [""]
        self.clock.now += 5
        dog.step(on)
        self.check("a failed lookup keeps it closed", self.mihomo.gate == guard.BLOCKED)
        self.answers = ["203.0.113.8"]
        self.clock.now += 5
        dog.step(on)
        self.check("the next lookup inside opens it, and the outage is reported", self.mihomo.gate == guard.OPEN
                   and self.notes[-1][0] == "kill_switch" and "restored" in self.notes[-1][1], self.notes)

    def test_a_new_exit_or_new_ranges_are_looked_up_at_the_next_check(self):
        self.mihomo.all.append("node-b")
        self.mihomo.up.add("node-b")
        on = support.settings(kill_switch=True, exit_ip_check_minutes=10, expected_exit=["203.0.113.0/24"])
        dog = self.dog()
        dog.step(on)
        self.clock.now += 5
        dog.step(on)
        self.check("an exit IP inside the ranges opens the gate, and the next lookup waits for its minutes",
                   self.mihomo.gate == guard.OPEN and len(self.lookups) == 1, self.lookups)
        self.mihomo.now = "node-b"
        self.answers = ["198.51.100.9"]
        self.clock.now += 5
        seen = dog.step(on)
        self.check("a switch to another exit is looked up at the next check, and outside the ranges closes the gate",
                   len(self.lookups) == 2 and seen["action"] == guard.BLOCKED
                   and killswitch.history()[-1]["reason"] == "The exit IP 198.51.100.9 is outside the expected exit")
        self.mihomo.now = "node-a"
        self.clock.now += 5
        dog.step(on)
        self.clock.now += 5
        dog.step(on)
        self.check("back on the first exit, inside again opens the gate and the lookups wait again",
                   self.mihomo.gate == guard.OPEN and len(self.lookups) == 3, self.lookups)
        narrower = dict(on, expected_exit=["198.51.100.0/24"])
        self.clock.now += 5
        seen = dog.step(narrower)
        self.check("ranges that leave the exit out are looked up at the next check, and close the gate",
                   len(self.lookups) == 4 and seen["action"] == guard.BLOCKED, self.lookups)

    def test_address_in_a_range(self):
        net = ipaddress.ip_network("203.0.113.0/24")
        self.check("an address in the range", health.address_in("203.0.113.9", net))
        self.check("outside, of the other family, or none",
                   not health.address_in("198.51.100.1", net) and not health.address_in("2001:db8::1", net)
                   and not health.address_in("x", net))


class CommandTest(support.TestCase):

    def run_cli(self, *argv):
        out, code = io.StringIO(), 0
        with contextlib.redirect_stdout(out):
            try:
                args = cli.build_parser().parse_args(list(argv))
                args.func(args)
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue()

    def test_guard_once_prints_in_sentences(self):
        st = store.Store()
        st.data["settings"].update(kill_switch=True, exit_ip_check_minutes=0)
        st.save()
        mihomo = FakeMihomo()
        self.patch(controller, "request", mihomo.request)
        _, out = self.run_cli("guard", "--once")
        self.check("the gate, the exit and the move, each on a line with a capitalised label",
                   out == "Gate: blocked\nExit: node-a (answers)\nMoved the gate to open\n", out)
        mihomo.up.clear()
        _, out = self.run_cli("guard", "--once")
        self.check("a node that does not answer", out == "Gate: open\nExit: node-a (does not answer)\n", out)
        self.patch(controller, "request", support._no_controller)
        _, out = self.run_cli("guard", "--once")
        self.check("without mihomo", out == "Gate: not available\nExit: none (not probed)\n", out)

    def test_killswitch_commands(self):
        code, out = self.run_cli("killswitch", "history")
        self.check("an empty history says so", code == 0 and out == "The gate has not changed yet\n", out)
        killswitch.record_gate("open", "blocked", "Exit node a does not answer (2 failed checks in a row)", now=0)
        code, out = self.run_cli("killswitch", "history")
        self.check("a change is one line", out.endswith("  open -> blocked  Exit node a does not answer "
                                                        "(2 failed checks in a row)\n"), out)
        code, out = self.run_cli("killswitch", "pause", "10")
        self.check("pausing with the kill switch off fails with the reason",
                   code == 1 and out == "The kill switch is off, so there is nothing to pause\n", out)
        code, out = self.run_cli("killswitch", "resume")
        self.check("resuming without a pause fails with the reason",
                   code == 1 and out == "The kill switch is not paused\n", out)
        self.check("the unit of the firewall is not touched", not os.path.exists(paths.KILLSWITCH_SERVICE))
