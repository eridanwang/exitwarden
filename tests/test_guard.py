"""The kill switch's watchdog: it probes the exit node through mihomo's controller and moves the
gate."""

import urllib.parse

from tests import support
from exitwarden import config_gen, controller, guard, killswitch


class FakeMihomo:
    """The controller endpoints the watchdog uses, for one exit node that can be up or down."""

    def __init__(self, gate=guard.BLOCKED):
        self.gate, self.node_up, self.has_gate, self.paths = gate, True, True, []
        self.unreachable_site = ""       # a test site this node cannot reach although it is up

    def request(self, method, path, settings, body=None, timeout=10):
        self.paths.append(path)
        name = urllib.parse.unquote(path.split("/")[2].split("?")[0])
        if "/delay" in path:
            if not self.node_up or (self.unreachable_site and self.unreachable_site in urllib.parse.unquote(path)):
                raise OSError("timeout")
            return {"delay": 42}
        if name == "PROXY" and method == "GET":
            return {"name": "PROXY", "now": "node-a"}
        if name == config_gen.KILL_SWITCH_GROUP and self.has_gate:
            if method == "PUT":
                self.gate = body["name"]
                return {}
            return {"name": name, "now": self.gate}
        raise OSError("not found: " + path)


class WatchdogTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.settings = support.settings(kill_switch=True)

    def mihomo(self, gate=guard.BLOCKED):
        """Install a fake mihomo as the controller, with the gate in the position `gate`."""
        fake = FakeMihomo(gate)
        self.patch(controller, "request", fake.request)
        return fake

    def test_gate_follows_the_exit_node(self):
        """The watchdog opens the gate while the exit node answers and closes it when it stops.

        mihomo starts with the gate closed. Two failed checks in a row close it again, and the
        first check that succeeds opens it."""
        mihomo, notes = self.mihomo(), []
        dog = guard.Watchdog(notify=lambda settings, title, msg, event="general": notes.append((event, msg)),
                             clock=lambda: 1000.0)
        seen = dog.step(self.settings)
        self.check("a node that answers opens the gate",
                   seen["action"] == guard.OPEN and mihomo.gate == "PASS", str(seen))
        mihomo.node_up = False
        self.check("one failed check changes nothing",
                   dog.step(self.settings)["action"] is None and mihomo.gate == "PASS")
        self.check("the second failed check in a row blocks",
                   dog.step(self.settings)["action"] == guard.BLOCKED and mihomo.gate == "REJECT")
        mihomo.paths.clear()
        self.check("it stays blocked while the node is down",
                   dog.step(self.settings)["action"] is None and mihomo.gate == "REJECT")
        self.check("the node is still probed while blocked", any("/delay" in p for p in mihomo.paths))
        mihomo.node_up = True
        self.check("the first check that succeeds restores traffic",
                   dog.step(self.settings)["action"] == guard.OPEN and mihomo.gate == "PASS")
        self.check("the outage is reported once, when it ends, as a kill switch event",
                   len(notes) == 1 and notes[0][0] == "kill_switch" and "node-a" in notes[0][1]
                   and "blocked for" in notes[0][1], str(notes))
        self.check("the panel status shows the gate", killswitch.status(self.settings)["gate"] == "open")

    def test_one_test_site_out_of_reach(self):
        """A check fails only when none of the test sites can be fetched through the node."""
        mihomo = self.mihomo(guard.OPEN)
        mihomo.unreachable_site = "gstatic.com"
        dog = guard.Watchdog(notify=lambda settings, title, msg, event="general": None)
        self.check("one unreachable test site does not count as the node being down",
                   guard.observe(self.settings)["healthy"] is True
                   and [dog.step(self.settings)["action"] for _ in range(3)] == [None] * 3
                   and mihomo.gate == "PASS")

    def test_running_config_without_the_gate(self):
        """mihomo may still run a config that was rendered with the kill switch off."""
        mihomo = self.mihomo()
        mihomo.has_gate = False
        seen = guard.Watchdog(notify=lambda settings, title, msg, event="general": None).step(self.settings)
        self.check("a running config without the gate is left alone",
                   seen["gate"] is None and seen["action"] is None)

    def test_interval_between_checks(self):
        self.check("the check interval has a floor",
                   guard.interval({"kill_switch_interval": 1}) == guard.MIN_INTERVAL and guard.interval({}) == 30)
