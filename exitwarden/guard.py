"""Exit-node watchdog: the part of the kill switch that reacts to the node going down.

With `kill_switch` on, the rendered config puts the rule `MATCH,KILL-SWITCH` right after the rules
for local networks. KILL-SWITCH is a selector with the members REJECT and PASS. mihomo skips a
rule whose policy resolves to PASS, so while PASS is selected the rule has no effect; while REJECT
is selected every connection that is not LAN traffic ends there, whatever rule it would have
matched further down.

This module decides which of the two is selected. At an interval it asks mihomo to fetch a test
URL through the current exit node (a second URL is tried before a check counts as failed).
After FAILS_TO_BLOCK failed checks in a row it selects REJECT;
the first check that succeeds selects PASS again. It talks to mihomo's controller only, so the
node keeps being probed while traffic is blocked: a probe does not pass through the rules.

Traffic while mihomo itself is not running is the firewall layer's business (see killswitch).
"""

from __future__ import annotations

import time
import urllib.parse

from . import config_gen, controller, values
from . import notify as _notify          # Watchdog takes a parameter named notify
from .log import get_logger
from .store import Store

_log = get_logger("guard")

OPEN, BLOCKED = "PASS", "REJECT"     # the selector members, by what they mean for traffic

FAILS_TO_BLOCK = 2                   # failed checks in a row before traffic is blocked
PROBE_TIMEOUT_MS = 5000
# A check fails only if none of these can be fetched through the node, so that one test site
# being unreachable from the node's network is not taken for the node being down.
PROBE_URLS = (controller.DELAY_TEST_URL, "http://cp.cloudflare.com/generate_204")
MIN_INTERVAL = 5                     # seconds; shorter intervals only add probe traffic
RETRY_SECONDS = 2                    # pause between attempts while the controller does not answer


def interval(settings: dict) -> int:
    """Seconds between checks, from the `kill_switch_interval` setting."""
    return max(MIN_INTERVAL, values.safe_int(settings.get("kill_switch_interval"), 30))


def _proxy(name: str, settings: dict) -> dict:
    return controller.request("GET", "/proxies/" + urllib.parse.quote(name, safe=""), settings, timeout=5)


def gate(settings: dict):
    """Position of the gate, OPEN or BLOCKED; None when it cannot be read because mihomo does not
    answer or runs a config rendered without the kill switch."""
    try:
        now = _proxy(config_gen.KILL_SWITCH_GROUP, settings).get("now")
    except Exception:
        return None
    return now if now in (OPEN, BLOCKED) else None


def exit_name(settings: dict):
    """Name of the proxy the PROXY selector uses right now (a node, or AUTO), or None."""
    try:
        return _proxy("PROXY", settings).get("now") or None
    except Exception:
        return None


def observe(settings: dict) -> dict:
    """One look at mihomo: {"gate", "exit", "healthy"}. `healthy` is None when there is nothing
    to probe (no gate, or no exit selected)."""
    position = gate(settings)
    name = exit_name(settings) if position is not None else None
    healthy = None
    if name:
        healthy = any(controller.delay(name, settings, timeout=PROBE_TIMEOUT_MS, url=u) is not None
                      for u in PROBE_URLS)
    return {"gate": position, "exit": name, "healthy": healthy}


class Watchdog:
    """Keeps the count of failed checks between steps and moves the gate."""

    def __init__(self, notify=None, clock=time.time):
        self.fails = 0
        self.blocked_since = None        # when this watchdog closed the gate
        self.notify = notify or _notify.notify
        self.clock = clock

    def step(self, settings: dict) -> dict:
        """Check once and move the gate if the result calls for it. Returns the observation with
        "action": OPEN or BLOCKED when the gate was moved, else None."""
        seen = observe(settings)
        seen["action"] = None
        if seen["gate"] is None or seen["healthy"] is None:
            return seen
        if seen["healthy"]:
            self.fails = 0
            want = OPEN
        else:
            self.fails += 1
            want = BLOCKED if self.fails >= FAILS_TO_BLOCK else seen["gate"]
        if want == seen["gate"]:
            return seen
        ok, info = controller.select(config_gen.KILL_SWITCH_GROUP, want, settings)
        if not ok:
            _log.error("could not move the kill switch to %s: %s", want, info)
            return seen
        seen["action"] = want
        if want == BLOCKED:
            self.blocked_since = self.clock()
            _log.warning("exit node %s does not answer: non-LAN traffic is blocked", seen["exit"])
        elif self.blocked_since is None:
            # The gate was closed before this watchdog started (mihomo starts with it closed).
            _log.info("exit node %s answers: non-LAN traffic is allowed", seen["exit"])
        else:
            # An outage is reported when it ends, not when it begins: while traffic is blocked
            # nothing leaves this host, a webhook call included.
            since, self.blocked_since = self.blocked_since, None
            self.notify(settings, "Kill switch",
                        "exit node %s answers again, traffic is restored (it was blocked for %d s, since %s)" % (
                            seen["exit"], max(0, int(self.clock() - since)),
                            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since))),
                        event="kill_switch")
        return seen


def run(sleep=time.sleep) -> None:
    """Run the watchdog until the process is stopped. Settings are read again for every check, so
    a changed interval or a switched-off kill switch takes effect without a restart."""
    dog = Watchdog()
    while True:
        settings = Store().data["settings"]
        if not settings.get("kill_switch"):
            sleep(interval(settings))
            continue
        try:
            seen = dog.step(settings)
        except Exception:
            _log.exception("kill switch check failed")
            seen = {"gate": None}
        sleep(RETRY_SECONDS if seen["gate"] is None else interval(settings))
