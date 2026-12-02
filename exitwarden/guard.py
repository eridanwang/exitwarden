"""Exit-node watchdog: the part of the kill switch that reacts to the exit node going down, to the
exit IP leaving the expected ranges, and to a pause.

With `kill_switch` on, the rendered config puts the rule `MATCH,KILL-SWITCH` right after the rules
for local networks. KILL-SWITCH is a selector with the members REJECT and PASS. mihomo skips a
rule whose policy resolves to PASS, so while PASS is selected the rule has no effect; while REJECT
is selected every connection that is not LAN traffic ends there, whatever rule it would have
matched further down.

This module decides which of the two is selected. At an interval it asks mihomo to fetch the test
URLs (`kill_switch_probe_urls`) through the current exit node; a check fails when none of them can
be fetched, so that one test site being unreachable from the node's network is not taken for the
node being down. After `kill_switch_fails` failed checks in a row it selects REJECT, unless
`kill_switch_failover` finds another node of the PROXY group that answers and selects that one
instead. The first check that succeeds selects PASS again. It talks to mihomo's controller only,
so the node keeps being probed while traffic is blocked: a probe does not pass through the rules.

With `exit_ip_check_minutes` set it also looks the exit IP up through the proxy, at that interval
and after the exit or the expected ranges change, records it and reports a change; with
`expected_exit` set, an exit IP outside those ranges closes the gate as well, until a later lookup
finds it inside again. While the kill switch is paused the gate stays
open. Every change of the gate goes to the history (killswitch.history).

Traffic while mihomo itself is not running is the firewall layer's business (see killswitch).
"""

from __future__ import annotations

import os
import time
import urllib.parse

from . import config_gen, controller, health, killswitch, paths, values
from . import notify as _notify          # Watchdog takes a parameter named notify
from . import settings as _settings
from .log import get_logger
from .store import Store

_log = get_logger("guard")

OPEN, BLOCKED = "PASS", "REJECT"     # the selector members, by what they mean for traffic
STATES = {OPEN: "open", BLOCKED: "blocked"}

PROBE_TIMEOUT_MS = 5000
MIN_INTERVAL = 5                     # seconds; shorter intervals only add probe traffic
RETRY_SECONDS = 2                    # pause between attempts while the controller does not answer
MAX_PAUSE_MINUTES = 1440


def interval(settings: dict) -> int:
    """Seconds between checks, from the `kill_switch_interval` setting."""
    return max(MIN_INTERVAL, values.safe_int(settings.get("kill_switch_interval"), 30))


def fails_to_block(settings: dict) -> int:
    """Failed checks in a row before traffic is blocked, from `kill_switch_fails`."""
    return max(1, values.safe_int(settings.get("kill_switch_fails"), 2))


def probe_urls(settings: dict) -> list:
    """The test URLs, from `kill_switch_probe_urls`; the default ones when it is empty."""
    urls = settings.get("kill_switch_probe_urls")
    return list(urls) if isinstance(urls, list) and urls else _settings.default("kill_switch_probe_urls")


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


def answers(name: str, settings: dict) -> bool:
    """Whether mihomo can fetch one of the test URLs through the proxy `name`."""
    return any(controller.delay(name, settings, timeout=PROBE_TIMEOUT_MS, url=u) is not None
               for u in probe_urls(settings))


def observe(settings: dict) -> dict:
    """One look at mihomo: {"gate", "exit", "healthy"}. `healthy` is None when there is nothing
    to probe (no gate, or no exit selected)."""
    position = gate(settings)
    name = exit_name(settings) if position is not None else None
    return {"gate": position, "exit": name, "healthy": answers(name, settings) if name else None}


def move_gate(settings: dict, want: str, reason: str, old: str = "unknown") -> bool:
    """Select `want` in the KILL-SWITCH group and add the change to the history."""
    ok, info = controller.select(config_gen.KILL_SWITCH_GROUP, want, settings)
    if not ok:
        _log.error("could not move the kill switch to %s: %s", want, info)
        return False
    killswitch.record_gate(old, STATES[want], reason)
    return True


def fail_over(settings: dict, failed: str):
    """Select a node of the PROXY group other than `failed` (and other than AUTO) that answers a
    test URL; returns its name, or None when none answers. The group is tested in one request,
    all its members at once."""
    try:
        members = [m for m in _proxy("PROXY", settings).get("all") or []
                   if m not in (failed, "AUTO", "DIRECT", "REJECT")]
    except Exception:
        return None
    for url in probe_urls(settings) if members else []:
        try:
            delays = controller.request(
                "GET", f"/group/PROXY/delay?url={urllib.parse.quote(url, safe='')}"
                       f"&timeout={PROBE_TIMEOUT_MS}", settings, timeout=PROBE_TIMEOUT_MS / 1000 + 5)
        except Exception:
            continue
        found = next((m for m in members if isinstance(delays.get(m), int) and delays[m] > 0), None)
        if found and controller.select("PROXY", found, settings)[0]:
            return found
    return None


class Watchdog:
    """Keeps the count of failed checks and what it found about the exit between steps, and moves
    the gate."""

    def __init__(self, notify=None, clock=time.time):
        self.fails = 0
        self.blocked_since = None        # when this watchdog closed the gate
        self.looked_up = None            # when the exit IP was last looked up
        self.looked_for = None           # the exit and the expected ranges of that lookup
        self.outside = ""                # the exit IP while it is outside the expected ranges
        self.notify = notify or _notify.notify
        self.clock = clock

    def step(self, settings: dict) -> dict:
        """Check once and move the gate if the result calls for it. Returns the observation with
        "action": OPEN or BLOCKED when the gate was moved, else None; "paused" while the kill
        switch is paused; and "exit_ip" when the exit IP was looked up."""
        now = self.clock()
        if killswitch.pause_record() and not killswitch.paused_until(now):
            resume(settings, "The pause ended", log=_log.info)
        seen = observe(settings)
        seen["action"] = None
        if seen["gate"] is None:
            return seen
        if killswitch.paused_until(now):
            seen["paused"] = True
            if seen["gate"] != OPEN and move_gate(settings, OPEN, "The kill switch is paused",
                                                  STATES[seen["gate"]]):
                seen["action"] = OPEN
            return seen
        self._check_exit(settings, seen, now)
        node_ok = seen["healthy"]
        if node_ok is True:
            self.fails = 0
        elif node_ok is False:
            self.fails += 1
            if self.fails < fails_to_block(settings):
                node_ok = None                    # not enough failed checks to act on yet
            elif settings.get("kill_switch_failover"):
                other = fail_over(settings, seen["exit"])
                if other:
                    self.fails, node_ok = 0, True
                    message = f"Exit node {seen['exit']} does not answer, so {other} is now the exit"
                    _log.warning(message)
                    killswitch.record_gate(STATES[seen["gate"]], STATES[seen["gate"]], message)
                    self.notify(settings, "Kill switch", message + " (failover)", event="kill_switch")
                    seen["exit"], seen["healthy"] = other, True
        if self.outside:
            want, reason = BLOCKED, f"The exit IP {self.outside} is outside the expected exit"
        elif node_ok is True:
            want, reason = OPEN, f"Exit node {seen['exit']} answers"
            if seen.get("exit_ip") and config_gen.expected_exit(settings):
                reason += f" and the exit IP {seen['exit_ip']} is in the expected exit"
        elif node_ok is False:
            want, reason = BLOCKED, (f"Exit node {seen['exit']} does not answer ({self.fails} failed "
                                     f"check{'s' if self.fails != 1 else ''} in a row)")
        else:
            want, reason = seen["gate"], ""
        if want == seen["gate"] or not move_gate(settings, want, reason, STATES[seen["gate"]]):
            return seen
        seen["action"] = want
        if want == BLOCKED:
            self.blocked_since = now
            _log.warning("%s: non-LAN traffic is blocked", reason)
        elif self.blocked_since is None:
            # The gate was closed before this watchdog started (mihomo starts with it closed).
            _log.info("%s: non-LAN traffic is allowed", reason)
        else:
            # An outage is reported when it ends, not when it begins: while traffic is blocked
            # nothing leaves this host, a webhook call included.
            since, self.blocked_since = self.blocked_since, None
            self.notify(settings, "Kill switch",
                        "%s again, traffic is restored (it was blocked for %d s, since %s)" % (
                            reason, max(0, int(now - since)),
                            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since))),
                        event="kill_switch")
        return seen

    def _check_exit(self, settings: dict, seen: dict, now: float) -> None:
        """Look the exit IP up when it is due, record it, report a change, and note whether it is
        outside the expected ranges. Due is every `exit_ip_check_minutes`, every check while the
        exit IP is outside, and the first check after the exit or the expected ranges changed, so
        that a switch to a node outside them, or ranges that leave the exit out, close the gate at
        that check and not at the next lookup on the clock. Without expected ranges the lookup
        waits for the gate to be open: it goes through the rules like other traffic, which the
        closed gate rejects."""
        if not config_gen.exit_ip_checks(settings):
            self.outside = ""
            return
        expected = config_gen.expected_exit(settings)
        minutes = values.safe_int(settings.get("exit_ip_check_minutes"), 0)
        looked_for = (seen["exit"], [str(net) for net in expected])
        due = (self.looked_up is None or self.outside or looked_for != self.looked_for
               or now - self.looked_up >= 60 * minutes)
        if not due or not (expected or seen["gate"] == OPEN):
            return
        self.looked_up, self.looked_for = now, looked_for
        ip, error = health.exit_ip(settings)
        if not ip:
            _log.info("The exit IP lookup failed: %s", error)
            return
        seen["exit_ip"] = ip
        outside = ip if expected and not any(health.address_in(ip, net) for net in expected) else ""
        previous = killswitch.save_exit_ip(ip, now)
        if previous and previous != ip:
            self.notify(settings, "Exit IP",
                        f"The exit IP changed from {previous} to {ip}"
                        + (", which is outside the expected exit" if outside else ""), event="exit_ip")
        if outside and not self.outside:
            _log.warning("The exit IP %s is outside the expected exit", ip)
        self.outside = outside


def pause(settings: dict, minutes: int, log=print) -> tuple[bool, str]:
    """Pause the kill switch for `minutes`: the gate opens and the firewall lets traffic past its
    kill switch part until the pause ends. The firewall's own clock ends it, so the pause also
    ends while the watchdog is not running; the watchdog then restores both."""
    if not settings.get("kill_switch"):
        return False, "The kill switch is off, so there is nothing to pause"
    if not 1 <= values.safe_int(minutes, 0) <= MAX_PAUSE_MINUTES:
        return False, f"A pause lasts from 1 to {MAX_PAUSE_MINUTES} minutes"
    minutes = int(minutes)
    old = "paused" if killswitch.paused_until() else STATES.get(gate(settings), "unknown")
    until = killswitch.set_pause(minutes)
    if (os.path.exists(paths.FIREWALL_SERVICE) and "kill_switch" in killswitch.firewall_parts(settings)
            and not killswitch.load_firewall(settings, log)):
        killswitch.clear_pause()
        killswitch.load_firewall(settings, log)
        return False, "The kill switch was not paused: the firewall rules could not be loaded"
    if gate(settings) == BLOCKED:
        controller.select(config_gen.KILL_SWITCH_GROUP, OPEN, settings)
    length = f"{minutes} minute{'s' if minutes != 1 else ''}"
    killswitch.record_gate(old, "paused", f"Paused for {length} by the user")
    end = time.strftime("%H:%M", time.localtime(until))
    return True, (f"The kill switch is paused for {length}, until {end}: the gate is open and the "
                  "firewall does not block traffic that leaves outside the proxy")


def resume(settings: dict, reason: str = "Resumed by the user", log=print) -> tuple[bool, str]:
    """End a pause: the firewall's kill switch part is loaded again, and the watchdog moves the
    gate as the exit node answers."""
    if not killswitch.pause_record():
        return False, "The kill switch is not paused"
    killswitch.clear_pause()
    if os.path.exists(paths.FIREWALL_SERVICE) and killswitch.firewall_wanted(settings):
        killswitch.load_firewall(settings, log)
    killswitch.record_gate("paused", STATES.get(gate(settings), "unknown"), reason)
    return True, ("The kill switch is on again: its firewall part is loaded, and the watchdog moves "
                  "the gate as the exit node answers")


def run(sleep=time.sleep) -> None:
    """Run the watchdog until the process is stopped. Settings are read again for every check, so
    a changed interval or a switched-off kill switch takes effect without a restart."""
    dog = Watchdog()
    while True:
        settings = Store().data["settings"]
        try:
            killswitch.ensure_firewall(settings, log=_log.warning)
        except Exception:
            _log.exception("checking the firewall table failed")
        if not settings.get("kill_switch"):
            sleep(interval(settings))
            continue
        try:
            seen = dog.step(settings)
        except Exception:
            _log.exception("kill switch check failed")
            seen = {"gate": None}
        sleep(RETRY_SECONDS if seen["gate"] is None else interval(settings))
