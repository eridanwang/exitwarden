"""Scenarios of the kill switch: mihomo interrupted without and with it, its firewall, an apply
without a restart, the gate that follows the exit node, and boot."""

from __future__ import annotations

import json
import time

import lab as L
from common import deployed, disturb, exercise, settle, start_mihomo, stop_mihomo, summary
from scenarios import scenario


@scenario(order=80)
def interruptions_without_kill_switch(ctx):
    """Without the kill switch, traffic goes out directly whenever mihomo is interrupted."""
    lab = deployed(ctx)
    applied = lab.configure(kill_switch=False)
    ctx.check("the kill switch is off", applied.get("ok") is True and not lab.kill_switch().get("enabled"), applied)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", timeout=40)
    since, finish = lab.now(), exercise(lab)
    disturb(lab)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp")]
    ctx.check("the lab sees the direct traffic of an unprotected host", len(direct) > 0,
              f"{len(attempts)} attempts, none arrived directly")
    ctx.note(f"{len(attempts)} attempts; {len(direct)} of them arrived at the internet straight from home")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=40)


@scenario(order=90)
def kill_switch_blocks_while_mihomo_is_down(ctx):
    """With the kill switch on, nothing goes out directly while mihomo restarts, is stopped or has crashed."""
    lab = deployed(ctx)
    applied = lab.configure(kill_switch=True, kill_switch_interval=5)
    ctx.check("applying with the kill switch on succeeds", applied.get("ok") is True, applied)
    status = lab.wait(lambda: (lambda s: s if s.get("gate") == "open" else None)(lab.kill_switch()),
                      "the gate to open", lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    ctx.check("watchdog and firewall are active",
              status.get("watchdog") == "active" and status.get("firewall") == "active", status)
    ctx.check("with the firewall loaded, traffic still flows through the node", lab.through(L.NODE_A),
              lab.pi.probe("http", "http://site.test/"))
    since, finish = lab.now(), exercise(lab)
    disturb(lab)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    through = sum(1 for a in attempts if a.get("peer") == L.NODE_A)
    failed = sum(1 for a in attempts if not a.get("ok"))
    ctx.check("the attempts covered working and interrupted moments", through > 0 and failed > 0,
              f"{through} through the node, {failed} failed, of {len(attempts)}")
    ctx.note(f"{len(attempts)} attempts: {through} through the node, {failed} refused or timed out")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=60)


@scenario(order=100)
def kill_switch_firewall(ctx):
    """While mihomo is stopped, the firewall lets only local traffic and NTP out."""
    lab = deployed(ctx)
    lab.configure(kill_switch=True, kill_switch_interval=5)
    lab.wait(lambda: lab.gate() == "open", "the gate to open", timeout=60)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    since = lab.now()
    for label, probe in (
            ("a site by address", ("http", f"http://{L.SITE}/", "--timeout", 3)),
            ("a site by name", ("http", "http://site.test/", "--timeout", 3)),
            ("a site over IPv6", ("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)),
            ("UDP", ("udp", L.SITE, 9000)),
            ("a public resolver", ("dns", L.RESOLVER, "site.test")),
            ("the Cloudflare Tunnel edge", ("tcp", L.EDGE[0], 7844)),
    ):
        seen = lab.pi.probe(*probe)
        ctx.check(f"blocked: {label}", seen.get("ok") is False and seen.get("stage") != "dns", seen)
    ping = lab.pi.run(["ping", "-c", "1", "-W", "2", L.SITE])
    ctx.check("blocked: ping", ping.returncode != 0, ping.stdout)
    ctx.check("allowed: NTP", lab.pi.probe("udp", L.SITE, 123).get("peer") == L.HOME)
    ctx.check("allowed: the home router", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    ctx.check("allowed: names from the home router",
              lab.pi.probe("dns", L.ROUTER, "site.test").get("answers") == [L.SITE])
    ctx.check("allowed: the panel from the home network", lab.panel("GET", "/api/status").get("ok") is True)
    direct = [h for h in lab.direct(since) if h["service"] != "ntp"]
    ctx.check("apart from NTP nothing arrived at the internet", not direct, summary(direct))
    lab.panel("POST", "/api/service", {"action": "start"})
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lambda: lab.unit_log("mihomo"), timeout=60)
    ctx.check("after mihomo is started again, traffic flows through the node", True)
    ctx.check("and the watchdog runs again, started along with mihomo",
              lab.kill_switch().get("watchdog") == "active", lab.kill_switch())


@scenario(order=105)
def firewall_table_flushed_by_another_program(ctx):
    """A flush of the whole ruleset removes the firewall table; the status says so, and the watchdog loads it again."""
    lab = deployed(ctx)
    lab.configure(kill_switch=True, kill_switch_interval=5)
    lab.wait(lambda: lab.gate() == "open", "the gate to open", timeout=60)

    def table() -> str:
        listed = lab.pi.run(["nft", "list", "table", "inet", "exitwarden"])
        return listed.stdout if listed.returncode == 0 else ""

    # The watchdog is stopped for the first flush, so that it cannot load the table again before
    # the status has been read.
    lab.pi.run(["systemctl", "stop", "exitwarden-guard"])
    flushed = lab.pi.run(["nft", "flush", "ruleset"])
    ctx.check("another program flushes the whole ruleset", flushed.returncode == 0 and not table(), flushed.stderr)
    ctx.check("the status reports the firewall's table as missing while its unit is still active",
              lab.kill_switch().get("firewall") == "table missing", lab.kill_switch())
    lab.pi.run(["systemctl", "start", "exitwarden-guard"])
    lab.wait(lambda: table(), "the table to be loaded again", lambda: lab.unit_log("exitwarden-guard"), timeout=30)
    ctx.check("the watchdog loads the table again, with the kill switch's chain", "chain kill_switch" in table(),
              table())
    ctx.check("and its log says why", "the table was gone" in lab.unit_log("exitwarden-guard"),
              lab.unit_log("exitwarden-guard"))
    ctx.check("the status reports the firewall active again", lab.kill_switch().get("firewall") == "active",
              lab.kill_switch())
    lab.pi.run(["nft", "flush", "ruleset"])
    began = time.monotonic()
    lab.wait(lambda: table(), "the table to be loaded again", lambda: lab.unit_log("exitwarden-guard"), timeout=30)
    ctx.check("flushed while the watchdog runs, the table is back within the watchdog's interval of 5 seconds",
              time.monotonic() - began < 8, f"{time.monotonic() - began:.1f} s")
    stop_mihomo(lab)
    seen = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3)
    ctx.check("with mihomo stopped, the table that came back blocks a site", seen.get("ok") is False, seen)
    start_mihomo(lab)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lambda: lab.unit_log("mihomo"), timeout=60)


@scenario(order=110)
def apply_without_restart(ctx):
    """A kill switch applied without a restart takes effect at the next apply, and blocks nothing before."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    saved = lab.panel("PUT", "/api/settings", {"settings": {"kill_switch": True, "kill_switch_interval": 5}})
    ctx.check("the setting is saved", saved.get("ok") is True, saved)
    first = lab.exitwarden("apply", "--no-restart")
    ctx.check("apply --no-restart succeeds", first.returncode == 0, first.stdout + first.stderr)
    table = lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout
    ctx.check("the kill switch's firewall part is not loaded while mihomo still runs the config before",
              "chain kill_switch" not in table, table)
    ctx.check("traffic keeps flowing through the node", lab.through(L.NODE_A), lab.pi.probe("http", "http://site.test/"))
    again = lab.exitwarden("apply", "--no-restart")
    ctx.check("a second apply --no-restart changes nothing about that",
              again.returncode == 0
              and "chain kill_switch" not in lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout
              and lab.through(L.NODE_A), again.stdout + again.stderr)
    second = lab.exitwarden("apply")
    ctx.check("the next apply restarts mihomo for the waiting config", second.returncode == 0
              and "mihomo restarted" in second.stdout, second.stdout + second.stderr)
    lab.wait(lambda: lab.gate() == "open", "the gate to open",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    status = lab.kill_switch()
    ctx.check("then the firewall is loaded and the watchdog runs",
              status.get("firewall") == "active" and status.get("watchdog") == "active", status)
    ctx.check("and traffic flows through the node", lab.through(L.NODE_A), lab.pi.probe("http", "http://site.test/"))
    settle(lab, kill_switch=False)


@scenario(order=120)
def kill_switch_gate(ctx):
    """A node that stops answering closes the gate; the node coming back opens it."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, webhook_url="http://hook.test/outage")
    since = lab.now()
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.gate() == "blocked", "the gate to close",
             lambda: lab.unit_log("exitwarden-guard"), timeout=90)
    took = lab.now() - since
    ctx.check("the gate closed after the node went away", True)
    ctx.note(f"closed {took:.0f} s after the node stopped (checks every 5 s, two failures needed)")
    for label, probe in (("a site by name", ("http", "http://site.test/", "--timeout", 3)),
                         ("a site by address", ("http", f"http://{L.SITE}/", "--timeout", 3)),
                         ("a name that the rules send direct", ("http", "http://site.cn/", "--timeout", 3)),
                         ("UDP", ("udp", L.SITE, 9000))):
        seen = lab.pi.probe(*probe)
        ctx.check(f"blocked: {label}", seen.get("ok") is False, seen)
    ctx.check("allowed: the home router", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    ctx.check("allowed: the panel from the home network", lab.panel("GET", "/api/status").get("ok") is True)
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    back = lab.now()
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.gate() == "open", "the gate to open again",
             lambda: lab.unit_log("exitwarden-guard"), timeout=60)
    ctx.note(f"opened {lab.now() - back:.0f} s after the node came back")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=40)
    ctx.check("traffic flows through the node again", True)
    told = lab.wait(lambda: lab.hits(since, service="http", path="/outage"), "the webhook call",
                    lambda: lab.exitwarden("logs", "-n", "30").stdout, timeout=30)
    ctx.check("the webhook is called once the outage is over, through the node",
              told[0]["method"] == "POST" and told[0]["peer"] == L.NODE_A and "blocked for" in told[0].get("body", ""),
              told)
    try:
        event = json.loads(told[0].get("body") or "{}").get("event")
    except ValueError:
        event = None
    ctx.check("the webhook names the event it reports: the kill switch", event == "kill_switch", told)
    lab.configure(webhook_url="")


@scenario(order=180)
def boot(ctx):
    """At boot the firewall is loaded before the network comes up, so nothing leaves ahead of mihomo."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    unit = lab.pi.run(["cat", "/etc/systemd/system/exitwarden-firewall.service"]).stdout
    ctx.check("the firewall unit is ordered before the network and wanted at early boot",
              "Before=network-pre.target" in unit and "DefaultDependencies=no" in unit
              and "WantedBy=sysinit.target" in unit, unit)
    enabled = {name: lab.pi.run(["systemctl", "is-enabled", name]).stdout.strip()
               for name in ("exitwarden-firewall", "mihomo", "exitwarden-guard", "exitwarden-web")}
    ctx.check("firewall, mihomo, watchdog and panel are enabled for boot",
              set(enabled.values()) == {"enabled"}, enabled)
    # Power off: every process ends and the kernel forgets its firewall tables, routes and devices.
    lab.pi.sh("systemctl stop mihomo exitwarden-web exitwarden-firewall; nft flush ruleset; ip link set eth0 down")
    since = lab.now()
    # Power on, in systemd's order: what is ordered before network-pre.target, then the network,
    # then the services that want the network.
    lab.pi.sh("systemctl start exitwarden-firewall")
    lab.pi.sh(f"ip link set eth0 up; ip -6 addr replace {L.PI6}/64 dev eth0 nodad; "
              f"ip route replace default via {L.ROUTER}; ip -6 route replace default via {L.ROUTER6}")
    finish = exercise(lab)
    time.sleep(3)                                # the network is up, mihomo has not started yet
    early = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 2)
    ctx.check("network up, mihomo not started yet: a site is blocked", early.get("ok") is False, early)
    lab.pi.sh("systemctl start mihomo exitwarden-guard exitwarden-web")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a after boot",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=90)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
    ctx.check("from power-on until traffic flows, nothing arrived at the internet straight from home",
              not direct, summary(direct))
    ctx.note(f"{len(attempts)} attempts during boot: {sum(1 for a in attempts if a.get('peer') == L.NODE_A)} through "
             f"the node, {sum(1 for a in attempts if not a.get('ok'))} blocked")
    lab.wait(lambda: lab.panel("GET", "/api/status").get("ok"), "the panel to answer after boot",
             lambda: lab.unit_log("exitwarden-web"), timeout=60)
    settle(lab, kill_switch=False)
