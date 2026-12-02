"""Scenarios of leak protection: the firewall's IPv6 and gateway guards, items mihomo rejects, DNS
for the local network, fake-ip exceptions and fixed addresses, UDP that an exit cannot carry,
ranges that bypass the proxy, the kill switch's options, its pause and history, the exit IP, the
leak self-test, the Cloudflare Tunnel edge, and the warning about cloudflared."""

from __future__ import annotations

import json
import time

import lab as L
from common import (deployed, gate_history, leak_checks, new_store, node_id, node_link, settle, start_mihomo,
                    stop_mihomo, summary)
from scenarios import scenario

DEFAULT_FILTER = ["*.lan", "*.local", "+.pool.ntp.org", "time.*.com"]
DEFAULT_PROBES = ["http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"]


def direct_traffic(lab, since) -> list:
    return [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic", "stun")]


def gate_is(lab, position: str) -> bool:
    return lab.gate() == position


def add_chained_exit(lab) -> str:
    """A SOCKS5 exit on the lab's exit machine behind node-a; returns its id."""
    added = lab.panel("POST", "/api/nodes", {"node": {"type": "socks5", "name": "home exit", "server": L.EXIT,
                                                      "port": 1080, "dialer_proxy": node_id(lab, "node-a")}})
    return added["body"]["added"][0]["id"]


@scenario(order=500)
def ipv6_guard(ctx):
    """While IPv6 is not proxied, the IPv6 guard keeps IPv6 from leaving with the home prefix."""
    lab = deployed(ctx)
    v6 = ("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)
    settle(lab, kill_switch=False, ipv6=False, ipv6_guard=False)
    seen = lab.pi.probe(*v6)
    ctx.check("without the guard the lab sees IPv6 leave from the home prefix",
              str(seen.get("peer", "")).startswith(L.HOME6), seen)
    settle(lab, kill_switch=False, ipv6=False, ipv6_guard=True)
    since = lab.now()
    seen = lab.pi.probe(*v6)
    ctx.check("with the guard a connection to an IPv6 address is rejected",
              seen.get("ok") is False and seen.get("stage") == "connect", seen)
    seen = lab.pi.probe("udp", L.SITE6, 9000)
    ctx.check("and so is IPv6 UDP", seen.get("ok") is False, seen)
    stop_mihomo(lab)
    seen = lab.pi.probe(*v6)
    ctx.check("also while mihomo is stopped", seen.get("ok") is False, seen)
    ping = lab.pi.run(["ping", "-6", "-c", "1", "-W", "2", "ff02::1%eth0"])
    ctx.check("link-local IPv6 on the home network still works", ping.returncode == 0, ping.stdout + ping.stderr)
    ctx.check("IPv4 to the home router still works", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    leaked = [h for h in lab.direct(since) if ":" in h["peer"]]
    ctx.check("nothing arrived over IPv6", not leaked, summary(leaked))
    start_mihomo(lab)


@scenario(order=510)
def gateway_guard(ctx):
    """In gateway mode a device is never forwarded directly, also with the kill switch off and mihomo stopped."""
    lab = deployed(ctx)
    settle(lab, gateway_mode=True, kill_switch=False)
    lab.client.sh(f"ip route replace default via {L.PI}")
    try:
        seen = lab.client.probe("http", f"http://{L.SITE}/")
        ctx.check("the device is proxied", seen.get("peer") == L.NODE_A, seen)
        stop_mihomo(lab)
        since = lab.now()
        for label, probe in (("TCP", ("http", f"http://{L.SITE}/", "--timeout", 3)), ("UDP", ("udp", L.SITE, 9000)),
                             ("DNS to a public resolver", ("dns", L.RESOLVER, "site.test"))):
            seen = lab.client.probe(*probe)
            ctx.check(f"mihomo stopped, kill switch off: the device's {label} is not forwarded",
                      seen.get("ok") is False, seen)
        direct = lab.direct(since)
        ctx.check("nothing of the device's traffic arrived at the internet", not direct, summary(direct))
        route = lab.client.run(["ip", "route", "get", L.SITE]).stdout
        ctx.check("the pi did not tell the device to go around it",
                  f"via {L.PI}" in route and "redirected" not in route, route)
        ctx.check("the device still reaches the panel", lab.panel("GET", "/api/status").get("ok") is True)
        start_mihomo(lab)
        seen = lab.client.probe("http", f"http://{L.SITE}/")
        ctx.check("with mihomo back the device is proxied again", seen.get("peer") == L.NODE_A, seen)
    finally:
        lab.client.sh(f"ip route replace default via {L.ROUTER}")
    settle(lab, gateway_mode=False, kill_switch=False)


@scenario(order=520)
def rejected_items_and_the_fallback(ctx):
    """What mihomo rejects is left out only where its traffic does not go more directly than intended."""
    from exitwarden import apply
    from scen_configs import _node, library
    library(ctx)

    def state(final="PROXY", presets=(), rules=(), nodes=("hy2",)):
        st = new_store()
        st.add_nodes([_node(n) for n in nodes])
        st.data["settings"].update(final=final, presets=list(presets))
        st.data["rules"] = list(rules)
        return st

    ok, text, skipped, out = apply.validated_render(state(presets=["ads", "telegram"]))
    ctx.check("fallback PROXY: preset lines that need geodata are left out by name, and the config passes",
              ok and {s["name"] for s in skipped} == {"GEOSITE,category-ads-all,REJECT", "GEOSITE,telegram,PROXY",
                                                      "GEOIP,telegram,PROXY,no-resolve"}
              and "GEOSITE" not in text and "GEOIP" not in text, f"{skipped} {out[-300:]}")
    ok, text, skipped, out = apply.validated_render(state(final="DIRECT", presets=["streaming"]))
    ctx.check("fallback DIRECT: a preset line for PROXY that mihomo rejects is refused, by name",
              not ok and "GEOSITE,netflix,PROXY" in out and "fallback policy" in out, out[-400:])
    ok, text, skipped, out = apply.validated_render(state(final="DIRECT", presets=["apple_cn"]))
    ctx.check("fallback DIRECT: a DIRECT preset line may be left out",
              ok and [s["name"] for s in skipped] == ["GEOSITE,apple-cn,DIRECT"], f"{skipped} {out[-300:]}")
    rule = {"value": "netflix", "type": "geosite", "policy": "PROXY"}
    ok, text, skipped, out = apply.validated_render(state(final="DIRECT", rules=[rule]))
    ctx.check("fallback DIRECT: a user rule for PROXY is refused, by its value",
              not ok and "rule 'netflix'" in out, out[-400:])
    ok, text, skipped, out = apply.validated_render(state(rules=[rule]))
    ctx.check("fallback PROXY: that rule is left out by name", ok and [s["name"] for s in skipped] == ["netflix"],
              f"{skipped} {out[-300:]}")
    bad = dict(_node("ss aes"), cipher="rc4-md5-nope")
    st = new_store()
    st.add_nodes([_node("hy2"), bad])
    st.data["rules"] = [{"value": "home.example", "type": "domain-suffix", "policy": "NODE",
                         "node": st.data["nodes"][1]["id"]}]
    st.data["settings"]["final"] = "DIRECT"
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("fallback DIRECT: a node that a rule names is refused, with the rule",
              not ok and "'ss aes'" in out and "'home.example'" in out, out[-400:])
    st.data["settings"]["final"] = "PROXY"
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("fallback PROXY: that node is left out by name",
              ok and [(s["kind"], s["name"]) for s in skipped] == [("node", "ss aes")], f"{skipped} {out[-300:]}")
    st = new_store()
    st.add_nodes([bad])
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("the only node rejected: refused, because all traffic would go direct",
              not ok and "without a node all traffic would go direct" in out, out[-400:])
    st.data["settings"]["kill_switch"] = True
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("with the kill switch the config blocks instead, and passes", ok and "MATCH,REJECT" in text, out[-300:])


@scenario(order=530)
def dns_for_the_local_network(ctx):
    """LAN names go to the home router, mihomo's own queries through the proxy, and its listener stays on loopback."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    since = lab.now()
    seen = lab.pi.probe("dns", L.ROUTER, L.LAN_NAME)
    ctx.check("a LAN name gets its real address, not a fake-ip one", seen.get("answers") == [L.LAN_HOST], seen)
    asked = lab.hits(since, machine=lab.router, service="dns", name=L.LAN_NAME)
    ctx.check("the home router, the default gateway, resolved it, asked by the pi directly",
              bool(asked) and all(h["peer"] == L.PI for h in asked), summary(asked))
    ctx.check("no resolver on the internet saw it", not lab.hits(since, service="dns", name=L.LAN_NAME))
    lab.stop_node(lab.node_a)
    lab.wait(lambda: gate_is(lab, "blocked"), "the gate to close", timeout=90)
    since = lab.now()
    seen = lab.pi.probe("dns", L.ROUTER, "nas.lan")
    asked = lab.hits(since, machine=lab.router, service="dns", name="nas.lan")
    ctx.check("LAN names resolve also while the gate is closed",
              bool(seen.get("answers")) and bool(asked) and all(h["peer"] == L.PI for h in asked),
              f"{seen} {summary(asked)}")
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: gate_is(lab, "open"), "the gate to open", timeout=60)
    since = lab.now()
    seen = lab.pi.probe("dns", L.ROUTER, "time.example.com")
    asked = lab.hits(since, service="dns", name="time.example.com")
    ctx.check("mihomo resolves a name outside fake-ip through the node (its DNS follows the rules)",
              seen.get("answers") == [L.SITE] and bool(asked) and all(h["peer"] == L.NODE_A for h in asked),
              f"{seen} {summary(asked)}")
    settle(lab, kill_switch=True, dns_respect_rules=False)
    since = lab.now()
    lab.pi.probe("dns", L.ROUTER, "time.another.com")
    asked = lab.hits(since, service="dns", name="time.another.com")
    ctx.check("with dns_respect_rules off the lab sees that query leave from home",
              bool(asked) and all(h["peer"] == L.HOME for h in asked), summary(asked))
    settle(lab, kill_switch=True, dns_respect_rules=True, allow_lan=True)
    seen = lab.client.probe("dns", L.PI, "site.test", "--port", 1053, "--timeout", 2)
    ctx.check("with the proxy port open to the LAN, mihomo's DNS listener still does not answer it",
              seen.get("ok") is False, seen)
    seen = lab.pi.probe("dns", "127.0.0.1", "site.test", "--port", 1053)
    ctx.check("it answers on loopback, with fake-ip addresses",
              str((seen.get("answers") or [""])[0]).startswith("198.18."), seen)
    settle(lab, kill_switch=False, allow_lan=False)


@scenario(order=540)
def fake_ip_exceptions_and_fixed_addresses(ctx):
    """Names in the fake-ip filter get real addresses, hosts entries their own, and both still go through the proxy."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, fake_ip_filter=DEFAULT_FILTER + ["+.real.test"],
           hosts=["nas.test=192.168.1.99", f"fixed.test={L.SITE}"])
    seen = lab.pi.probe("dns", L.ROUTER, "www.real.test")
    ctx.check("a name in the fake-ip filter gets its real address", seen.get("answers") == [L.SITE], seen)
    seen = lab.pi.probe("dns", L.ROUTER, "other.test")
    ctx.check("another name still gets a fake-ip address",
              str((seen.get("answers") or [""])[0]).startswith("198.18."), seen)
    seen = lab.pi.probe("dns", L.ROUTER, "nas.test")
    ctx.check("a hosts entry answers with its address", seen.get("answers") == ["192.168.1.99"], seen)
    since = lab.now()
    seen = lab.pi.probe("http", "http://fixed.test/")
    ctx.check("a public fixed address goes through the node", seen.get("peer") == L.NODE_A, seen)
    seen = lab.pi.probe("http", "http://www.real.test/")
    ctx.check("and so does a name with its real address", seen.get("peer") == L.NODE_A, seen)
    direct = direct_traffic(lab, since)
    ctx.check("nothing arrived straight from home", not direct, summary(direct))
    settle(lab, kill_switch=False, fake_ip_filter=DEFAULT_FILTER, hosts=[])


@scenario(order=550)
def udp_that_an_exit_cannot_carry(ctx):
    """udp_fallback=reject drops the UDP of an exit that cannot carry it, and keeps the UDP an exit carries."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    exit_id = add_chained_exit(lab)
    lab.panel("PUT", "/api/rules", {"rules": [{"value": "cn", "type": "domain-suffix", "policy": "DIRECT"},
                                              {"value": "chained.test", "type": "domain-suffix", "policy": "NODE",
                                               "node": exit_id}]})
    try:
        settle(lab, kill_switch=True, udp_fallback="front")
        ctx.check("a rule's chained exit carries the rule's TCP",
                  lab.pi.probe("http", "http://chained.test/").get("peer") == L.EXIT)
        seen = lab.pi.probe("udp", "chained.test", 9000)
        ctx.check("front: the rule's UDP leaves through the front node", seen.get("peer") == L.NODE_A, seen)
        settle(lab, kill_switch=True, udp_fallback="reject")
        since = lab.now()
        ctx.check("reject: the rule's TCP still leaves through the chained exit",
                  lab.pi.probe("http", "http://chained.test/").get("peer") == L.EXIT)
        seen = lab.pi.probe("udp", "chained.test", 9000)
        ctx.check("reject: the rule's UDP is dropped instead of taking another exit", seen.get("ok") is False, seen)
        seen = lab.pi.probe("udp", L.SITE, 9000)
        ctx.check("reject: UDP that the selected node carries still goes through it", seen.get("peer") == L.NODE_A, seen)
        lab.panel("POST", "/api/active", {"id": exit_id})
        lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit", lab.snapshot, timeout=60)
        seen = lab.pi.probe("udp", L.SITE, 9000)
        ctx.check("reject: with the chained exit selected, UDP is dropped", seen.get("ok") is False, seen)
        ctx.check("and TCP leaves through the exit", lab.pi.probe("http", f"http://{L.SITE}/").get("peer") == L.EXIT)
        direct = direct_traffic(lab, since)
        ctx.check("nothing arrived straight from home", not direct, summary(direct))
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("PUT", "/api/rules", {"rules": [{"value": "cn", "type": "domain-suffix", "policy": "DIRECT"}]})
        lab.panel("DELETE", f"/api/nodes/{exit_id}")
    settle(lab, kill_switch=False, udp_fallback="front")


@scenario(order=555)
def udp_front_follows_the_selected_exit(ctx):
    """udp_fallback=front: UDP leaves through the selected exit whenever it can, and the UDP of a rule whose exit cannot carry it never falls to a DIRECT rule."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False, udp_fallback="front")
    exit_id = add_chained_exit(lab)
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    second = added["body"]["added"][0]["id"]
    try:
        lab.panel("POST", "/api/active", {"id": second})
        def settle_through(node, name="site.test"):
            lab.wait(lambda: lab.through(node, name), f"traffic to {name} through the selected node",
                     lab.snapshot, timeout=60)
        lab.panel("POST", "/api/apply")
        settle_through(L.NODE_B)
        since = lab.now()
        seen = lab.pi.probe("udp", L.SITE, 9000)
        ctx.check("with a chained exit in the list and node-b selected, UDP leaves through node-b, like TCP",
                  seen.get("peer") == L.NODE_B, seen)
        lab.panel("POST", "/api/active", {"id": exit_id})
        lab.panel("PUT", "/api/rules", {"rules": [{"value": "udp.test", "type": "domain", "policy": "PROXY"},
                                                  {"value": "test", "type": "domain-suffix", "policy": "DIRECT"}]})
        lab.configure(final="DIRECT")
        settle_through(L.EXIT, "udp.test")
        seen = lab.pi.probe("http", "http://udp.test/")
        ctx.check("the chained exit selected: a rule for PROXY sends its TCP through the exit",
                  seen.get("peer") == L.EXIT, seen)
        seen = lab.pi.probe("udp", "udp.test", 9000)
        ctx.check("and its UDP, which the exit cannot carry, through the exit's front node instead of the DIRECT "
                  "rule below it", seen.get("peer") == L.NODE_A, seen)
        direct = [h for h in direct_traffic(lab, since) if h.get("service") == "udp"]
        ctx.check("no UDP arrived straight from home", not direct, summary(direct))
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("PUT", "/api/rules", {"rules": [{"value": "cn", "type": "domain-suffix", "policy": "DIRECT"}]})
        lab.configure(final="PROXY")
        for node in (exit_id, second):
            lab.panel("DELETE", f"/api/nodes/{node}")
    settle(lab, kill_switch=False)


@scenario(order=560)
def ranges_that_bypass_the_proxy(ctx):
    """route_exclude: an office network is reached directly in every state, and nothing else is."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    seen = lab.pi.probe("http", f"http://{L.OFFICE}/")
    ctx.check("without the exclusion the office goes through the node", seen.get("peer") == L.NODE_A, seen)
    settle(lab, kill_switch=True, route_exclude=[f"{L.OFFICE}/32"])
    route = lab.pi.run(["ip", "route", "get", L.OFFICE]).stdout
    ctx.check("the excluded range is not routed into the TUN device", "dev Meta" not in route, route)
    for label, probe in (("TCP", ("http", f"http://{L.OFFICE}/")), ("UDP", ("udp", L.OFFICE, 9000))):
        seen = lab.pi.probe(*probe)
        ctx.check(f"{label} to the office is direct, with the home address", seen.get("peer") == L.HOME, seen)
    ctx.check("a site still goes through the node", lab.through(L.NODE_A))
    stop_mihomo(lab)
    seen = lab.pi.probe("http", f"http://{L.OFFICE}/")
    ctx.check("mihomo stopped: the firewall lets the office through like a local network",
              seen.get("peer") == L.HOME, seen)
    seen = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3)
    ctx.check("mihomo stopped: a site is still blocked", seen.get("ok") is False, seen)
    start_mihomo(lab)
    settle(lab, kill_switch=False, route_exclude=[])


@scenario(order=570)
def kill_switch_options(ctx):
    """The kill switch's test URLs, failed checks, NTP and failover follow the settings."""
    lab = deployed(ctx)
    since = lab.now()
    settle(lab, kill_switch=True, kill_switch_probe_urls=["http://probe.test/generate_204"])
    probes = lab.hits(since, service="http", host="probe.test", path="/generate_204")
    ctx.check("the watchdog fetches the test URL of the settings, through the node",
              bool(probes) and all(h["peer"] == L.NODE_A for h in probes), summary(probes))
    settle(lab, kill_switch=True, kill_switch_probe_urls=DEFAULT_PROBES, kill_switch_allow_ntp=False)
    stop_mihomo(lab)
    seen = lab.pi.probe("udp", L.SITE, 123)
    ctx.check("with NTP not let through, NTP is blocked while mihomo is stopped", seen.get("ok") is False, seen)
    start_mihomo(lab)
    settle(lab, kill_switch=True, kill_switch_allow_ntp=True, kill_switch_fails=1)
    lab.stop_node(lab.node_a)
    lab.wait(lambda: gate_is(lab, "blocked"), "the gate to close", timeout=90)
    entry = (gate_history(lab) or [{}])[0]
    ctx.check("with kill_switch_fails 1 the gate closes after one failed check",
              "(1 failed check in a row)" in entry.get("reason", ""), entry)
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: gate_is(lab, "open"), "the gate to open", timeout=60)
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    second = added["body"]["added"][0]["id"]
    try:
        settle(lab, kill_switch=True, kill_switch_fails=2, kill_switch_failover=True,
               webhook_url="http://hook.test/failover")
        since = lab.now()
        lab.stop_node(lab.node_a)
        lab.wait(lambda: lab.through(L.NODE_B), "traffic through node-b",
                 lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=90)
        ctx.check("failover: when the node fails another node that answers takes over", True)
        ctx.check("and the gate never closed",
                  not [e for e in gate_history(lab) if e.get("time", 0) >= since - 1 and e.get("to") == "blocked"],
                  gate_history(lab)[:3])
        told = lab.wait(lambda: lab.hits(since, service="http", path="/failover"), "the failover notification",
                        lambda: lab.exitwarden("logs", "-n", "30").stdout, timeout=30)
        body = json.loads(told[0].get("body") or "{}")
        ctx.check("the notification names both nodes, as a kill switch event",
                  body.get("event") == "kill_switch" and "node-a does not answer" in body.get("message", "")
                  and "node-b is now the exit" in body.get("message", ""), body)
        direct = direct_traffic(lab, since)
        ctx.check("nothing arrived straight from home", not direct, summary(direct))
    finally:
        lab.start_node(lab.node_a, L.NODE_A)
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False, kill_switch_failover=False, webhook_url="")


@scenario(order=580)
def pause_and_history(ctx):
    """A pause opens the gate and the firewall until it ends; the firewall's clock ends it even with mihomo stopped."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    paused = lab.exitwarden("killswitch", "pause", "1")
    started = lab.now()
    ctx.check("`exitwarden killswitch pause 1` pauses the kill switch",
              paused.returncode == 0 and "paused for 1 minute," in paused.stdout, paused.stdout + paused.stderr)
    status = lab.kill_switch()
    ctx.check("the panel's status shows the pause and the open gate",
              bool(status.get("paused_until")) and status.get("gate") == "open", status)
    once = lab.exitwarden("guard", "--once").stdout
    ctx.check("`exitwarden guard --once` says the gate is paused", once.startswith("Gate: paused\nExit: "), once)
    table = lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout
    ctx.check("the firewall's kill switch part lets traffic pass until a time", "meta time <" in table, table)
    stop_mihomo(lab)
    seen = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3)
    ctx.check("while paused and with mihomo stopped, traffic leaves directly, as a pause allows",
              seen.get("peer") == L.HOME, seen)
    lab.wait(lambda: lab.now() > started + 63, "the pause to end", timeout=90)
    since = lab.now()
    seen = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3)
    ctx.check("when the time is up the firewall blocks again, while no process of exitwarden runs",
              seen.get("ok") is False, seen)
    ctx.check("nothing arrived straight from home after the pause", not direct_traffic(lab, since))
    start_mihomo(lab)
    lab.wait(lambda: "meta time" not in lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout,
             "the watchdog to load the full rules", lambda: lab.unit_log("exitwarden-guard"), timeout=30)
    ctx.check("the watchdog ends the pause and loads the full firewall rules again", True)
    history = lab.exitwarden("killswitch", "history").stdout
    ctx.check("`exitwarden killswitch history` shows the pause and its end",
              "-> paused  Paused for 1 minute by the user" in history and "paused -> " in history
              and "The pause ended" in history, history)
    lab.exitwarden("killswitch", "pause", "30")
    resumed = lab.panel("POST", "/api/killswitch/resume")
    ctx.check("the panel resumes a pause", resumed.get("ok") is True and not lab.kill_switch().get("paused_until"),
              resumed)
    entries = gate_history(lab)
    ctx.check("and shows the history, newest first", bool(entries) and entries[0].get("reason") == "Resumed by the user",
              entries[:2])
    settle(lab, kill_switch=False)


@scenario(order=590)
def exit_identity(ctx):
    """The watchdog looks the exit IP up through the proxy, blocks outside the expected exit, also right after the exit node changes, and reports a change."""
    lab = deployed(ctx)
    since = lab.now()
    settle(lab, kill_switch=True, expected_exit=[L.NODE_A])
    seen = lab.wait(lambda: ((lab.panel("GET", "/api/killswitch/history").get("body") or {}).get("exit_ip")
                             or {}).get("ip"), "the exit IP to be recorded", timeout=30)
    ctx.check("the exit IP is looked up and recorded", seen == L.NODE_A, seen)
    asked = lab.hits(since, service="https", host="api.ipify.org")
    ctx.check("through the node", bool(asked) and all(h["peer"] == L.NODE_A for h in asked), summary(asked))
    since = lab.now()
    applied = lab.configure(expected_exit=[L.NODE_B])
    ctx.check("an expected exit that the exit IP is not in applies", applied.get("ok") is True, applied)
    closed = _until(lab, lambda: any("outside the expected exit" in e.get("reason", "") for e in gate_history(lab)[:2]),
                    since + 30)
    ctx.check("at one of the watchdog's next checks the gate closes, with the exit IP as the reason",
              closed is not None and gate_is(lab, "blocked"), f"{lab.kill_switch()} {gate_history(lab)[:2]}")
    ctx.note(f"closed {30 if closed is None else closed:.0f} s after the change (checks every 5 s, exit IP "
             "lookups every 10 minutes)")
    ctx.check("a site is blocked", lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    mark = lab.now()
    asked = lab.wait(lambda: lab.hits(mark, service="https", host="api.ipify.org"), "a lookup while the gate is closed",
                     timeout=30)
    ctx.check("the lookups go on while the gate is closed, through the node",
              all(h["peer"] == L.NODE_A for h in asked), summary(asked))
    direct = direct_traffic(lab, since)
    ctx.check("nothing arrived straight from home", not direct, summary(direct))
    settle(lab, kill_switch=True, expected_exit=[L.NODE_A])
    ctx.check("with the exit IP expected again the gate opens", gate_is(lab, "open"))
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    second = added["body"]["added"][0]["id"]
    try:
        settle(lab, kill_switch=True, expected_exit=[L.NODE_A], webhook_url="http://hook.test/exit")
        since = lab.now()
        chosen = lab.panel("POST", "/api/active", {"id": second}).get("body") or {}
        closed = _until(lab, lambda: gate_is(lab, "blocked"), since + 30)
        ctx.check("a switch to an exit outside the expected exit closes the gate at one of the watchdog's next checks",
                  chosen.get("live") is True and closed is not None,
                  f"{chosen} {lab.kill_switch()} {gate_history(lab)[:2]}")
        ctx.note(f"closed {30 if closed is None else closed:.0f} s after the switch")
        told = lab.wait(lambda: lab.hits(since, service="http", path="/exit"), "the exit IP notification",
                        lambda: lab.exitwarden("logs", "-n", "30").stdout, timeout=30)
        body = json.loads(told[-1].get("body") or "{}")
        ctx.check("the changed exit IP is reported as an exit_ip event, before the gate closes",
                  body.get("event") == "exit_ip" and f"from {L.NODE_A} to {L.NODE_B}, which is outside the expected "
                                                     "exit" in body.get("message", ""), body)
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False, webhook_url="", expected_exit=[])


def _until(lab, condition, deadline: float):
    """Seconds from now until `condition()` is true, polled until `deadline` (an epoch time);
    None when it does not come true by then."""
    began = lab.now()
    while not condition():
        if lab.now() > deadline:
            return None
        time.sleep(0.2)
    return lab.now() - began


@scenario(order=600)
def leak_selftest(ctx):
    """The leak self-test passes on a protected pi, and each check fails when its protection is missing."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    result = lab.exitwarden("selftest", "--leak")
    ctx.check("`exitwarden selftest --leak` passes on a protected pi",
              result.returncode == 0 and "FAIL" not in result.stdout, result.stdout + result.stderr)
    checks = leak_checks(lab)
    ctx.check("the panel runs the same checks, and each is ok",
              set(checks) == {"ipv4", "ipv6", "dns", "firewall", "exit"}
              and all(status == "ok" for status, _ in checks.values()), checks)
    ctx.check("TCP and UDP leave from the node", checks.get("exit", ("", ""))[1] == f"TCP and UDP leave from {L.NODE_A}",
              checks.get("exit"))

    lab.pi.run(["nft", "delete", "table", "inet", "exitwarden"])
    checks = leak_checks(lab)
    ctx.check("without the firewall table: the firewall check fails", checks["firewall"][0] == "fail", checks["firewall"])
    ctx.check("and the IPv6 check fails, since nothing rejects IPv6 now", checks["ipv6"][0] == "fail", checks["ipv6"])
    result = lab.exitwarden("selftest", "--leak")
    ctx.check("`selftest --leak` exits non-zero then", result.returncode != 0 and "FAIL" in result.stdout, result.stdout)
    lab.configure()
    ctx.check("the next apply loads the table again", leak_checks(lab).get("firewall", ("",))[0] == "ok")

    settle(lab, kill_switch=False)
    stop_mihomo(lab)
    checks = leak_checks(lab)
    ctx.check("mihomo stopped without the kill switch: IPv4 leaves directly, which fails",
              checks["ipv4"][0] == "fail", checks["ipv4"])
    ctx.check("and the exit is not probed then", checks["exit"][0] == "skip", checks["exit"])
    start_mihomo(lab)

    settle(lab, kill_switch=False, tun_dns_hijack=[])
    checks = leak_checks(lab)
    ctx.check("DNS not hijacked: the system resolver gives real addresses, which fails",
              checks["dns"][0] == "fail", checks["dns"])
    settle(lab, kill_switch=False, tun_dns_hijack=["any:53"], gateway_mode=True)
    ctx.check("gateway mode: its check passes", leak_checks(lab).get("gateway", ("",))[0] == "ok")
    lab.pi.run(["nft", "delete", "table", "inet", "exitwarden"])
    lab.pi.run(["sysctl", "-q", "-w", "net.ipv4.conf.all.send_redirects=1"])
    checks = leak_checks(lab)
    ctx.check("gateway mode without its guard and with redirects on fails",
              checks.get("gateway", ("",))[0] == "fail" and "ICMP redirects" in checks["gateway"][1], checks.get("gateway"))
    lab.pi.run(["sysctl", "-q", "-w", "net.ipv4.conf.all.send_redirects=0"])
    settle(lab, kill_switch=True, gateway_mode=False)

    exit_id = add_chained_exit(lab)
    try:
        lab.panel("POST", "/api/active", {"id": exit_id})
        lab.panel("POST", "/api/apply")
        lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit", lab.snapshot, timeout=60)
        checks = leak_checks(lab)
        ctx.check("front: UDP of the chained exit leaves through its front node, as front explains",
                  checks["exit"][0] == "ok" and "through node-a" in checks["exit"][1], checks["exit"])
        lab.pi.sh("sed -i '/NETWORK,udp,/d' /etc/mihomo/config.yaml; systemctl restart mihomo")
        lab.wait(lambda: gate_is(lab, "open") and lab.through(L.EXIT), "traffic through the exit", lab.snapshot,
                 timeout=60)
        checks = leak_checks(lab)
        ctx.check("a config without the UDP rule lets UDP leave from home, and the check fails",
                  checks["exit"][0] == "fail" and L.HOME in checks["exit"][1], checks["exit"])
        settle_exit = lab.configure(udp_fallback="reject")
        ctx.check("reject applies", settle_exit.get("ok") is True, settle_exit)
        lab.wait(lambda: gate_is(lab, "open") and lab.through(L.EXIT), "traffic through the exit", lab.snapshot,
                 timeout=60)
        checks = leak_checks(lab)
        ctx.check("reject: UDP of that exit is dropped, as reject explains",
                  checks["exit"][0] == "ok" and "dropped" in checks["exit"][1], checks["exit"])
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("DELETE", f"/api/nodes/{exit_id}")
    settle(lab, kill_switch=False, udp_fallback="front")


@scenario(order=610)
def cloudflare_tunnel_edge(ctx):
    """With coexistence on only the tunnel's port on the edge goes direct, the US region included, and its names resolve."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, cloudflared_coexist=True)
    for address in (L.EDGE[0], L.EDGE_US):
        ctx.check(f"{address}: the tunnel's port goes direct, TCP", lab.pi.probe("tcp", address, 7844).get("peer") == L.HOME)
        ctx.check(f"{address}: and UDP", lab.pi.probe("udp", address, 7844).get("peer") == L.HOME)
        seen = lab.pi.probe("tcp", address, 8443)
        ctx.check(f"{address}: another port of the edge goes through the node", seen.get("peer") == L.NODE_A, seen)
    seen = lab.pi.probe("dns", L.ROUTER, "region1.v2.argotunnel.com")
    ctx.check("the edge name gets its real address", seen.get("answers") == [L.EDGE[0]], seen)
    lab.stop_node(lab.node_a)
    lab.wait(lambda: gate_is(lab, "blocked"), "the gate to close", timeout=90)
    seen = lab.pi.probe("dns", L.ROUTER, "region2.v2.argotunnel.com")
    ctx.check("gate closed: the edge name still resolves, by the home router", seen.get("answers") == [L.EDGE[1]], seen)
    ctx.check("gate closed: the tunnel's port of the US region is still reached",
              lab.pi.probe("tcp", L.EDGE_US, 7844).get("peer") == L.HOME)
    since = lab.now()
    seen = lab.pi.probe("tcp", L.EDGE_US, 8443, "--timeout", 3)
    reached = lab.hits(since, service="edge-other-port")
    ctx.check("gate closed: another port of the edge is not reached", "peer" not in seen and not reached,
              f"{seen} {summary(reached)}")
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: gate_is(lab, "open"), "the gate to open", timeout=60)
    stop_mihomo(lab)
    ctx.check("mihomo stopped: the tunnel's port of the US region is let through",
              lab.pi.probe("tcp", L.EDGE_US, 7844).get("peer") == L.HOME)
    ctx.check("mihomo stopped: its other port is blocked", lab.pi.probe("tcp", L.EDGE_US, 8443).get("ok") is False)
    start_mihomo(lab)
    settle(lab, kill_switch=False, cloudflared_coexist=False)


@scenario(order=620)
def cloudflared_warning(ctx):
    """cloudflared running on the pi while coexistence is off is warned about in the panel and the self-test."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False, cloudflared_coexist=False)
    lab.pi.sh("ln -sf /bin/sleep /usr/local/bin/cloudflared")
    process = lab.pi.spawn(["/usr/local/bin/cloudflared", "600"], "cloudflared.log")
    try:
        warnings = (lab.panel("GET", "/api/status").get("body") or {}).get("warnings", [])
        ctx.check("the panel's banner warns about it", any("cloudflared is running" in w for w in warnings), warnings)
        test = lab.exitwarden("selftest", "--quick").stdout
        ctx.check("so does the self-test", "cloudflared is running" in test, test)
        settle(lab, kill_switch=False, cloudflared_coexist=True)
        warnings = (lab.panel("GET", "/api/status").get("body") or {}).get("warnings", [])
        ctx.check("with coexistence on there is no such warning",
                  not any("cloudflared" in w for w in warnings), warnings)
    finally:
        process.terminate()
        process.wait(timeout=10)
        lab.pi.run(["rm", "-f", "/usr/local/bin/cloudflared"])
    settle(lab, kill_switch=False, cloudflared_coexist=False)
