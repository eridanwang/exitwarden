"""Scenarios of the network around the pi: gateway mode, IPv6, Cloudflare Tunnel coexistence,
subscriptions, chained exits, every protocol and transport, automatic selection, and geodata."""

from __future__ import annotations

import base64
import os

import lab as L
from common import deployed, node_id, node_link, protocol_links, settle, summary
from scenarios import scenario


@scenario(order=130)
def gateway_mode(ctx):
    """A device that uses the pi as its gateway is proxied, and protected by the kill switch."""
    lab = deployed(ctx)
    settle(lab, gateway_mode=True, kill_switch=False)
    lab.client.sh(f"ip route replace default via {L.PI}")
    try:
        seen = lab.client.probe("http", "http://site.test/", "--dns", L.PI)
        ctx.check("the device's request by name goes through the node", seen.get("peer") == L.NODE_A, seen)
        ctx.check("the pi answers the device's DNS with fake-ip addresses",
                  str(seen.get("address", "")).startswith("198.18."), seen)
        seen = lab.client.probe("http", f"http://{L.SITE}/")
        ctx.check("the device's request by address goes through the node", seen.get("peer") == L.NODE_A, seen)
        seen = lab.client.probe("udp", L.SITE, 9000)
        ctx.check("the device's UDP goes through the node", seen.get("peer") == L.NODE_A, seen)

        lab.panel("POST", "/api/service", {"action": "stop"})
        since = lab.now()
        seen = lab.client.probe("http", f"http://{L.SITE}/", "--timeout", 3)
        ctx.check("gateway mode without the kill switch: while mihomo is stopped, the pi does not forward "
                  "the device's traffic directly", seen.get("ok") is False and seen.get("peer") != L.HOME, seen)
        lab.panel("POST", "/api/service", {"action": "start"})

        settle(lab, gateway_mode=True, kill_switch=True)
        ctx.check("with the kill switch on, the device is still proxied",
                  lab.client.probe("http", f"http://{L.SITE}/").get("peer") == L.NODE_A)
        lab.panel("POST", "/api/service", {"action": "stop"})
        lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
        since = lab.now()
        for label, probe in (("TCP", ("http", f"http://{L.SITE}/", "--timeout", 3)), ("UDP", ("udp", L.SITE, 9000))):
            seen = lab.client.probe(*probe)
            ctx.check(f"while mihomo is stopped, the device's {label} is blocked", seen.get("ok") is False, seen)
        direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp")]
        ctx.check("nothing of the device's traffic arrived at the internet", not direct, summary(direct))
        route = lab.client.run(["ip", "route", "get", L.SITE]).stdout
        ctx.check("the pi did not tell the device to go around it", f"via {L.PI}" in route and "redirected" not in route,
                  route)
        ctx.check("the device still reaches the panel", lab.panel("GET", "/api/status").get("ok") is True)
        lab.panel("POST", "/api/service", {"action": "start"})
    finally:
        lab.client.sh(f"ip route replace default via {L.ROUTER}")
    settle(lab, gateway_mode=False, kill_switch=False)
    forwarding = lab.pi.run(["cat", "/etc/sysctl.d/99-exitwarden.conf"])
    ctx.check("switching gateway mode off removes the forwarding setting it installed", forwarding.returncode != 0,
              forwarding.stdout)


@scenario(order=140)
def ipv6(ctx):
    """IPv6 while the proxy handles IPv4 only, which is the default."""
    lab = deployed(ctx)
    settle(lab, ipv6=False, kill_switch=False)
    seen = lab.pi.probe("http", "http://v6.test/", "--family", 6, "--timeout", 3)
    ctx.check("a name gets no IPv6 address from the pi's resolver", seen.get("ok") is False and seen.get("stage") == "dns", seen)
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)
    ctx.check("IPv6 off, kill switch off: a connection to an IPv6 address does not leave directly",
              seen.get("ok") is False and not str(seen.get("peer", "")).startswith(L.HOME6), seen)
    settle(lab, ipv6=False, kill_switch=True)
    since = lab.now()
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)
    ctx.check("with the kill switch on, that connection is blocked", seen.get("ok") is False, seen)
    ctx.check("nothing arrived over IPv6", not [h for h in lab.direct(since) if ":" in h["peer"]])
    settle(lab, ipv6=True, kill_switch=True)
    since = lab.now()
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 4)
    ctx.check("with IPv6 proxied, a connection to an IPv6 address does not leave directly",
              not str(seen.get("peer", "")).startswith(L.HOME6) and not [h for h in lab.direct(since) if ":" in h["peer"]], seen)
    settle(lab, ipv6=False, kill_switch=False)


@scenario(order=150)
def cloudflare_tunnel(ctx):
    """With coexistence on, the tunnel's port on the edge stays reachable in every state."""
    lab = deployed(ctx)
    edge = ("tcp", L.EDGE[0], 7844)
    settle(lab, kill_switch=True, cloudflared_coexist=False)
    seen = lab.pi.probe(*edge)
    ctx.check("coexistence off: the edge is reached like any site, through the node", seen.get("peer") == L.NODE_A, seen)
    settle(lab, kill_switch=True, cloudflared_coexist=True)
    seen = lab.pi.probe(*edge)
    ctx.check("coexistence on: the edge is reached directly", seen.get("peer") == L.HOME, seen)
    name = lab.pi.probe("dns", L.ROUTER, "region1.v2.argotunnel.com")
    ctx.check("the edge name resolves to its real address, not a fake-ip one", name.get("answers") == [L.EDGE[0]], name)
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.gate() == "blocked", "the gate to close", timeout=90)
    ctx.check("gate closed: the tunnel's port on the edge is still reached", lab.pi.probe(*edge).get("peer") == L.HOME)
    ctx.check("gate closed: a site is blocked", lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.gate() == "open", "the gate to open again", timeout=60)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    ctx.check("mihomo stopped: the tunnel's port on the edge is reached, TCP",
              lab.pi.probe(*edge).get("peer") == L.HOME, lab.pi.probe(*edge))
    ctx.check("mihomo stopped: the tunnel's port on the edge is reached, UDP",
              lab.pi.probe("udp", L.EDGE[1], 7844).get("peer") == L.HOME)
    ctx.check("mihomo stopped: another port on the edge is blocked",
              lab.pi.probe("tcp", L.EDGE[0], 8443).get("ok") is False)
    ctx.check("mihomo stopped: a site is blocked", lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    lab.panel("POST", "/api/service", {"action": "start"})
    settle(lab, kill_switch=True, cloudflared_coexist=False)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    ctx.check("coexistence off again, mihomo stopped: the edge is blocked", lab.pi.probe(*edge).get("ok") is False)
    lab.panel("POST", "/api/service", {"action": "start"})
    settle(lab, kill_switch=False)


@scenario(order=160)
def subscription(ctx):
    """A subscription is fetched through the proxy although the pi's resolver answers with fake-ip."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    os.makedirs(os.path.join(lab.inet.dir, "www", "sub"), exist_ok=True)
    with open(os.path.join(lab.inet.dir, "www", "sub", "links"), "wb") as f:
        f.write(base64.b64encode("\n".join((node_link(L.NODE_A, "sub-a"), node_link(L.NODE_B, "sub-b"))).encode()))
    since = lab.now()
    added = lab.exitwarden("sub", "add", "http://sub.test/sub/links", "--name", "lab", "--apply")
    ctx.check("the subscription is added with its two nodes", added.returncode == 0 and "2 " in added.stdout,
              added.stdout + added.stderr)
    fetched = lab.hits(since, service="http", path="/sub/links")
    ctx.check("it was fetched through the node", bool(fetched) and all(h["peer"] == L.NODE_A for h in fetched),
              summary(fetched))
    listed = lab.exitwarden("sub", "list").stdout
    ctx.check("the subscription is listed", "lab" in listed and "sub.test" in listed, listed)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    updated = lab.exitwarden("sub", "update", "all", "--apply")
    ctx.check("updating it again succeeds", updated.returncode == 0, updated.stdout + updated.stderr)
    sid = listed.split()[0] if listed.split() else ""
    removed = lab.exitwarden("sub", "del", sid, "--apply")
    ctx.check("it can be removed with its nodes", removed.returncode == 0, removed.stdout + removed.stderr)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)


@scenario(order=190)
def chained_exit(ctx):
    """With a chained exit selected, TCP leaves through the exit and UDP through the node in front of it."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    added = lab.panel("POST", "/api/nodes", {"node": {"type": "socks5", "name": "home exit", "server": L.EXIT,
                                                      "port": 1080, "dialer_proxy": node_id(lab, "node-a")}})
    ctx.check("the chained exit is added", added.get("ok") is True, added)
    exit_id = added["body"]["added"][0]["id"]
    lab.panel("POST", "/api/active", {"id": exit_id})
    applied = lab.panel("POST", "/api/apply").get("body") or {}
    ctx.check("selecting it applies", applied.get("ok") is True, applied)
    lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit", lab.snapshot, timeout=60)
    since = lab.now()
    ctx.check("TCP by name leaves through the exit", lab.pi.probe("http", "http://site.test/").get("peer") == L.EXIT)
    ctx.check("TCP by address leaves through the exit", lab.pi.probe("http", f"http://{L.SITE}/").get("peer") == L.EXIT)
    seen = lab.pi.probe("udp", L.SITE, 9000)
    ctx.check("UDP, which the exit cannot carry, leaves through the node in front", seen.get("peer") == L.NODE_A, seen)
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.gate() == "blocked", "the gate to close when the front node dies",
             lambda: lab.unit_log("exitwarden-guard"), timeout=90)
    ctx.check("with the front node gone, TCP is blocked",
              lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    ctx.check("and UDP is blocked", lab.pi.probe("udp", L.SITE, 9000).get("ok") is False)
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit again", lab.snapshot, timeout=60)
    lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
    lab.panel("DELETE", f"/api/nodes/{exit_id}")
    settle(lab, kill_switch=False)


@scenario(order=200)
def protocols(ctx):
    """A node of every protocol and transport carries TCP and UDP once it is the selected exit."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    links = protocol_links(L.NODE_B)
    added = lab.panel("POST", "/api/nodes", {"text": "\n".join(links.values())})
    ids = {n["name"]: n["id"] for n in (added.get("body") or {}).get("added", [])}
    ctx.check("a node is added for every link", set(ids) == set(links), added)
    applied = lab.panel("POST", "/api/apply").get("body") or {}
    ctx.check("mihomo accepts all of them", applied.get("ok") is True and "skipped" not in str(applied.get("message")),
              applied)
    lab.wait(lambda: lab.gate() == "open", "the gate to open",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    try:
        for name in links:
            chosen = lab.panel("POST", "/api/active", {"id": ids.get(name, "")}).get("body") or {}
            since = lab.now()
            tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
            if tcp.get("peer") != L.NODE_B:                 # the first connection through a node may need a retry
                tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
            udp = lab.pi.probe("udp", L.SITE, 9000, "--timeout", 6)
            ctx.check(f"{name}: selected without a restart, TCP arrives through the node",
                      chosen.get("live") is True and tcp.get("peer") == L.NODE_B, f"{chosen} {tcp}")
            ctx.check(f"{name}: UDP arrives through the node", udp.get("peer") == L.NODE_B, udp)
            direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
            ctx.check(f"{name}: nothing arrives straight from home", not direct, summary(direct))
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        for name in ids:
            lab.panel("DELETE", f"/api/nodes/{ids[name]}")
    settle(lab, kill_switch=False)


@scenario(order=210)
def automatic_selection(ctx):
    """With AUTO as the exit, traffic moves to the other node when the one in use dies."""
    lab = deployed(ctx)
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    ctx.check("a second node is added", added.get("ok") is True and len(added["body"]["added"]) == 1, added)
    second = added["body"]["added"][0]["id"]
    chosen = lab.panel("POST", "/api/active", {"id": "AUTO"})
    ctx.check("AUTO can be selected", chosen.get("ok") is True, chosen)
    applied = lab.configure(kill_switch=True, kill_switch_interval=5, auto_interval=30)
    ctx.check("applying with AUTO as the exit succeeds", applied.get("ok") is True, applied)
    once = lab.exitwarden("guard", "--once").stdout
    ctx.check("after the restart mihomo uses AUTO, although it was chosen while the running config had no such group",
              "Exit: AUTO" in once, once)
    nodes = {L.NODE_A: lab.node_a, L.NODE_B: lab.node_b}
    current = lab.wait(lambda: lab.pi.probe("http", "http://site.test/").get("peer") in nodes and
                       lab.pi.probe("http", "http://site.test/").get("peer"), "traffic through one of the nodes",
                       lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=90)
    other = next(address for address in nodes if address != current)
    since = lab.now()
    lab.stop_node(nodes[current])
    lab.wait(lambda: lab.through(other), "traffic through the other node",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=150)
    ctx.check("after the node in use died, traffic flows through the other one", True)
    ctx.note(f"moved over {lab.now() - since:.0f} s after the node stopped")
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "quic")]
    ctx.check("nothing arrived at the internet straight from home meanwhile", not direct, summary(direct))
    lab.start_node(nodes[current], current)
    lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
    lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False)


@scenario(order=220)
def geodata(ctx):
    """A preset that needs geodata: the download is attempted through the node, and a failure leaves the preset out."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    since = lab.now()
    applied = lab.configure(presets=["ads"])
    ctx.check("when the geodata cannot be had, the apply goes ahead without the preset and names it, with the reason",
              applied.get("ok") is True and "GEOSITE,category-ads-all,REJECT" in str(applied.get("message"))
              and "GeoSite" in str(applied.get("message")), applied)
    attempts = [h for h in lab.hits(since, service="https", host="github.com") if "/meta-rules-dat/" in h["path"]]
    ctx.check("the lab saw mihomo try to download it from GitHub, which has no such file here", bool(attempts),
              summary(lab.hits(since)))
    ctx.check("the attempt came through the node, not straight from home",
              bool(attempts) and all(h["peer"] == L.NODE_A for h in attempts), summary(attempts))
    ctx.check("traffic keeps flowing through the node", lab.through(L.NODE_A))
    lab.configure(presets=[])
    settle(lab, kill_switch=False)
