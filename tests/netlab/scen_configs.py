"""Scenarios that use exitwarden as a library against the mihomo binary, without the machines: the
binary, a config for each kind of share link, each setting alone and together, and what mihomo
refuses."""

from __future__ import annotations

import os
import subprocess

from common import LAB, UUID, new_store, vmess_link
from scenarios import scenario


@scenario(order=10)
def binary(ctx):
    """The binary under test is the pinned release and runs in the sandbox."""
    from exitwarden import mihomo
    result = subprocess.run([ctx.mihomo, "-v"], capture_output=True, text=True, timeout=30)
    ctx.check("mihomo starts", result.returncode == 0, result.stderr)
    ctx.check("it is the pinned version", mihomo.PINNED_VERSION in result.stdout, result.stdout)
    ctx.note(result.stdout.strip().splitlines()[0] if result.stdout.strip() else "(no output)")


_KEY32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"          # 32 bytes, base64url without padding


LINKS = [
    "hysteria2://pw@hy.example.com:443/?sni=hy.example.com#hy2",
    "hysteria2://pw@hy.example.com:443,5000-6000/?insecure=1&obfs=salamander&obfs-password=op#hy2 hop obfs",
    "hy2://pw@203.0.113.9:8443?insecure=1&mport=20000-30000#hy2 mport",
    f"vless://{UUID}@v.example.com:443?security=reality&pbk={_KEY32}&sid=0123abcd&sni=www.example.org"
    "&fp=chrome&flow=xtls-rprx-vision&type=tcp#vless reality",
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=ws&path=%2Fws&host=v.example.com#vless ws",
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=grpc&serviceName=svc#vless grpc",
    f"vless://{UUID}@v.example.com:80?security=none&type=tcp#vless plain",
    f"vless://{UUID}@[2001:db8::1]:8443?security=reality&pbk={_KEY32}&sid=ab&type=grpc&serviceName=g#vless v6",
    vmess_link(ps="vmess tcp"),
    vmess_link(ps="vmess ws tls", net="ws", path="/wp", host="vm.example.com", tls="tls", sni="vm.example.com"),
    vmess_link(ps="vmess grpc", net="grpc", path="svc", tls="tls"),
    vmess_link(ps="vmess httpupgrade", net="httpupgrade", path="/up", host="vm.example.com", tls="tls"),
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=httpupgrade&path=%2Fup"
    "&host=v.example.com#vless httpupgrade",
    "trojan://pw@t.example.com:443?sni=t.example.com#trojan",
    "trojan://pw@t.example.com:443?type=ws&path=%2Ft&host=t.example.com&sni=t.example.com#trojan ws",
    "trojan://pw@t.example.com:443?type=grpc&serviceName=tg&sni=t.example.com#trojan grpc",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:8388#ss aes",
    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdw@s.example.com:8388#ss chacha",
    "ss://2022-blake3-aes-256-gcm:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@s.example.com:8388#ss 2022",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.example.org#ss obfs",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Ds.example.com%3Bpath%3D%2Fv#ss v2ray",
    f"tuic://{UUID}:pw@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com#tuic",
]


def library(ctx):
    """Point mihomo's paths at the lab, for the scenarios that use exitwarden as a library to
    render and check configs without a machine around them."""
    from exitwarden import paths
    paths.MIHOMO_BIN = ctx.mihomo
    paths.MIHOMO_DIR = os.path.join(LAB, "scratch", "mihomo")


def _verdict(output: str) -> str:
    """The lines of mihomo's output that say why a config was refused."""
    lines = [line for line in output.splitlines() if "level=error" in line or "level=fatal" in line
             or "error" in line.lower()]
    return " | ".join(lines[-3:]) or output[-400:]


@scenario(order=20)
def share_links(ctx):
    """A node from each kind of share link gives a config that mihomo accepts."""
    from exitwarden import mihomo, parser
    library(ctx)
    everything = new_store()
    for link in LINKS:
        nodes, errors = parser.parse_many(link)
        if not ctx.check(f"parsed: {link[:46]}", len(nodes) == 1 and not errors, errors):
            continue
        name = nodes[0]["name"]
        one = new_store()
        one.add_nodes([dict(nodes[0])])
        ok, out = mihomo.test_config(one.render_config())
        ctx.check(f"accepted: {nodes[0]['type']} / {name}", ok, _verdict(out))
        everything.add_nodes(nodes)
    ok, out = mihomo.test_config(everything.render_config())
    ctx.check(f"accepted: all {len(everything.data['nodes'])} nodes in one config", ok, _verdict(out))


def _sample_store():
    """A state with a native-UDP node, two TCP nodes and a chained exit behind the first."""
    st = new_store()
    nodes = [_node(name) for name in ("hy2", "vless ws", "trojan", "ss aes")]
    added = st.add_nodes(nodes)
    st.add_node({"type": "socks5", "name": "home exit", "server": "res.example.net", "port": 1080,
                 "username": "u", "password": "p", "dialer_proxy": added[0]["id"]})
    st.add_node({"type": "http", "name": "office exit", "server": "res2.example.net", "port": 3128,
                 "dialer_proxy": added[1]["id"]})
    return st


SETTINGS = [
    ("defaults", {}),
    ("kill switch", {"kill_switch": True}),
    ("kill switch without its firewall", {"kill_switch": True, "kill_switch_firewall": False}),
    ("gateway mode", {"gateway_mode": True}),
    ("proxy port open to the LAN", {"allow_lan": True}),
    ("IPv6", {"ipv6": True}),
    ("IPv6 with kill switch", {"ipv6": True, "kill_switch": True}),
    ("DNS follows the rules", {"dns_respect_rules": True}),
    ("TCP only", {"disable_proxy_udp": True}),
    ("Cloudflare Tunnel coexistence", {"cloudflared_coexist": True}),
    ("fallback direct", {"final": "DIRECT"}),
    ("gvisor stack", {"tun_stack": "gvisor"}),
    ("mixed stack", {"tun_stack": "mixed"}),
    ("no auto-redirect", {"tun_auto_redirect": False}),
    ("DNS outside the rules", {"dns_respect_rules": False}),
    ("UDP dropped where an exit cannot carry it", {"udp_fallback": "reject"}),
    ("UDP dropped, fallback direct", {"udp_fallback": "reject", "final": "DIRECT"}),
    ("ranges that bypass the proxy", {"route_exclude": ["10.8.0.0/16", "2001:db8:9::/48"]}),
    ("fixed addresses", {"hosts": ["nas.example=192.168.1.5", "nas.example=fd00::5", "+.lab.example=10.1.2.3"]}),
    ("a resolver for the LAN domains", {"lan_dns": "192.168.1.1", "lan_domains": ["lan", "corp.example"],
                                        "fake_ip_filter": ["+.example.org", "time.*.com"]}),
    ("an expected exit", {"kill_switch": True, "expected_exit": ["203.0.113.0/24"]}),
    ("Cloudflare Tunnel coexistence with IPv6", {"cloudflared_coexist": True, "ipv6": True, "lan_dns": "192.168.1.1"}),
    ("everything at once", {"kill_switch": True, "gateway_mode": True, "ipv6": True, "dns_respect_rules": True,
                            "disable_proxy_udp": True, "cloudflared_coexist": True, "udp_fallback": "reject",
                            "route_exclude": ["10.8.0.0/16"], "hosts": ["nas.example=192.168.1.5"],
                            "lan_dns": "192.168.1.1", "expected_exit": ["203.0.113.7"]}),
]


@scenario(order=30)
def settings_matrix(ctx):
    """Each setting, alone and combined, gives a config that mihomo accepts."""
    from exitwarden import mihomo
    library(ctx)
    for label, changes in SETTINGS:
        st = _sample_store()
        unknown = set(changes) - set(st.data["settings"])
        if unknown:
            ctx.check(f"setting exists: {label}", False, f"no such setting: {sorted(unknown)}")
            continue
        st.data["settings"].update(changes)
        ok, out = mihomo.test_config(st.render_config())
        ctx.check(f"accepted: {label}", ok, _verdict(out))
    for label, mutate in (
            ("the chained exit as the selected node", lambda s: s.set_active(s.data["nodes"][4]["id"])),
            ("AUTO as the exit", lambda s: s.set_auto_select(True)),
            ("a rule that names a node", lambda s: s.data["rules"].append(
                {"value": "example.org", "type": "auto", "policy": "NODE", "node": s.data["nodes"][4]["id"]})),
            ("rules of every kind the panel offers", lambda s: s.data["rules"].extend(
                {"value": v, "type": "auto", "policy": p} for v, p in (
                    ("*.cn", "DIRECT"), ("github.com", "PROXY"), ("netflix", "PROXY"), ("ex*ple.com", "DIRECT"),
                    ("1.2.3.0/24", "DIRECT"), ("10.9.8.7", "REJECT"), ("2001:db8::/32", "PROXY")))),
            ("rules of every kind, with their UDP dropped where an exit cannot carry it", lambda s: (
                s.data["settings"].update(udp_fallback="reject"),
                s.data["rules"].extend({"value": v, "type": t, "policy": "PROXY"} for v, t in (
                    ("github.com", "auto"), ("netflix", "auto"), ("ex*ple.com", "auto"), ("2001:db8::/32", "auto"),
                    ("Google Chrome", "process-name"), ("example.net", "domain"))),
                s.data["rules"].append({"value": "example.org", "type": "auto", "policy": "NODE",
                                        "node": s.data["nodes"][4]["id"]}))),
            ("no nodes at all", lambda s: s.data.update(nodes=[], active="")),
            ("no nodes, kill switch on", lambda s: (s.data.update(nodes=[], active=""),
                                                     s.data["settings"].update(kill_switch=True))),
    ):
        st = _sample_store()
        mutate(st)
        ok, out = mihomo.test_config(st.render_config())
        ctx.check(f"accepted: {label}", ok, _verdict(out))


def _node(name: str) -> dict:
    """The node with this name among the nodes that LINKS parse to."""
    from exitwarden import parser
    nodes, _ = parser.parse_many("\n".join(LINKS))
    return dict(next(node for node in nodes if node["name"] == name))


@scenario(order=40)
def rejected_entries(ctx):
    """A node or rule that mihomo refuses is left out by name, and the rest is kept."""
    from exitwarden import apply
    library(ctx)

    def clean(reason: str) -> bool:
        return bool(reason) and not reason.endswith('"') and "\\" not in reason and "level=" not in reason

    for label, node, expected in (
            ("ss with an unknown cipher", dict(_node("ss aes"), cipher="rc4-md5-nope"), "unknown method"),
            ("ss 2022 with a key of the wrong length", dict(_node("ss 2022"), password="c2hvcnQ="), "bad key length"),
            ("ss with an unknown obfs mode", dict(_node("ss obfs"), plugin_opts={"mode": "bogus", "host": "x"}),
             "obfs mode error"),
            ("vless with a REALITY key that is not base64", dict(_node("vless reality"), reality_pbk="not base64 !!"),
             "invalid REALITY public key"),
            ("vless with a REALITY short id that is not hex", dict(_node("vless reality"), reality_sid="xyz"),
             "invalid REALITY short ID"),
            ("vmess with an unknown cipher", dict(_node("vmess tcp"), cipher="nope"), "unsupported security type"),
            ("hysteria2 with a port list that is none", dict(_node("vless ws"), type="hysteria2", password="p",
                                                             ports="abc-def"), "invalid range"),
    ):
        st = new_store()
        st.add_nodes([_node("hy2"), node, _node("ss chacha")])
        ok, text, skipped, out = apply.validated_render(st)
        ctx.check(f"left out by name: {label}",
                  ok and [(s["kind"], s["name"]) for s in skipped] == [("node", node["name"])], f"{skipped} {out[-300:]}")
        ctx.check(f"  with mihomo's reason in plain words: {expected}",
                  bool(skipped) and expected in skipped[0]["reason"] and clean(skipped[0]["reason"]), skipped)
        ctx.check("  and the other nodes kept",
                  'name: "hy2"' in text and 'name: "ss chacha"' in text and f'name: "{node["name"]}"' not in text)
    for label, rule in (("a GEOIP rule", {"value": "CN", "type": "geoip", "policy": "DIRECT"}),
                        ("a GEOSITE rule", {"value": "netflix", "type": "geosite", "policy": "PROXY"})):
        st = new_store()
        st.add_nodes([_node("hy2")])
        st.data["rules"] = [{"value": "first.example", "type": "auto", "policy": "DIRECT"}, rule,
                            {"value": "last.example", "type": "auto", "policy": "PROXY"}]
        ok, text, skipped, out = apply.validated_render(st)
        ctx.check(f"without geodata and without a network, {label} is left out by name",
                  ok and [(s["kind"], s["name"]) for s in skipped] == [("rule", rule["value"])]
                  and clean(skipped[0]["reason"]), f"{skipped} {out[-300:]}")
        ctx.check("  and the rules around it kept", "first.example" in text and "last.example" in text)
    st = new_store()
    st.add_nodes([_node("hy2")])
    st.data["settings"]["presets"] = ["ads"]
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("without geodata a preset's line is left out by name, with the reason in plain words",
              ok and [(s["kind"], s["name"]) for s in skipped] == [("preset", "GEOSITE,category-ads-all,REJECT")]
              and "GeoSite" in skipped[0]["reason"] and clean(skipped[0]["reason"]), f"{skipped} {out[-400:]}")
