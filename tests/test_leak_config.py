"""Leak protection in the generated config: DNS for the local network, fixed addresses, ranges that
bypass the proxy, the Cloudflare Tunnel edge, UDP that an exit cannot carry, the exit IP lookup
rule, the firewall mark; and what validated_render does when it leaves an item out."""

import os

from tests import support
from exitwarden import apply, config_gen, mihomo, paths, settings, store, yaml_lite

GATE = "MATCH,%s" % config_gen.KILL_SWITCH_GROUP
CHAINED = {"id": "c1", "type": "socks5", "name": "home", "server": "203.0.113.9", "port": 1080,
           "dialer_proxy": "f1"}


def write_routes(*routes):
    """A routing table of the kernel with these (gateway, metric, flags) default routes, the
    addresses in the kernel's byte order as /proc/net/route shows them."""
    lines = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"]
    lines.append("eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0")
    for gateway, metric, flags in routes:
        lines.append(f"eth0\t00000000\t{gateway}\t{flags}\t0\t0\t{metric}\t00000000\t0\t0\t0")
    with open(paths.IPV4_ROUTES, "w") as f:
        f.write("\n".join(lines) + "\n")


def rules_of(nodes, user_rules=(), **changes):
    return config_gen.build_config(nodes, list(user_rules), support.settings(**changes))["rules"]


class DnsTest(support.TestCase):

    def test_names_of_the_local_network(self):
        """LAN names stay out of fake-ip and go to the local network's resolver."""
        dns = config_gen.build_config([support.node()], [], support.settings(lan_dns="192.168.1.1"))["dns"]
        self.check("the DNS listener is on loopback only", dns["listen"] == "127.0.0.1:1053")
        self.check("the LAN domains stay out of fake-ip, after the filter of the settings",
                   dns["fake-ip-filter"] == ["*.lan", "*.local", "+.pool.ntp.org", "time.*.com", "+.lan",
                                             "+.home.arpa", "+.localdomain", "+.internal"], dns["fake-ip-filter"])
        self.check("and are resolved by the local network's resolver", dns.get("nameserver-policy") == {
            "+.lan": ["192.168.1.1"], "+.home.arpa": ["192.168.1.1"], "+.localdomain": ["192.168.1.1"],
            "+.internal": ["192.168.1.1"]}, dns.get("nameserver-policy"))
        self.check("mihomo's own queries follow the rules by default", dns.get("respect-rules") is True)
        dns = config_gen.build_config([support.node()], [], support.settings(
            lan_domains=["Corp"], fake_ip_filter=["+.example.org", "bad pattern"], lan_dns="10.0.0.53"))["dns"]
        self.check("the lists of the settings are used, an unusable entry left out",
                   dns["fake-ip-filter"] == ["+.example.org", "+.corp"]
                   and dns["nameserver-policy"] == {"+.corp": ["10.0.0.53"]}, dns)

    def test_resolver_from_the_default_gateway(self):
        """Without lan_dns the default gateway is the resolver, when it is a private address."""
        no_gateway = config_gen.build_config([support.node()], [], support.settings())["dns"]
        self.check("without a default route there is no LAN resolver", "nameserver-policy" not in no_gateway
                   and "+.lan" in no_gateway["fake-ip-filter"], no_gateway)
        write_routes(("FE01A8C0", 600, "0003"), ("0101A8C0", 100, "0003"), ("0201A8C0", 50, "0001"))
        self.check("the default route with the lowest metric that goes via a gateway",
                   config_gen.default_gateway() == "192.168.1.1", config_gen.default_gateway())
        self.check("the gateway resolves the LAN names", config_gen.build_config(
            [support.node()], [], support.settings())["dns"]["nameserver-policy"]["+.lan"] == ["192.168.1.1"])
        write_routes(("0100000B", 0, "0003"))                     # 11.0.0.1, a public address
        self.check("a public gateway is not taken for a LAN resolver",
                   config_gen.lan_resolver(support.settings()) == ""
                   and config_gen.lan_resolver(support.settings(lan_dns="9.9.9.9")) == "9.9.9.9")

    def test_fixed_addresses(self):
        cfg = config_gen.build_config([support.node()], [], support.settings(hosts=[
            "nas.example=192.168.1.5", " NAS.example = fd00::5 ", "+.lab.example=10.1.2.3",
            "nas.example=192.168.1.5", "bad=999.1.1.1"]))
        self.check("hosts entries are merged by name, an unusable one left out", cfg.get("hosts") == {
            "nas.example": ["192.168.1.5", "fd00::5"], "+.lab.example": "10.1.2.3"}, cfg.get("hosts"))
        self.check("no hosts section without entries",
                   "hosts" not in config_gen.build_config([support.node()], [], support.settings()))


class RangesTest(support.TestCase):

    def test_ranges_that_bypass_the_proxy(self):
        cfg = config_gen.build_config([support.node()], [], support.settings(
            kill_switch=True, route_exclude=["10.8.0.7/16", "2001:db8:9::/48", "0.0.0.0/0"]))
        self.check("they are not routed into the TUN device, written without host bits",
                   cfg["tun"].get("route-exclude-address") == ["10.8.0.0/16", "2001:db8:9::/48"],
                   cfg["tun"].get("route-exclude-address"))
        rules = cfg["rules"]
        self.check("and go direct ahead of the kill switch",
                   rules.index("IP-CIDR,10.8.0.0/16,DIRECT,no-resolve") < rules.index(GATE)
                   and rules.index("IP-CIDR6,2001:db8:9::/48,DIRECT,no-resolve") < rules.index(GATE), rules)
        self.check("nothing without such ranges",
                   "route-exclude-address" not in config_gen.build_config([support.node()], [], support.settings())["tun"])

    def test_cloudflare_tunnel_edge(self):
        cfg = config_gen.build_config([support.node()], [], support.settings(kill_switch=True, cloudflared_coexist=True))
        edge = [r for r in cfg["rules"] if "DST-PORT,7844" in r]
        self.check("only the tunnel's port on the edge ranges goes direct, ahead of the kill switch", edge == [
            f"AND,((IP-CIDR,{c},no-resolve),(DST-PORT,7844)),DIRECT"
            for c in ("198.41.192.0/24", "198.41.200.0/24", "198.41.218.0/24", "198.41.219.0/24")]
            and cfg["rules"].index(edge[-1]) < cfg["rules"].index(GATE), cfg["rules"])
        self.check("no rule sends the whole edge range direct", not any(r.startswith("IP-CIDR,198.41.") for r in cfg["rules"]))
        self.check("the edge names get real addresses",
                   {"+.argotunnel.com", "+.cftunnel.com"} <= set(cfg["dns"]["fake-ip-filter"]) and "hosts" not in cfg)
        cfg = config_gen.build_config([support.node()], [], support.settings(
            cloudflared_coexist=True, ipv6=True, lan_dns="192.168.1.1"))
        self.check("with IPv6 on, the IPv6 edge ranges as well",
                   "AND,((IP-CIDR6,2606:4700:a0::/48,no-resolve),(DST-PORT,7844)),DIRECT" in cfg["rules"]
                   and sum("IP-CIDR6,2606:4700" in r for r in cfg["rules"]) == 4)
        self.check("the LAN resolver answers the edge names first, the proxied ones where it cannot",
                   cfg["dns"]["nameserver-policy"]["+.argotunnel.com"]
                   == ["192.168.1.1", "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"], cfg["dns"])


class UdpFallbackTest(support.TestCase):

    def test_front(self):
        rules = rules_of([support.node(), CHAINED])
        self.check("front: UDP that the selected exit cannot carry goes to the front node, after the fallback",
                   rules[-2:] == ["MATCH,PROXY", "NETWORK,udp,US Los Angeles 01"], rules)
        rules = rules_of([support.node(), CHAINED], final="DIRECT")
        self.check("with the fallback DIRECT the UDP rule comes first, so that UDP never falls to DIRECT",
                   rules[-2:] == ["NETWORK,udp,US Los Angeles 01", "MATCH,DIRECT"], rules)

    def test_reject(self):
        nodes = [support.node(), CHAINED]
        rules = rules_of(nodes, udp_fallback="reject")
        self.check("reject with the fallback PROXY: after MATCH, so only UDP the exit cannot carry is dropped",
                   rules[-2:] == ["MATCH,PROXY", "NETWORK,udp,REJECT"], rules)
        rules = rules_of(nodes, udp_fallback="reject", final="DIRECT")
        self.check("reject with the fallback DIRECT: ahead of MATCH, which would take that UDP",
                   rules[-2:] == ["NETWORK,udp,REJECT", "MATCH,DIRECT"], rules)
        rules = rules_of([support.node()], udp_fallback="reject")
        self.check("no rule while every outbound carries UDP",
                   not any(r.startswith(("NETWORK", "AND")) for r in rules), rules)

    def test_reject_follows_each_rule_that_may_not_carry_udp(self):
        user = [{"value": "video.example", "type": "domain-suffix", "policy": "PROXY"},
                {"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "c1"},
                {"value": "hy.example", "type": "domain-suffix", "policy": "NODE", "node": "f1"},
                {"value": "cn", "type": "domain-suffix", "policy": "DIRECT"},
                {"value": "a(b", "type": "domain-keyword", "policy": "PROXY"},
                {"value": "10.9.0.0/16", "type": "ip-cidr", "policy": "PROXY"}]
        cfg, origin = config_gen.build_config_with_origin([support.node(), CHAINED], user,
                                                          support.settings(udp_fallback="reject"))
        rules = cfg["rules"]
        after = {r: rules[rules.index(r) + 1] for r in rules if not r.startswith(("AND", "MATCH", "NETWORK"))}
        self.check("a rule for PROXY is followed by one that drops its UDP",
                   after["DOMAIN-SUFFIX,video.example,PROXY"]
                   == "AND,((DOMAIN-SUFFIX,video.example),(NETWORK,UDP)),REJECT", rules)
        self.check("so is a rule for a node that cannot carry UDP",
                   after["DOMAIN-SUFFIX,netflix.com,home"] == "AND,((DOMAIN-SUFFIX,netflix.com),(NETWORK,UDP)),REJECT")
        self.check("and an IP rule keeps no-resolve in it",
                   after["IP-CIDR,10.9.0.0/16,PROXY,no-resolve"]
                   == "AND,((IP-CIDR,10.9.0.0/16,no-resolve),(NETWORK,UDP)),REJECT")
        self.check("a rule for a node that carries UDP, a DIRECT rule and a value with parentheses get none",
                   not after["DOMAIN-SUFFIX,hy.example,US Los Angeles 01"].startswith("AND")
                   and not after["DOMAIN-SUFFIX,cn,DIRECT"].startswith("AND")
                   and not after["DOMAIN-KEYWORD,a(b,PROXY"].startswith("AND"), rules)
        position = rules.index("AND,((DOMAIN-SUFFIX,netflix.com),(NETWORK,UDP)),REJECT")
        self.check("the added line belongs to its user rule", origin["rules"][position] == 1)
        front = rules_of([support.node(), CHAINED], user)
        after = {r: front[front.index(r) + 1] for r in front if not r.startswith(("AND", "MATCH", "NETWORK"))}
        self.check("front: a rule for PROXY is followed by one that sends its UDP to the UDP node",
                   after["DOMAIN-SUFFIX,video.example,PROXY"]
                   == "AND,((DOMAIN-SUFFIX,video.example),(NETWORK,UDP)),US Los Angeles 01", front)
        self.check("front: a rule for a chained exit sends its UDP to that exit's own front node",
                   after["DOMAIN-SUFFIX,netflix.com,home"]
                   == "AND,((DOMAIN-SUFFIX,netflix.com),(NETWORK,UDP)),US Los Angeles 01", front)
        self.check("front: a DIRECT rule and a rule for a node that carries UDP get none",
                   not after["DOMAIN-SUFFIX,cn,DIRECT"].startswith("AND")
                   and not after["DOMAIN-SUFFIX,hy.example,US Los Angeles 01"].startswith("AND"), front)


class ExitLookupRuleTest(support.TestCase):

    def test_lookup_goes_through_the_proxy_while_the_gate_is_closed(self):
        rules = rules_of([support.node()], kill_switch=True, expected_exit=["203.0.113.0/24"])
        self.check("with an expected exit the lookup host goes to PROXY ahead of the gate",
                   rules.index("DOMAIN,api.ipify.org,PROXY") == rules.index(GATE) - 1, rules)
        rules = rules_of([support.node()], kill_switch=True, expected_exit=["203.0.113.7"],
                         exit_ip_url="http://198.51.100.20:8080/ip")
        self.check("a lookup URL with an address gets an IP rule",
                   "IP-CIDR,198.51.100.20/32,PROXY,no-resolve" in rules, rules)
        for label, changes in (("without an expected exit", {"kill_switch": True}),
                               ("without the kill switch", {"expected_exit": ["203.0.113.7"]}),
                               ("with the lookups off", {"kill_switch": True, "expected_exit": ["203.0.113.7"],
                                                         "exit_ip_check_minutes": 0})):
            self.check(f"no such rule {label}",
                       not any("ipify" in r for r in rules_of([support.node()], **changes)))


class FirewallMarkTest(support.TestCase):

    def test_mark_whenever_the_firewall_table_is_wanted(self):
        for label, changes, marked in (
                ("the IPv6 guard, on by default", {}, True),
                ("IPv6 proxied, nothing else", {"ipv6": True}, False),
                ("the gateway guard", {"ipv6": True, "gateway_mode": True}, True),
                ("the kill switch", {"ipv6": True, "kill_switch": True}, True),
                ("the kill switch without its firewall part", {"ipv6": True, "kill_switch": True,
                                                               "kill_switch_firewall": False}, False)):
            cfg = config_gen.build_config([support.node()], [], support.settings(**changes))
            self.check(f"{label}: {'a' if marked else 'no'} mark",
                       ("routing-mark" in cfg and cfg["tun"].get("device") == "Meta") is marked, cfg.get("routing-mark"))


def fake_mihomo(rejected):
    """Answers like `mihomo -t`: the first proxy whose name, or rule line that holds a text, of
    `rejected` is named as unacceptable."""
    def test_config(text=None):
        doc = yaml_lite.load(text)
        for i, p in enumerate(doc.get("proxies") or []):
            if p["name"] in rejected:
                return False, "proxy %d: %s initialize error" % (i, p["name"])
        for i, r in enumerate(doc.get("rules") or []):
            if any(word in r for word in rejected):
                return False, "rules[%d] [%s] error: can't download GeoSite.dat" % (i, r)
        return True, "configuration file test is successful"
    return test_config


class LeaveOutTest(support.TestCase):

    def state(self, **changes):
        st = store.Store(support.tmp_path())
        st.add_node(support.node(id="", name="good"))
        st.add_node(support.node(id="", name="bad", server="b.example.com"))
        st.data["settings"].update(changes)
        return st

    def render(self, st, *rejected):
        self.patch(mihomo, "test_config", fake_mihomo(rejected))
        return apply.validated_render(st)

    def test_preset_line_that_mihomo_rejects(self):
        st = self.state(presets=["ads", "google"])
        ok, text, skipped, out = self.render(st, "category-ads-all")
        self.check("with the fallback PROXY a preset line mihomo rejects is left out, the rest kept",
                   ok and "category-ads-all" not in text and "GEOSITE,google,PROXY" in text, out)
        self.check("and named as a preset", [(s["kind"], s["name"]) for s in skipped]
                   == [("preset", "GEOSITE,category-ads-all,REJECT")], skipped)
        self.check("the apply result says so", "preset 'GEOSITE,category-ads-all,REJECT'" in apply.skipped_note(skipped))

    def test_left_out_items_that_would_go_direct(self):
        st = self.state(presets=["streaming"], final="DIRECT")
        ok, _, skipped, out = self.render(st, "netflix")
        self.check("with the fallback DIRECT a preset line for PROXY is refused, by name",
                   not ok and "GEOSITE,netflix,PROXY" in out and "fallback policy" in out, out)
        st = self.state(presets=["ads"], final="DIRECT")
        ok, _, skipped, out = self.render(st, "category-ads-all")
        self.check("and so is a line for REJECT", not ok and "category-ads-all" in out, out)
        st = self.state(presets=["apple_cn"], final="DIRECT")
        ok, _, skipped, out = self.render(st, "apple-cn")
        self.check("a DIRECT line may be left out", ok and skipped[0]["name"] == "GEOSITE,apple-cn,DIRECT", out)
        st = self.state(final="DIRECT")
        st.data["rules"] = [{"value": "streaming", "type": "geosite", "policy": "PROXY"}]
        ok, _, skipped, out = self.render(st, "streaming")
        self.check("a user rule for PROXY is refused, by its value", not ok and "rule 'streaming'" in out, out)
        st = self.state(final="DIRECT")
        st.data["rules"] = [{"value": "x.example", "type": "domain-suffix", "policy": "NODE",
                             "node": st.data["nodes"][1]["id"]}]
        ok, _, skipped, out = self.render(st, "bad")
        self.check("a node that a rule names is refused, with the rule",
                   not ok and "node 'bad'" in out and "'x.example'" in out, out)
        st = self.state()
        st.data["rules"] = [{"value": "x.example", "type": "domain-suffix", "policy": "NODE",
                             "node": st.data["nodes"][1]["id"]}]
        ok, _, skipped, out = self.render(st, "bad")
        self.check("with the fallback PROXY that node is left out", ok and [s["kind"] for s in skipped] == ["node"], out)

    def test_every_node_rejected(self):
        st = self.state()
        ok, text, _, out = self.render(st, "good", "bad")
        self.check("without any node left the config would go direct, so it is refused",
                   not ok and "without a node all traffic would go direct" in out, out)
        st = self.state(kill_switch=True)
        ok, text, _, out = self.render(st, "good", "bad")
        self.check("with the kill switch it blocks instead, and may be applied", ok and "MATCH,REJECT" in text, out)


class SettingsTest(support.TestCase):

    def test_values_of_the_leak_settings(self):
        accepted = (("lan_domains", ["lan", "home.arpa", "corp_net"]), ("lan_dns", "192.168.1.1"),
                    ("lan_dns", ""), ("lan_dns", "udp://10.0.0.53:53"),
                    ("fake_ip_filter", ["+.example.com", "*.lan", "time.*.com", ".internal"]),
                    ("hosts", ["nas.example=192.168.1.5", "+.lab.example=fd00::1"]),
                    ("route_exclude", ["10.8.0.0/16", "192.0.2.7", "2001:db8::/32"]),
                    ("expected_exit", ["203.0.113.7", "198.51.100.0/24"]),
                    ("kill_switch_probe_urls", ["http://probe.example/204", "https://p.example:8443/x"]),
                    ("stun_server", "stun.example.com:3478"), ("stun_server", "[2001:db8::1]:3478"),
                    ("udp_fallback", "reject"), ("kill_switch_fails", 5), ("exit_ip_check_minutes", 0))
        for name, value in accepted:
            self.check(f"{name} {value!r} is accepted", settings.validate(name, value) is not None)
        refused = (("lan_domains", ["*.lan"]), ("lan_domains", ["bad domain"]), ("lan_dns", "dnsserver"),
                   ("fake_ip_filter", ["*"]), ("fake_ip_filter", ["a b"]), ("hosts", ["nas.example"]),
                   ("hosts", ["nas.example=not-an-address"]), ("route_exclude", ["0.0.0.0/0"]),
                   ("route_exclude", ["10.8.0.0/33"]), ("expected_exit", ["somewhere"]),
                   ("kill_switch_probe_urls", ["ftp://x.example/"]), ("stun_server", "stun.example.com"),
                   ("stun_server", ""), ("udp_fallback", "drop"), ("kill_switch_fails", 0),
                   ("exit_ip_check_minutes", 1441), ("exit_ip_url", "ftp://ip.example/"))
        for name, value in refused:
            try:
                settings.validate(name, value)
                refusal = None
            except ValueError as e:
                refusal = str(e)
            self.check(f"{name} {value!r} is refused, by name", refusal is not None and name in refusal, refusal)

    def test_defaults_that_change_behaviour(self):
        d = settings.defaults()
        self.check("the IPv6 guard and DNS through the rules are on, the rest as before",
                   d["ipv6_guard"] is True and d["dns_respect_rules"] is True and d["udp_fallback"] == "front"
                   and d["kill_switch_fails"] == 2 and d["kill_switch_allow_ntp"] is True
                   and d["kill_switch_failover"] is False and d["expected_exit"] == []
                   and d["route_exclude"] == [] and d["exit_ip_check_minutes"] == 10)

    def test_generated_config_is_yaml(self):
        cfg = config_gen.render([support.node(), CHAINED], [{"value": "x.example", "type": "auto", "policy": "PROXY"}],
                                support.settings(kill_switch=True, udp_fallback="reject", cloudflared_coexist=True,
                                                 hosts=["nas.example=192.168.1.5"], route_exclude=["10.8.0.0/16"],
                                                 expected_exit=["203.0.113.7"], lan_dns="192.168.1.1"))
        doc = yaml_lite.load(cfg)
        self.check("the config with every leak setting reads back", doc["dns"]["nameserver-policy"]["+.lan"]
                   == ["192.168.1.1"] and doc["hosts"]["nas.example"] == "192.168.1.5"
                   and doc["rules"][-1] == "NETWORK,udp,REJECT", cfg)
        self.check("the route table file is the scratch one", os.path.dirname(paths.IPV4_ROUTES).startswith(support.ROOT))
