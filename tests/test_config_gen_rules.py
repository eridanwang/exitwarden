"""The rule lines of the config: how a rule value is classified, which node or policy a line
names, and what is left out because mihomo would reject it."""

from tests import support
from exitwarden import config_gen


def rule_lines(value, rtype="auto", policy="PROXY"):
    """The lines of a config with one node and one user rule, without the lines for local
    networks and the fallback."""
    rules = config_gen.build_config(
        [support.node()], [{"value": value, "type": rtype, "policy": policy}], support.settings())["rules"]
    return [r for r in rules if not r.startswith(("IP-CIDR,1", "MATCH")) or value in r]


class RuleValueTest(support.TestCase):

    def test_type_of_a_rule_is_found_from_its_value(self):
        for value, rtype, want in (
                ("*.cn", "auto", ("DOMAIN-SUFFIX", "cn")), (".cn", "auto", ("DOMAIN-SUFFIX", "cn")),
                ("github.com", "auto", ("DOMAIN-SUFFIX", "github.com")),
                ("netflix", "auto", ("DOMAIN-KEYWORD", "netflix")),
                ("ex*ple.com", "auto", ("DOMAIN-WILDCARD", "ex*ple.com")),
                ("1.2.3.0/24", "auto", ("IP-CIDR", "1.2.3.0/24")), ("1.2.3.4", "auto", ("IP-CIDR", "1.2.3.4/32")),
                ("CN", "geoip", ("GEOIP", "CN"))):
            self.check(f"rule value {value!r} as {rtype}", config_gen.classify_rule(value, rtype) == want,
                       str(config_gen.classify_rule(value, rtype)))
        self.check("IPv4-mapped IPv6 address gets /128",
                   config_gen.classify_rule("::ffff:1.2.3.4") == ("IP-CIDR", "::ffff:1.2.3.4/128"))

    def test_value_that_cannot_be_a_rule_line_is_left_out(self):
        """A value with a comma or with whitespace gives no rule line.

        mihomo splits a rule line at its commas. Only a process name may contain spaces."""
        self.check("rule value with a comma is left out",
                   not any("a.example" in r for r in rule_lines("a.example,b.example")))
        self.check("rule value with a space is left out",
                   not any("y.example" in r for r in rule_lines("x y.example")))
        self.check("a process name may contain a space",
                   "PROCESS-NAME,Google Chrome,PROXY" in rule_lines("Google Chrome", "process-name"))
        self.check("policy NODE without a node is left out",
                   not any("nonode.example" in r for r in rule_lines("nonode.example", "domain-suffix", "NODE")))

    def test_presets_and_fallback(self):
        self.check("presets expand in priority order", config_gen.expand_presets(["cn_direct", "ads"]) == [
            "GEOSITE,category-ads-all,REJECT", "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT"])
        self.check("final policy DIRECT honoured",
                   config_gen.build_config([support.node()], [], support.settings(final="DIRECT"))["rules"][-1]
                   == "MATCH,DIRECT")


class RuleTargetTest(support.TestCase):

    def test_rule_names_a_node(self):
        """A rule can send its traffic to one node: a chained exit, or the front node itself.

        A rule for a node that does not exist is left out."""
        nodes = [
            {"id": "f1", "type": "hysteria2", "name": "HK-front", "server": "hk.com", "port": 443, "password": "p"},
            {"id": "c1", "type": "http", "name": "US-residential", "server": "10.0.0.10", "port": 8080,
             "dialer_proxy": "f1"},
        ]
        cfg = config_gen.build_config(nodes, [
            {"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "c1"},
            {"value": "github.com", "type": "domain-suffix", "policy": "NODE", "node": "f1"},
            {"value": "evil.com", "type": "domain-suffix", "policy": "NODE", "node": "ghost"},
            {"value": "direct.com", "type": "domain-suffix", "policy": "DIRECT"},
        ], support.settings())
        rules = cfg["rules"]
        self.check("rule targets residential node", "DOMAIN-SUFFIX,netflix.com,US-residential" in rules, str(rules))
        self.check("rule targets front node", "DOMAIN-SUFFIX,github.com,HK-front" in rules, str(rules))
        self.check("dangling node rule dropped", not any("evil.com" in r for r in rules), str(rules))
        self.check("normal DIRECT rule intact", "DOMAIN-SUFFIX,direct.com,DIRECT" in rules, str(rules))
        by_name = {p["name"]: p for p in cfg["proxies"]}
        self.check("residential target still chained",
                   by_name.get("US-residential", {}).get("dialer-proxy") == "HK-front",
                   str(by_name.get("US-residential")))
        # The rule that keeps UDP away from an exit that cannot carry it stays ahead of the fallback.
        udp = [r for r in rules if r.startswith("NETWORK,udp,")]
        fallback = next(i for i, r in enumerate(rules) if r.startswith("MATCH"))
        self.check("NETWORK,udp still before MATCH with per-domain rules",
                   bool(udp) and rules.index(udp[0]) < fallback, str(rules))

    def test_rule_names_a_node_by_its_name_in_the_config(self):
        """Two nodes with one name are numbered in the config, and a rule uses the numbered name."""
        rules = config_gen.build_config([
            {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
            {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
        ], [{"value": "x.com", "type": "domain-suffix", "policy": "NODE", "node": "f2"}],
            support.settings())["rules"]
        self.check("rule uses dedup display name for node target",
                   "DOMAIN-SUFFIX,x.com,relay #2" in rules, str([r for r in rules if "x.com" in r]))

    def test_rule_to_mihomo(self):
        """The node of a rule counts only with the map from node ids to names.

        With the map, a node that is not in it gives no line."""
        self.check("rule_to_mihomo ignores node without id2name",
                   config_gen.rule_to_mihomo(
                       {"value": "a.com", "type": "domain-suffix", "policy": "PROXY", "node": "f1"})
                   == "DOMAIN-SUFFIX,a.com,PROXY")
        self.check("rule_to_mihomo None on dangling",
                   config_gen.rule_to_mihomo({"value": "a.com", "type": "domain-suffix", "node": "ghost"},
                                             {"f1": "node-A"}, {"node-A"}) is None)
        self.check("rule_to_mihomo resolves node target",
                   config_gen.rule_to_mihomo({"value": "a.com", "type": "domain-suffix", "node": "f1"},
                                             {"f1": "node-A"}, {"node-A"}) == "DOMAIN-SUFFIX,a.com,node-A")


class NodeNameTest(support.TestCase):

    def test_comma_in_a_node_name(self):
        """A comma in a node name is taken out wherever the config refers to the node.

        The node is the front of a chained exit and the target of a rule."""
        front = support.node()
        exit_node = {"id": "c1", "type": "socks5", "name": "home", "server": "203.0.113.9", "port": 1080,
                     "dialer_proxy": "f1"}
        cfg = config_gen.build_config(
            [front, exit_node],
            [{"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "f1"}], support.settings())
        names = {p["name"] for p in cfg["proxies"]}
        self.check("comma removed from the node name", names == {"US Los Angeles 01", "home"}, str(names))
        self.check("every rule line names an existing policy",
                   all(r.split(",")[1 if r.startswith("MATCH") else 2] in names | {"DIRECT", "PROXY", "REJECT"}
                       for r in cfg["rules"]), str(cfg["rules"]))
        self.check("the panel uses the same name",
                   config_gen.display_names([front, exit_node])["f1"] == "US Los Angeles 01")
        self.check("chained socks5 exit rendered without UDP",
                   next(p for p in cfg["proxies"] if p["type"] == "socks5").get("udp") is False)

    def test_numbered_name_that_is_already_taken(self):
        names = [p["name"] for p in config_gen.build_config([
            {"id": "n1", "type": "hysteria2", "name": "relay", "server": "a.example.com", "port": 443,
             "password": "p"},
            {"id": "n2", "type": "hysteria2", "name": "relay #2", "server": "b.example.com", "port": 443,
             "password": "p"},
            {"id": "n3", "type": "hysteria2", "name": "relay", "server": "c.example.com", "port": 443,
             "password": "p"}], [], support.settings())["proxies"]]
        self.check("numbered names never collide", len(set(names)) == 3, str(names))
