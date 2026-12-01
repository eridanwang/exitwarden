"""The rule tester against hand-checked cases: each rule type as mihomo evaluates it (rules/common,
rules/logic and tunnel.match of mihomo v1.19.27), what is not evaluated, the kill switch's gate,
UDP, and the command line and panel that show it."""

import contextlib
import io
import json

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import ruletest
from exitwarden.store import Store

NODE_A = {"name": "node-a", "type": "hysteria2", "server": "a.example", "port": 443}
HOME_EXIT = {"name": "home exit", "type": "socks5", "server": "res.example", "port": 1080, "udp": False,
             "dialer-proxy": "node-a"}
GROUPS = [{"name": "PROXY", "type": "select", "proxies": ["node-a", "AUTO"]},
          {"name": "AUTO", "type": "url-test", "proxies": ["node-a", "home exit"]},
          {"name": "KILL-SWITCH", "type": "select", "proxies": ["REJECT", "PASS"]}]


def config(*rules, hosts=None):
    cfg = {"proxies": [NODE_A, HOME_EXIT], "proxy-groups": GROUPS, "rules": list(rules)}
    if hosts:
        cfg["hosts"] = hosts
    return cfg


BASIC = config("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
               "DOMAIN,exact.example.com,REJECT", "DOMAIN-SUFFIX,example.org,DIRECT", "DOMAIN-KEYWORD,tube,PROXY",
               "DOMAIN-WILDCARD,img?.cdn*.example.net,DIRECT",
               "AND,((DST-PORT,7844),(IP-CIDR,198.41.192.0/24,no-resolve)),DIRECT", "NETWORK,udp,REJECT",
               "DST-PORT,22/2222-2230,DIRECT", "MATCH,PROXY", hosts={"edge.example": "198.41.192.10"})


def first(cfg, value, udp=False, port=443):
    """The line that matches first, or None."""
    found = ruletest.evaluate(cfg, value, udp=udp, port=port)["match"]
    return found and found["line"]


class RuleTypeTest(support.TestCase):

    def test_domain_rules(self):
        for value, line in (("exact.example.com", "DOMAIN,exact.example.com,REJECT"),
                            ("Exact.Example.COM.", "DOMAIN,exact.example.com,REJECT"),
                            ("a.exact.example.com", "MATCH,PROXY"),
                            ("example.org", "DOMAIN-SUFFIX,example.org,DIRECT"),
                            ("deep.sub.example.org", "DOMAIN-SUFFIX,example.org,DIRECT"),
                            ("badexample.org", "MATCH,PROXY"),
                            ("www.youtube.com", "DOMAIN-KEYWORD,tube,PROXY"),
                            ("img1.cdn-eu.example.net", "DOMAIN-WILDCARD,img?.cdn*.example.net,DIRECT"),
                            ("img12.cdn.example.net", "MATCH,PROXY")):
            self.check(f"{value} matches {line}", first(BASIC, value) == line, first(BASIC, value))

    def test_address_rules(self):
        for value, port, line in (("192.168.1.5", 443, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
                                  ("::ffff:192.168.1.5", 443, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
                                  ("fd00::1", 443, "IP-CIDR6,fc00::/7,DIRECT,no-resolve"),
                                  ("[fd00::1]", 443, "IP-CIDR6,fc00::/7,DIRECT,no-resolve"),
                                  ("198.41.192.10", 7844,
                                   "AND,((DST-PORT,7844),(IP-CIDR,198.41.192.0/24,no-resolve)),DIRECT"),
                                  ("198.41.192.10", 443, "MATCH,PROXY"),
                                  ("edge.example", 7844,
                                   "AND,((DST-PORT,7844),(IP-CIDR,198.41.192.0/24,no-resolve)),DIRECT"),
                                  ("other.example", 7844, "MATCH,PROXY")):
            self.check(f"{value} port {port} matches {line}", first(BASIC, value, port=port) == line,
                       first(BASIC, value, port=port))
        self.check("a name whose address the hosts give is matched by its address", first(BASIC, "edge.example",
                                                                                         port=7844).startswith("AND"))

    def test_network_and_ports(self):
        self.check("UDP takes NETWORK,udp", first(BASIC, "x.example.com", udp=True) == "NETWORK,udp,REJECT")
        for port, line in ((22, "DST-PORT,22/2222-2230,DIRECT"), (2225, "DST-PORT,22/2222-2230,DIRECT"),
                           (2230, "DST-PORT,22/2222-2230,DIRECT"), (2231, "MATCH,PROXY")):
            self.check(f"port {port}", first(BASIC, "x.example.com", port=port) == line)
        self.check("a range written backwards counts, as in mihomo", ruletest._ports("100-90", 95))

    def test_logic_rules(self):
        cfg = config("OR,((DOMAIN,a.example),(AND,((DOMAIN-SUFFIX,b.example),(NETWORK,UDP)))),REJECT",
                     "NOT,((DOMAIN-SUFFIX,c.example)),DIRECT", "MATCH,PROXY")
        for value, udp, line in (("a.example", False, cfg["rules"][0]), ("x.b.example", True, cfg["rules"][0]),
                                 ("x.b.example", False, cfg["rules"][1]), ("x.c.example", False, "MATCH,PROXY")):
            self.check(f"{value} over {'UDP' if udp else 'TCP'} matches {line[:20]}",
                       first(cfg, value, udp=udp) == line, first(cfg, value, udp=udp))

    def test_wildcards_as_mihomo_matches_them(self):
        for pattern, name, want in (("*.example.com", "a.b.example.com", True), ("*.example.com", "example.com", False),
                                    ("*", "", True), ("", "", True), ("", "a", False), ("a?c", "abc", True),
                                    ("a?c", "ac", False), ("a*c", "ac", True), ("*b*", "abc", True),
                                    ("a*b", "acbd", False)):
            self.check(f"{pattern!r} on {name!r}", ruletest._wildcard(pattern, name) is want)


class NotEvaluatedTest(support.TestCase):

    def test_geodata_programs_and_lookups(self):
        cfg = config("GEOSITE,cn,DIRECT", "IP-CIDR,1.2.3.0/24,PROXY,no-resolve", "GEOIP,CN,DIRECT",
                     "IP-CIDR,5.6.7.0/24,REJECT,no-resolve", "PROCESS-NAME,curl,DIRECT", "MATCH,PROXY")
        result = ruletest.evaluate(cfg, "site.example")
        self.check("each step", [(s["result"], s["note"][:30]) for s in result["steps"]] == [
            ("not evaluated", "needs geodata, not evaluated"), ("no match", ""),
            ("not evaluated", "needs geodata, not evaluated"),
            ("not evaluated", "mihomo has looked the name up "), ("not evaluated", "depends on the program that co"),
            ("match", "")], result["steps"])
        self.check("the summary says that an earlier rule may match first",
                   result["summary"] == "MATCH,PROXY matches first: the policy is PROXY, which uses node-a. "
                                        "A rule before it was not evaluated, and it may match first", result["summary"])
        result = ruletest.evaluate(cfg, "1.2.3.4")
        self.check("an address is matched by IP-CIDR at once",
                   result["match"]["line"] == "IP-CIDR,1.2.3.0/24,PROXY,no-resolve"
                   and [s["result"] for s in result["steps"]] == ["not evaluated", "match"], result)
        result = ruletest.evaluate(config("IP-CIDR,9.9.9.0/24,REJECT", "MATCH,DIRECT"), "site.example")
        self.check("an IP rule without no-resolve makes mihomo look the name up",
                   result["steps"][0]["result"] == "not evaluated" and "looks the name up" in result["steps"][0]["note"])


class PolicyTest(support.TestCase):

    def test_gate_udp_and_targets(self):
        cfg = config("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", "MATCH,KILL-SWITCH",
                     "DOMAIN-SUFFIX,chained.example,home exit", "DOMAIN,ghost.example,GHOST", "NETWORK,udp,node-a",
                     "MATCH,PROXY")
        tcp = ruletest.evaluate(cfg, "x.chained.example")
        self.check("the kill switch's gate is passed while it is open",
                   tcp["steps"][1]["result"] == "passed" and "gate" in tcp["steps"][1]["note"], tcp["steps"])
        self.check("TCP to a chained exit takes it",
                   tcp["match"] == {"line": "DOMAIN-SUFFIX,chained.example,home exit", "policy": "home exit",
                                    "exit": ""}, tcp["match"])
        udp = ruletest.evaluate(cfg, "x.chained.example", udp=True)
        self.check("UDP passes over the exit that cannot carry it",
                   udp["steps"][2]["result"] == "passed" and "cannot carry UDP" in udp["steps"][2]["note"]
                   and udp["match"]["line"] == "NETWORK,udp,node-a", udp)
        ghost = ruletest.evaluate(cfg, "ghost.example")
        self.check("a target the config does not have is passed over",
                   ghost["steps"][3]["result"] == "passed" and ghost["match"]["line"] == "MATCH,PROXY", ghost)
        auto = ruletest.evaluate(config("MATCH,AUTO"), "x.example", udp=True)
        self.check("UDP to a group whose nodes differ matches, with a note",
                   auto["match"]["line"] == "MATCH,AUTO" and "depends on the node" in auto["steps"][0]["note"], auto)
        none = ruletest.evaluate(config("DOMAIN,a.example,DIRECT"), "b.example")
        self.check("without a match the connection goes DIRECT",
                   none["match"] is None and none["summary"] == "No rule matches, so mihomo sends the connection DIRECT")

    def test_values(self):
        for value in ("", "  ", "not a name!", "http://a.example/", "*.example.com", "a..example"):
            try:
                ruletest.target(value)
                refused = False
            except ValueError:
                refused = True
            self.check(f"{value!r} is refused", refused)
        self.check("names are lowercased without the final dot", ruletest.target("A.Example.") == ("a.example", None))
        self.check("an address keeps no zone, as in mihomo",
                   str(ruletest.target("fe80::1%eth0")[1]) == "fe80::1" and ruletest.target("fe80::1%eth0")[0] == "")


class RenderedConfigTest(PanelTest):

    def test_state_command_line_and_panel(self):
        st = Store()
        st.add_node(support.node(name="tokyo"))
        st.save()
        result = ruletest.test(Store(), "baidu.cn")
        self.check("the default rules send .cn direct", result["match"]["line"] == "DOMAIN-SUFFIX,cn,DIRECT", result)
        result = ruletest.test(Store(), "github.com")
        self.check("and the rest through the selected node",
                   result["match"] == {"line": "MATCH,PROXY", "policy": "PROXY", "exit": "tokyo"}, result)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = cli.build_parser().parse_args(["rule-test", "baidu.cn", "--udp", "--port", "53"])
            args.func(args)
        self.check("the command line lists the rules up to the match",
                   out.getvalue().startswith("Rules for baidu.cn, UDP port 53:\n  no    IP-CIDR,192.168.0.0/16,DIRECT")
                   and "  MATCH DOMAIN-SUFFIX,cn,DIRECT\n" in out.getvalue()
                   and out.getvalue().endswith("DOMAIN-SUFFIX,cn,DIRECT matches first: the policy is DIRECT\n"),
                   out.getvalue())
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "POST", "/api/rule-test", auth, body={"value": "10.1.2.3", "port": 22})
        answer = json.loads(body)
        self.check("the panel gets the steps and the match",
                   status == 200 and answer["kind"] == "ip" and answer["port"] == 22
                   and answer["match"]["line"] == "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", body)
