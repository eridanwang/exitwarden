"""Chained exits in the config: an http or socks5 exit reached through a front node, and the rule
that keeps UDP from leaving directly when an exit cannot carry it."""

from tests import support
from exitwarden import config_gen, proxies

# A front node, two exits that dial through it, an exit whose front does not exist and an exit
# that names no front.
CHAIN = [
    {"id": "n1", "type": "hysteria2", "name": "relay", "server": "r.com", "port": 443, "password": "p"},
    {"id": "n2", "type": "socks5", "name": "home-exit", "server": "10.0.0.9", "port": 1080,
     "username": "u", "password": "pw", "dialer_proxy": "n1"},
    {"id": "n3", "type": "http", "name": "home-http", "server": "10.0.0.10", "port": 8080,
     "tls": True, "dialer_proxy": "n1"},
    {"id": "n4", "type": "socks5", "name": "dangling", "server": "10.0.0.11", "port": 1080,
     "dialer_proxy": "ghost"},
    {"id": "n5", "type": "socks5", "name": "no-front", "server": "10.0.0.12", "port": 1080},
]

# Two front nodes with one name, which the config numbers, and an exit that dials through the
# second.
SAME_NAME = [
    {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
    {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f2"},
]

# A front node with an http and a socks5 exit behind it.
FRONT_AND_EXITS = [
    {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "http", "name": "home-http", "server": "10.0.0.10", "port": 8080, "dialer_proxy": "f1"},
    {"id": "c2", "type": "socks5", "name": "home-socks", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
]


def failing_builder(node, settings):
    """Stands in for the builder of a protocol, for a node that cannot be built."""
    raise RuntimeError("forced")


class ChainedExitTest(support.TestCase):

    def test_exit_is_rendered_with_its_front(self):
        text = config_gen.render(CHAIN, [], support.settings())
        self.check("chain render has proxies", "proxies:" in text)
        self.check("dialer-proxy emitted in text", "dialer-proxy:" in text)
        self.check("socks5 exit password redacted", "pw" not in config_gen.redact_secrets(text))

    @support.needs_pyyaml
    def test_exit_without_a_usable_front_is_left_out(self):
        doc = support.pyyaml.safe_load(config_gen.render(CHAIN, [], support.settings()))
        by_name = {p["name"]: p for p in doc["proxies"]}
        self.check("socks5 exit emitted", by_name.get("home-exit", {}).get("type") == "socks5")
        self.check("http exit emitted", by_name.get("home-http", {}).get("type") == "http")
        self.check("dialer-proxy resolves to front display name",
                   by_name.get("home-exit", {}).get("dialer-proxy") == "relay", str(by_name.get("home-exit")))
        self.check("dangling-front chain node skipped", "dangling" not in by_name, str(list(by_name)))
        self.check("missing-front chain node skipped", "no-front" not in by_name, str(list(by_name)))
        self.check("front relay node still present", "relay" in by_name)

    @support.needs_pyyaml
    def test_front_is_named_as_the_panel_names_it(self):
        """dialer-proxy carries the name that display_names gives the panel.

        The panel uses that name with the controller API; with another one it would switch or
        test a node that is not there."""
        names = proxies.display_names(SAME_NAME)
        doc = support.pyyaml.safe_load(config_gen.render(SAME_NAME, [], support.settings()))
        exit_proxy = next(p for p in doc["proxies"] if p["type"] == "socks5")
        self.check("dialer-proxy matches display_names under dedup",
                   exit_proxy.get("dialer-proxy") == names.get("f2") == "relay #2",
                   str((exit_proxy.get("dialer-proxy"), names.get("f2"))))

    def test_numbering_of_equal_names_does_not_depend_on_the_order(self):
        """The numbers of equal names follow the node ids, not the order of the list.

        The panel passes the nodes with the selected one first and gets the names of the config."""
        forward = proxies.display_names(SAME_NAME)
        backward = proxies.display_names(list(reversed(SAME_NAME)))
        self.check("dedup name order-independent (f2)", forward.get("f2") == backward.get("f2") == "relay #2")

    def test_front_that_cannot_be_built(self):
        """A front node that cannot be built takes its exit and the rules for that exit with it.

        mihomo rejects a config that refers to a proxy which is not there."""
        self.patch_dict(proxies._PROXY_BUILDERS, {"hysteria2": failing_builder})
        cfg = config_gen.build_config([
            {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "p"},
            {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
        ], [], support.settings())
        self.check("dangling-front chain dropped", "exit" not in {p["name"] for p in cfg.get("proxies", [])})
        cfg = config_gen.build_config([
            {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.example.com", "port": 443,
             "password": "p"},
            {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
            {"id": "n3", "type": "ss", "name": "plain", "server": "s.example.com", "port": 8388,
             "cipher": "aes-256-gcm", "password": "p"},
        ], [{"value": "a.example.com", "type": "auto", "policy": "NODE", "node": "c1"},
            {"value": "b.example.com", "type": "auto", "policy": "NODE", "node": "n3"}], support.settings())
        self.check("a rule that names a chained exit whose front could not be built is left out",
                   not any("a.example.com" in r for r in cfg["rules"])
                   and "DOMAIN-SUFFIX,b.example.com,plain" in cfg["rules"], str(cfg["rules"]))


class UdpGuardTest(support.TestCase):
    """UDP that no rule takes leaves mihomo directly, with the real address of the host. When an
    exit cannot carry UDP, a NETWORK,udp rule ahead of the fallback gives UDP to a node that can."""

    def test_which_proxy_cannot_carry_udp(self):
        incapable = proxies.proxy_udp_incapable
        self.check("http chain exit incapable", incapable({"type": "http", "dialer-proxy": "f"}))
        self.check("socks5 chain exit incapable (even udp:true)",
                   incapable({"type": "socks5", "dialer-proxy": "f", "udp": True}))
        self.check("hy2 native capable", not incapable({"type": "hysteria2"}))
        self.check("tuic native capable", not incapable({"type": "tuic"}))
        self.check("vless udp=true capable", not incapable({"type": "vless", "udp": True}))
        self.check("vless udp=false incapable", incapable({"type": "vless", "udp": False}))

    def test_chained_exit_sends_udp_to_its_front(self):
        rules = config_gen.build_config(FRONT_AND_EXITS, [], support.settings()).get("rules", [])
        udp = [r for r in rules if r.startswith("NETWORK,udp,")]
        self.check("chained exit emits NETWORK,udp", bool(udp), str(rules))
        self.check("NETWORK,udp targets front node", bool(udp) and udp[0] == "NETWORK,udp,front", str(udp))
        self.check("NETWORK,udp follows MATCH,PROXY, so UDP that the selected exit carries keeps using it",
                   bool(udp) and rules.index(udp[0]) == rules.index("MATCH,PROXY") + 1, str(rules))

    @support.needs_pyyaml
    def test_config_with_the_udp_rule_is_yaml(self):
        self.check("chained+netudp config valid YAML", isinstance(
            support.pyyaml.safe_load(config_gen.render(FRONT_AND_EXITS, [], support.settings())), dict))

    def test_no_udp_rule_when_every_exit_carries_udp(self):
        rules = config_gen.build_config(
            [{"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"}],
            [], support.settings())["rules"]
        self.check("pure hy2 no NETWORK,udp", not any(r.startswith("NETWORK,udp,") for r in rules), str(rules))

    def test_forced_tcp(self):
        """With UDP switched off for the proxies, UDP goes to a hysteria2 node or is rejected."""
        rules = config_gen.build_config(
            [{"id": "n1", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"}],
            [], support.settings(disable_proxy_udp=True))["rules"]
        udp = [r for r in rules if r.startswith("NETWORK,udp,")]
        self.check("disable_proxy_udp + vless emits fallback", bool(udp), str(rules))
        self.check("no capable node -> REJECT", bool(udp) and udp[0] == "NETWORK,udp,REJECT", str(udp))
        rules = config_gen.build_config([
            {"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"},
            {"id": "n2", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"},
        ], [], support.settings(disable_proxy_udp=True))["rules"]
        self.check("disable_proxy_udp + hy2 routes to hy2",
                   [r for r in rules if r.startswith("NETWORK,udp,")] == ["NETWORK,udp,h"], str(rules))

    def test_udp_rule_uses_the_numbered_name_of_the_front(self):
        rules = config_gen.build_config(SAME_NAME, [], support.settings())["rules"]
        self.check("dedup front name in NETWORK,udp",
                   "NETWORK,udp,relay #2" in rules, str([r for r in rules if r.startswith("NETWORK,udp")]))
