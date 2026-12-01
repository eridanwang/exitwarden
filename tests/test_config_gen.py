"""The mihomo config that config_gen builds: what the settings and the transport of a node put
into it."""

from tests import support
from exitwarden import config_gen, parser, values

# One node of each kind that the UDP and multiplexing settings treat differently.
NODES = [
    {"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"},
    {"id": "n2", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"},
    {"id": "n3", "type": "vmess", "name": "m", "server": "3.3.3.3", "port": 443, "uuid": "u"},
    {"id": "n4", "type": "ss", "name": "s", "server": "4.4.4.4", "port": 8388,
     "cipher": "aes-256-gcm", "password": "p"},
]


class SettingsTest(support.TestCase):

    def test_dns_section(self):
        """The DNS section of the config.

        It states `ipv6` itself, sends its own queries through the rules only when asked to, and
        resolves names that leave directly with the resolvers of the node addresses."""
        cfg = config_gen.build_config(
            [{"id": "n1", "type": "hysteria2", "name": "x", "server": "1.1.1.1", "port": 443, "password": "p"}],
            [], support.settings())
        self.check("dns ipv6 explicit follows top", cfg["dns"].get("ipv6") is False)
        self.check("respect-rules omitted by default", "respect-rules" not in cfg["dns"])
        self.check("respect-rules emitted when on",
                   config_gen.build_config([], [], support.settings(dns_respect_rules=True))
                   ["dns"].get("respect-rules") is True)
        cfg = config_gen.build_config([support.node()], [], support.settings())
        self.check("names leaving DIRECT use the node-address resolvers",
                   cfg["dns"].get("direct-nameserver") == cfg["dns"]["proxy-server-nameserver"])

    def test_connection_settings(self):
        """Concurrent dialling, TCP keep-alive and the latency test of the AUTO group."""
        cfg = config_gen.build_config(NODES, [], support.settings())
        self.check("tcp-concurrent emitted", cfg.get("tcp-concurrent") is True)
        self.check("keep-alive-interval emitted", cfg.get("keep-alive-interval") == 30)
        self.check("keep-alive-idle emitted", cfg.get("keep-alive-idle") == 600)
        auto = config_gen.build_config(NODES, [], support.settings(auto_interval=120, auto_tolerance=10))
        group = [g for g in auto["proxy-groups"] if g["name"] == "AUTO"][0]
        self.check("AUTO interval configurable", group["interval"] == 120)
        self.check("AUTO tolerance configurable", group["tolerance"] == 10)

    def test_multiplexing(self):
        cfg = config_gen.build_config(NODES, [], support.settings())
        self.check("mux absent by default", all("mux" not in p for p in cfg["proxies"]))
        vmess = [p for p in config_gen.build_config(NODES, [], support.settings(mux_enabled=True))["proxies"]
                 if p["type"] == "vmess"][0]
        self.check("mux emitted when on", vmess.get("mux") is True and "mux-opts" in vmess)

    def test_udp_switch_of_a_proxy(self):
        """A stream protocol relays UDP unless the settings force TCP or the node says no.

        hysteria2 is UDP itself and has no such switch."""
        by_type = {p["type"]: p for p in config_gen.build_config(NODES, [], support.settings())["proxies"]}
        self.check("vless udp default true", by_type["vless"].get("udp") is True)
        self.check("hysteria2 has no udp field", "udp" not in by_type["hysteria2"])
        forced = {p["type"]: p for p in config_gen.build_config(
            NODES, [], support.settings(disable_proxy_udp=True))["proxies"]}
        self.check("force-tcp disables vless udp", forced["vless"].get("udp") is False)
        self.check("force-tcp disables ss udp", forced["ss"].get("udp") is False)
        self.check("force-tcp leaves hy2 untouched", "udp" not in forced["hysteria2"])
        cfg = config_gen.build_config(
            [{"id": "x", "type": "vless", "name": "x", "server": "9.9.9.9", "port": 443, "uuid": "u",
              "udp": False}], [], support.settings())
        self.check("node-level udp:false respected", cfg["proxies"][0].get("udp") is False)

    def test_cloudflare_tunnel_coexistence(self):
        cfg = config_gen.build_config([support.node()], [], support.settings())
        self.check("no cloudflared entries by default",
                   "hosts" not in cfg and not any("198.41." in r for r in cfg["rules"]))
        cfg = config_gen.build_config([support.node()], [], support.settings(cloudflared_coexist=True))
        self.check("cloudflared coexistence adds hosts and direct ranges",
                   "region1.v2.argotunnel.com" in cfg.get("hosts", {})
                   and "IP-CIDR,198.41.192.0/24,DIRECT,no-resolve" in cfg["rules"])

    def test_access_from_the_lan(self):
        cfg = config_gen.build_config([support.node()], [], support.settings())
        self.check("proxy port closed to the LAN by default",
                   cfg["allow-lan"] is False and "lan-allowed-ips" not in cfg)
        cfg = config_gen.build_config([support.node()], [], support.settings(gateway_mode=True))
        self.check("gateway mode admits private clients only",
                   cfg["allow-lan"] is True and "192.168.0.0/16" in cfg["lan-allowed-ips"]
                   and "0.0.0.0/0" not in cfg["lan-allowed-ips"] and cfg["dns"]["listen"] == "0.0.0.0:1053")

    def test_default_exit(self):
        """The first entry of the PROXY selector is the exit after a start of mihomo."""
        nodes = support.two_nodes()
        self.check("a fixed node is the default exit",
                   config_gen.build_config(nodes, [], support.settings())["proxy-groups"][0]["proxies"][0] == "one")
        self.check("AUTO is the default exit when selected",
                   config_gen.build_config(nodes, [], support.settings(), auto_first=True)
                   ["proxy-groups"][0]["proxies"][0] == "AUTO")

    def test_number_too_large_for_an_int(self):
        self.check("a number too large to be one is replaced by the default",
                   values.safe_int(10 ** 400, 7) == 7)

    def test_header_of_the_config_file(self):
        self.check("the header of the generated config names exitwarden and the panel",
                   config_gen.dump({}).startswith("# Generated by exitwarden. ")
                   and "the panel" in config_gen.dump({}).splitlines()[0])


class TransportTest(support.TestCase):

    def test_httpupgrade(self):
        """HTTPUpgrade is mihomo's ws transport with an upgrade flag.

        mihomo has no network called httpupgrade, neither in the config that is generated nor in
        a Clash subscription that is read."""
        link = "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls"
        upgrade = parser.parse_link(link + "&type=httpupgrade&path=%2Fup&host=h.example.com#hu")
        proxy = config_gen.build_config([dict(upgrade, id="n1")], [], support.settings())["proxies"][0]
        self.check("HTTPUpgrade is rendered as mihomo's ws transport in its upgrade mode",
                   proxy.get("network") == "ws" and proxy["ws-opts"] == {
                       "path": "/up", "headers": {"Host": "h.example.com"}, "v2ray-http-upgrade": True},
                   str(proxy))
        websocket = parser.parse_link(link + "&type=ws&path=%2Fws#ws")
        proxy = config_gen.build_config([dict(websocket, id="n1")], [], support.settings())["proxies"][0]
        self.check("a plain WebSocket node carries no upgrade flag",
                   proxy.get("network") == "ws" and "v2ray-http-upgrade" not in proxy["ws-opts"], str(proxy))
        nodes, errors = parser.parse_clash_yaml(
            "proxies:\n"
            "  - {name: hu, type: vless, server: v.example.com, port: 443,"
            " uuid: 11111111-2222-3333-4444-555555555555,"
            " tls: true, network: ws, ws-opts: {path: /up, v2ray-http-upgrade: true}}\n"
            "  - {name: ws, type: vless, server: v.example.com, port: 443,"
            " uuid: 11111111-2222-3333-4444-555555555555,"
            " tls: true, network: ws, ws-opts: {path: /ws}}\n")
        self.check("a Clash proxy in ws upgrade mode is read as HTTPUpgrade, a plain one as ws",
                   [n.get("network") for n in nodes] == ["httpupgrade", "ws"], f"{nodes} {errors}")
        self.check("and comes out of the generator as it went in",
                   config_gen.build_config([dict(nodes[0], id="n1")], [], support.settings())
                   ["proxies"][0]["ws-opts"].get("v2ray-http-upgrade") is True)
