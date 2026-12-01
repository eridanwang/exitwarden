"""Share links: reading them, writing them back, and the value types of a node."""

import base64
import json

from tests import support
from exitwarden import parser


def refused(link):
    """Whether parse_link refuses `link`."""
    try:
        parser.parse_link(link)
    except parser.ParseError:
        return True
    return False


class ShareLinkTest(support.TestCase):

    def test_exported_link_reads_back_as_the_same_node(self):
        """A link of each protocol is read, written back and read again.

        Both readings name the same server with the same credentials."""
        vmess = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "m", "add": "v.com", "port": "443", "id": "vmid", "aid": "0",
            "net": "ws", "path": "/wp", "host": "wh", "tls": "tls"}).encode()).decode()
        ss = "ss://" + base64.b64encode(b"aes-256-gcm:sspw").decode() + "@ss.com:8388#s"
        links = [
            "hysteria2://p%3Aa%23ss@1.2.3.4:443/?sni=h.com&obfs=salamander&obfs-password=op&insecure=1#nm",
            "vless://uuid@[2001:db8::1]:8443?security=reality&pbk=PB&sid=SS&type=ws&path=/x&host=h.com#v",
            vmess,
            "trojan://pw@t.com:443?sni=s.com&alpn=h2,http/1.1#tj",
            ss,
            "tuic://id:pp@tu.com:443?congestion_control=bbr&alpn=h3#tu",
        ]
        for link in links:
            n = parser.parse_link(link)
            n2 = parser.parse_link(parser.node_to_link(n))
            same = (n.get("server") == n2.get("server") and n.get("port") == n2.get("port")
                    and n.get("password", "") == n2.get("password", "")
                    and n.get("uuid", "") == n2.get("uuid", ""))
            self.check(f"round-trip {n['type']}", same, f"{n} != {n2}")

    def test_chained_exit_types_have_no_share_link(self):
        """http and socks5 nodes have no share link format: writing one raises.

        An export leaves out a node whose link cannot be written."""
        raised = False
        try:
            parser.node_to_link({"type": "socks5", "name": "x", "server": "s", "port": 1080})
        except parser.ParseError:
            raised = True
        self.check("node_to_link refuses http/socks5", raised)

    def test_shadowsocks_link_with_a_plugin(self):
        """SIP002 puts a "/" between the port and the query, and a plugin's options in the query."""
        n = parser.parse_link(
            "ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2")
        self.check("SIP002 '/' after the port keeps the port",
                   n["port"] == 8888 and n.get("plugin") == "obfs", str(n))
        self.check("SIP002 trailing '/' without a query",
                   parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888/#x")["port"] == 8888)
        vp = parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@h.example.com:8443/?plugin=v2ray-plugin"
                               "%3Btls%3Bhost%3Dh.example.com%3Bpath%3D%2Fws#vp")
        self.check("v2ray-plugin tls flag kept", vp["plugin_opts"].get("tls") is True, str(vp))
        self.check("v2ray-plugin tls flag survives export",
                   parser.parse_link(parser.node_to_link(vp))["plugin_opts"].get("tls") is True)

    def test_hysteria2_link_with_a_port_list(self):
        """Hysteria 2 writes port hopping as a list of ports and ranges in the authority."""
        h = parser.parse_link("hysteria2://letmein@example.com:123,5000-6000/?insecure=1&obfs=salamander"
                              "&obfs-password=gawrgura&pinSHA256=deadbeef&sni=real.example.com#cool-server")
        self.check("hysteria2 port list in the authority",
                   h["port"] == 123 and h["ports"] == "123,5000-6000" and h["server"] == "example.com", str(h))
        self.check("hysteria2 single port unchanged",
                   parser.parse_link("hysteria2://p@example.com:8443/#s")["port"] == 8443)

    def test_vless_link_over_plain_tcp(self):
        """A VLESS link without `type` is plain TCP; TCP with a header other than http is refused."""
        v = parser.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example.com:443"
                              "?security=reality&pbk=PB&sid=ab&headerType=none#v")
        self.check("vless without type is tcp", v.get("network") is None and v["reality_pbk"] == "PB", str(v))
        self.check("vless tcp with an http header is mihomo's http",
                   parser.parse_link("vless://u@v.example.com:443?type=tcp&headerType=http#h").get("network") == "http")
        self.check("vless tcp with another header refused",
                   refused("vless://u@v.example.com:443?type=tcp&headerType=utp#h"))

    def test_name_with_a_lone_surrogate(self):
        """Half of a surrogate pair in a name cannot be written as UTF-8 and is replaced."""
        node = parser.normalize_node(parser.parse_link("vmess://" + base64.b64encode(
            b'{"v":"2","ps":"bad\\ud83d","add":"v.example.com","port":"443","id":"u","net":"tcp"}').decode()))
        self.check("lone surrogate in a name becomes encodable",
                   "\ud83d" not in node["name"] and bool(node["name"].encode("utf-8")), repr(node["name"]))

    def test_shadowsocks_links_of_sip002(self):
        """The examples of SIP002 read as the nodes they describe, and are written back the way the
        spec shows them: base64url without padding for the stream and AEAD ciphers, a percent-encoded
        method:password for the 2022 ciphers, the plugin parameter percent-encoded after a '/'."""
        key = "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI="
        quoted_key = "YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D"
        examples = [
            ("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1",
             {"cipher": "aes-128-gcm", "password": "test", "name": "Example1"}),
            ("ss://cmM0LW1kNTpwYXNzd2Q@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2",
             {"cipher": "rc4-md5", "password": "passwd", "name": "Example2", "plugin": "obfs",
              "plugin_opts": {"mode": "http", "host": ""}}),
            (f"ss://2022-blake3-aes-256-gcm:{quoted_key}@192.168.100.1:8888#Example3",
             {"cipher": "2022-blake3-aes-256-gcm", "password": key, "name": "Example3"}),
        ]
        for link, fields in examples:
            node = parser.parse_link(link)
            got = {k: node.get(k) for k in fields}
            self.check(f"{fields['name']} reads as its node",
                       got == fields and (node["server"], node["port"]) == ("192.168.100.1", 8888), node)
            self.check(f"{fields['name']} is written back as in SIP002", parser.node_to_link(node) == link,
                       parser.node_to_link(node))
        server_side = parser.parse_link(f"ss://2022-blake3-aes-256-gcm:{quoted_key}@192.168.100.1:8888"
                                        "/?plugin=v2ray-plugin%3Bserver#Example3")
        self.check("the fourth example reads as a v2ray-plugin node",
                   server_side["password"] == key and server_side.get("plugin") == "v2ray-plugin", server_side)
        link = parser.node_to_link(server_side)
        self.check("its option `server`, which only a server uses, is not written; the rest reads back the same",
                   link.startswith(f"ss://2022-blake3-aes-256-gcm:{quoted_key}@192.168.100.1:8888/?plugin=v2ray-plugin%3B")
                   and "server" not in link and parser.parse_link(link) == server_side, link)

    def test_shadowsocks_link_encoding(self):
        """The base64url alphabet, plugin options with characters SIP003 escapes, and a '+' in a value."""
        node = {"type": "ss", "name": "s", "server": "s.example.com", "port": 8388, "cipher": "aes-256-gcm",
                "password": "~~~???>>>"}
        link = parser.node_to_link(node)
        userinfo = link[len("ss://"):].split("@", 1)[0]
        self.check("base64url without padding", "+" not in userinfo and "/" not in userinfo and "=" not in userinfo
                   and ("-" in userinfo or "_" in userinfo), link)
        self.check("which reads back", parser.parse_link(link)["password"] == "~~~???>>>")
        tricky = dict(node, plugin="v2ray-plugin", plugin_opts={"mode": "websocket", "host": "h.example.com",
                                                               "path": "/a;b=c\\d+e", "tls": True})
        back = parser.parse_link(parser.node_to_link(tricky))
        self.check("';', '=', '\\' and '+' in a plugin option survive the link",
                   back["plugin_opts"] == tricky["plugin_opts"], back.get("plugin_opts"))
        self.check("an escaped ';' in a link's option is part of the value",
                   parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@h.example.com:1/?plugin=obfs-local%3Bobfs%3Dhttp"
                                     "%3Bobfs-host%3Da%5C%3Bb#x")["plugin_opts"]["host"] == "a;b")

    def test_udp_switch_given_as_text(self):
        """A form or a JSON document may deliver the UDP switch as text; it becomes a boolean."""
        self.check("normalize coerces udp string false",
                   parser.normalize_node({"type": "vless", "udp": "false"}).get("udp") is False)
        self.check("normalize coerces udp string 1",
                   parser.normalize_node({"type": "vless", "udp": "1"}).get("udp") is True)
