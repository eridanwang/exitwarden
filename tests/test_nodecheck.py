"""The checks of a node that the panel adds or edits (nodecheck), per protocol, and the links that
the panel reads: a node that fails them is listed with the reason and not added."""

import json

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import nodecheck, parser
from exitwarden.store import Store

UUID = "11111111-2222-3333-4444-555555555555"
KEY16 = "AAECAwQFBgcICQoLDA0ODw=="
KEY32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
PUBLIC_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"       # 32 bytes, base64url without padding

VALID = {
    "hysteria2": {"type": "hysteria2", "name": "h", "server": "h.example.com", "port": 443, "password": "p",
                  "obfs": "salamander", "obfs_password": "o", "ports": "20000-30000,443", "up": "50 Mbps",
                  "fingerprint": "AB" * 32},
    "vless": {"type": "vless", "name": "v", "server": "2001:db8::1", "port": 443, "uuid": UUID, "tls": True,
              "flow": "xtls-rprx-vision", "reality_pbk": PUBLIC_KEY, "reality_sid": "0123abcd", "alpn": ["h2"]},
    "vless xhttp": {"type": "vless", "name": "x", "server": "x.example.com", "port": 443, "uuid": "my-id",
                    "network": "xhttp", "ws_path": "/x", "ws_host": "a.example.com", "xhttp_mode": "stream-one"},
    "vmess": {"type": "vmess", "name": "m", "server": "m.example.com", "port": 443, "uuid": UUID, "alter_id": 0,
              "cipher": "AUTO", "network": "h2", "ws_path": "/h2", "ws_host": "a.example.com,b.example.com"},
    "trojan": {"type": "trojan", "name": "t", "server": "t.example.com", "port": 443, "password": "p",
               "network": "grpc", "grpc_service_name": "svc"},
    "ss": {"type": "ss", "name": "s", "server": "_ss.example.com", "port": 8388, "cipher": "chacha20-ietf-poly1305",
           "password": "p"},
    "ss 2022": {"type": "ss", "name": "s", "server": "s.example.com", "port": 8388,
                "cipher": "2022-blake3-aes-128-gcm", "password": KEY16 + ":" + KEY16},
    "tuic": {"type": "tuic", "name": "u", "server": "u.example.com", "port": 443, "uuid": UUID, "password": "p",
             "congestion": "new_reno", "udp_relay_mode": "quic"},
    "socks5": {"type": "socks5", "name": "e", "server": "198.51.100.7", "port": 1080, "dialer_proxy": "n1"},
}
FRONT = {"id": "n1", "type": "hysteria2", "name": "front", "server": "f.example.com", "port": 443, "password": "p"}


def refusal(node, nodes=(FRONT,), own_id=None):
    """The message nodecheck.check refuses `node` with, or None when it passes."""
    try:
        nodecheck.check(node, list(nodes), own_id)
    except ValueError as e:
        return str(e)
    return None


class NodeCheckTest(support.TestCase):

    def test_valid_nodes_pass(self):
        for label, node in VALID.items():
            self.check(f"{label} passes", refusal(node) is None, refusal(node))

    def assert_refused(self, label, base, change, word):
        message = refusal(dict(VALID[base], **change))
        self.check(f"{base}: {label}", message is not None and word in message, message)

    def test_hysteria2(self):
        for label, change, word in (
                ("no password", {"password": ""}, "password is missing"),
                ("obfuscation without its password", {"obfs_password": ""}, "obfs_password is missing"),
                ("an obfuscation mihomo does not have", {"obfs": "rot13"}, "salamander"),
                ("a port of 0 in the hopping list", {"ports": "0-5"}, "ports must be"),
                ("a port over 65535 in the hopping list", {"ports": "443,70000"}, "ports must be"),
                ("a hopping list that is none", {"ports": "a-b"}, "ports must be"),
                ("a bandwidth that is none", {"up": "fast"}, "up must be a bandwidth"),
                ("a certificate fingerprint that is not 64 hex digits", {"fingerprint": "abc"}, "64 hex digits"),
                ("a server with a space", {"server": "h example.com"}, "not a host name"),
                ("a server in brackets", {"server": "[2001:db8::1]"}, "not a host name"),
                ("a network, which hysteria2 has none of", {"network": "ws"}, "no transport")):
            self.assert_refused(label, "hysteria2", change, word)

    def test_vless(self):
        for label, change, word in (
                ("no uuid", {"uuid": ""}, "uuid is missing"),
                ("a uuid with a space", {"uuid": "my id"}, "spaces"),
                ("a flow mihomo refuses", {"flow": "xtls-rprx-origin"}, "flow must be"),
                ("a REALITY key with padding", {"reality_pbk": PUBLIC_KEY + "="}, "reality_pbk"),
                ("a REALITY key of the wrong size", {"reality_pbk": PUBLIC_KEY[:-4]}, "reality_pbk"),
                ("a short ID of an odd length", {"reality_sid": "abc"}, "reality_sid"),
                ("a short ID over 16 digits", {"reality_sid": "0123456789abcdef01"}, "reality_sid"),
                ("a transport mihomo takes for plain TCP", {"network": "quic"}, "network must be one of"),
                ("a path without its slash", {"network": "ws", "ws_path": "ray"}, "ws_path must start with /")):
            self.assert_refused(label, "vless", change, word)
        self.check("a flow for UDP over port 443 passes",
                   refusal(dict(VALID["vless"], flow="xtls-rprx-vision-udp443")) is None)
        self.assert_refused("an xhttp mode mihomo does not have", "vless xhttp", {"xhttp_mode": "fast"},
                            "xhttp_mode must be")

    def test_vmess_trojan_ss_tuic(self):
        for base, label, change, word in (
                ("vmess", "a cipher mihomo does not have", {"cipher": "aes-256-cfb"}, "cipher must be"),
                ("vmess", "an alterId over 65535", {"alter_id": 70000}, "alter_id"),
                ("vmess", "xhttp, which VMess does not have", {"network": "xhttp"}, "network must be one of"),
                ("trojan", "no password", {"password": ""}, "password is missing"),
                ("trojan", "h2, which Trojan does not have", {"network": "h2"}, "network must be one of"),
                ("ss", "a cipher mihomo does not have", {"cipher": "rc4"}, "not a Shadowsocks cipher"),
                ("ss", "no password", {"password": ""}, "password is missing"),
                ("ss 2022", "a key of the wrong size", {"password": KEY32}, "keys of 16 bytes"),
                ("ss 2022", "a key without its padding", {"password": KEY16.rstrip("=")}, "keys of 16 bytes"),
                ("tuic", "a uuid that is no UUID", {"uuid": "abc"}, "uuid must be a UUID"),
                ("tuic", "no password", {"password": ""}, "password is missing"),
                ("tuic", "a congestion control mihomo does not have", {"congestion": "vegas"}, "congestion"),
                ("tuic", "a UDP relay mode mihomo does not have", {"udp_relay_mode": "both"}, "udp_relay_mode")):
            self.assert_refused(label, base, change, word)

    def test_chained_exit(self):
        chained = dict(FRONT, id="n2", type="socks5", dialer_proxy="n1")
        self.check("an exit without a front node is refused",
                   "front node" in (refusal(dict(VALID["socks5"], dialer_proxy="")) or ""))
        self.check("a front node that does not exist is refused",
                   "does not exist" in (refusal(dict(VALID["socks5"], dialer_proxy="n9")) or ""))
        self.check("a chained exit as the front node is refused",
                   "chained exit itself" in (refusal(dict(VALID["socks5"], dialer_proxy="n2"), (FRONT, chained)) or ""))
        self.check("a node as its own front is refused",
                   "its own front" in (refusal(dict(FRONT, dialer_proxy="n1"), (FRONT,), "n1") or ""))
        other = dict(FRONT, id="n3", name="other")
        self.check("the front of an exit cannot become chained itself, which would make a chain of two",
                   "front node of" in (refusal(dict(FRONT, dialer_proxy="n3"), (FRONT, chained, other), "n1") or ""))
        self.check("any node may be reached through a front node that is not chained",
                   refusal(dict(VALID["vless"], dialer_proxy="n1")) is None)

    def test_field_types(self):
        for fields, word in (({"port": "443"}, "port must be a whole number"), ({"port": True}, "whole number"),
                             ({"tls": 1}, "true or false"), ({"alpn": "h2"}, "alpn must be a list"),
                             ({"alpn": [2]}, "list of strings"), ({"plugin_opts": {"mode": ["x"]}}, "plugin_opts"),
                             ({"colour": "red"}, "Unknown node field")):
            try:
                nodecheck.typed(fields)
                message = None
            except ValueError as e:
                message = str(e)
            self.check(f"{fields} is refused", message is not None and word in message, message)
        self.check("id and sub are left to the store", nodecheck.typed({"id": "x", "sub": "s1", "name": "a"})
                   == {"name": "a"})

    def test_edit(self):
        stored = dict(VALID["vless"], id="n5")
        self.check("an edit is checked by the node it makes",
                   nodecheck.edit(stored, {"name": "renamed"}, [stored]) == {"name": "renamed"})
        try:
            nodecheck.edit(stored, {"network": "kcp"}, [stored])
            message = None
        except ValueError as e:
            message = str(e)
        self.check("an edit that breaks the node is refused", message and "network" in message, message)


class LinksTest(PanelTest):

    def test_links_that_fail_the_checks_are_listed(self):
        port, path, status, auth = self.serve_two_nodes()
        links = "\n".join(("tuic://not-a-uuid:pw@t.example.com:443#bad tuic",
                           "ss://cmM0OnB3@s.example.com:8388#rc4",
                           f"vless://{UUID}@v.example.com:443?security=tls&type=xhttp&path=%2Fx#good"))
        status, body = request(port, "POST", "/api/parse", auth, body={"text": links})
        answer = json.loads(body)
        self.check("the preview shows the node that passes and why the others do not",
                   [n["name"] for n in answer["nodes"]] == ["good"] and len(answer["errors"]) == 2
                   and "uuid must be a UUID" in answer["errors"][0] and "rc4" in answer["errors"][1], body)
        status, body = request(port, "POST", "/api/nodes", auth, body={"text": links})
        answer = json.loads(body)
        self.check("adding adds that node alone, and says why the others were skipped",
                   status == 200 and [n["name"] for n in answer["added"]] == ["good"] and len(answer["errors"]) == 2
                   and [n["name"] for n in Store(path).data["nodes"]][-1] == "good", body)

    def test_every_link_of_the_lab_passes(self):
        """The share links the network lab adds to its nodes, of every protocol and transport."""
        import base64
        vmess = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "vm", "add": "11.0.1.11", "port": "10002", "id": UUID, "aid": "0", "net": "ws",
            "path": "/vm", "host": "", "tls": ""}).encode()).decode()
        links = [vmess, f"vless://{UUID}@11.0.1.11:10004?security=tls&sni=node.test&allowInsecure=1&type=ws&path=%2Fvl#v",
                 "trojan://lab-secret@11.0.1.11:10005?sni=node.test&allowInsecure=1#t",
                 "hysteria2://lab-secret@11.0.1.11:10007/?sni=node.test&insecure=1#h",
                 f"tuic://{UUID}:lab-secret@11.0.1.11:10008?congestion_control=bbr&alpn=h3&sni=node.test#u",
                 "ss://YWVzLTI1Ni1nY206bGFiLXNlY3JldA@11.0.1.10:8388#s"]
        for link in links:
            node = parser.normalize_node(parser.parse_link(link))
            self.check(f"{node['type']} passes", refusal(node) is None, refusal(node))
