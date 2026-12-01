"""The transports of VLESS, VMess and Trojan nodes: HTTP/2 (h2), TCP with an HTTP header (http)
and xhttp, read from share links and Clash YAML, rendered for mihomo and written back as links."""

import base64
import json

from tests import support
from exitwarden import parser, proxies

UUID = "11111111-2222-3333-4444-555555555555"


def vmess(**fields):
    body = {"v": "2", "ps": "vm", "add": "vm.example.com", "port": "443", "id": UUID, "aid": "0", "scy": "auto",
            "net": "tcp", "type": "none", "host": "", "path": "", "tls": "tls"}
    body.update(fields)
    return "vmess://" + base64.b64encode(json.dumps(body).encode()).decode()


def refusal(link):
    """The message parse_link refuses `link` with, or None when it reads it."""
    try:
        parser.parse_link(link)
    except parser.ParseError as e:
        return str(e)
    return None


def rendered(node):
    return proxies.node_to_proxy(parser.normalize_node(node), support.settings())


def round_trip(node):
    """The node read back from the link it is written as."""
    return parser.parse_link(parser.node_to_link(node))


TRANSPORT_FIELDS = ("type", "network", "ws_path", "ws_host", "xhttp_mode", "grpc_service_name", "uuid", "server",
                    "port", "tls")


def transport_of(node):
    return {key: node.get(key) for key in TRANSPORT_FIELDS if node.get(key) not in (None, "")}


class ShareLinkTest(support.TestCase):

    def test_vless_http2(self):
        """The share link standard calls HTTP/2 `http`; some clients write `h2`. Both are mihomo's h2."""
        for kind in ("http", "h2"):
            node = parser.parse_link(f"vless://{UUID}@v.example.com:443?security=tls&type={kind}"
                                     "&host=a.example.com&path=%2Fh2#v")
            self.check(f"type={kind} is h2 with its path and host",
                       (node.get("network"), node.get("ws_path"), node.get("ws_host"))
                       == ("h2", "/h2", "a.example.com"), node)
        link = parser.node_to_link(node)
        self.check("an h2 node is written as type=http", "type=http&" in link and "headerType" not in link, link)
        self.check("and reads back as the same node", transport_of(round_trip(node)) == transport_of(node), link)

    def test_vless_tcp_with_an_http_header(self):
        node = parser.parse_link(f"vless://{UUID}@v.example.com:80?security=none&type=tcp&headerType=http"
                                 "&host=b.example.com&path=%2Fdl#v")
        self.check("TCP with an HTTP header is mihomo's http",
                   (node.get("network"), node.get("ws_path"), node.get("ws_host")) == ("http", "/dl", "b.example.com"),
                   node)
        link = parser.node_to_link(node)
        self.check("it is written as type=tcp with headerType=http", "type=tcp" in link and "headerType=http" in link,
                   link)
        self.check("and reads back as the same node", transport_of(round_trip(node)) == transport_of(node), link)
        self.check("another header on TCP is refused",
                   "header" in (refusal(f"vless://{UUID}@v.example.com:80?type=tcp&headerType=srtp#v") or ""))

    def test_vless_xhttp(self):
        node = parser.parse_link(f"vless://{UUID}@v.example.com:443?security=tls&type=xhttp&path=%2Fx"
                                 "&host=c.example.com&mode=packet-up#v")
        self.check("xhttp with its path, host and mode",
                   (node.get("network"), node.get("ws_path"), node.get("ws_host"), node.get("xhttp_mode"))
                   == ("xhttp", "/x", "c.example.com", "packet-up"), node)
        link = parser.node_to_link(node)
        self.check("it is written back with its mode", "type=xhttp" in link and "mode=packet-up" in link, link)
        self.check("and reads back as the same node", transport_of(round_trip(node)) == transport_of(node), link)
        grpc = parser.parse_link(f"vless://{UUID}@v.example.com:443?security=tls&type=grpc&serviceName=s&mode=multi#g")
        self.check("the mode of a gRPC link is not taken for an xhttp mode", "xhttp_mode" not in grpc, grpc)

    def test_vmess(self):
        for net, header, network in (("h2", "none", "h2"), ("http", "none", "h2"), ("tcp", "http", "http")):
            node = parser.parse_link(vmess(net=net, type=header, host="d.example.com", path="/vm"))
            self.check(f"net {net} with header {header} is {network}",
                       (node.get("network"), node.get("ws_path"), node.get("ws_host"))
                       == (network, "/vm", "d.example.com"), node)
            written = json.loads(base64.b64decode(parser.node_to_link(node)[len("vmess://"):]))
            expected = {"h2": ("h2", "none"), "http": ("tcp", "http")}[network]
            self.check(f"{network} is written as net {expected[0]} with header {expected[1]}",
                       (written["net"], written["type"], written["host"], written["path"])
                       == (*expected, "d.example.com", "/vm"), written)
            self.check(f"{network} reads back as the same node", transport_of(round_trip(node)) == transport_of(node))
        self.check("VMess has no xhttp in mihomo", "not supported for vmess" in (refusal(vmess(net="xhttp")) or ""))

    def test_transports_a_protocol_does_not_have(self):
        for link in ("trojan://pw@t.example.com:443?type=http#t", "trojan://pw@t.example.com:443?type=xhttp#t",
                     "trojan://pw@t.example.com:443?type=tcp&headerType=http#t",
                     f"vless://{UUID}@v.example.com:443?type=quic#v", f"vless://{UUID}@v.example.com:443?type=kcp#v",
                     f"vless://{UUID}@v.example.com:443?type=splithttp#v", vmess(net="quic")):
            self.check(f"refused: {link[:60]}", refusal(link) is not None, link)
        self.check("the refusal names what the protocol has",
                   refusal("trojan://pw@t.example.com:443?type=http#t")
                   == "The h2 transport is not supported for trojan, only tcp/ws/httpupgrade/grpc are")


class ClashYamlTest(support.TestCase):

    def parse(self, proxy_yaml):
        return parser.parse_clash_yaml("proxies:\n" + proxy_yaml)

    def test_transports(self):
        nodes, errors = self.parse(
            f"  - {{name: a, type: vless, server: v.example.com, port: 443, uuid: {UUID}, tls: true, network: h2,"
            " h2-opts: {host: [a.example.com, b.example.com], path: /h2}}\n"
            f"  - {{name: b, type: vmess, server: v.example.com, port: 80, uuid: {UUID}, alterId: 0, cipher: auto,"
            " network: http, http-opts: {method: GET, path: [/one, /two], headers: {Host: [c.example.com]}}}\n"
            f"  - {{name: c, type: vless, server: v.example.com, port: 443, uuid: {UUID}, tls: true, network: xhttp,"
            " xhttp-opts: {path: /x, host: d.example.com, mode: stream-one}}\n"
            "  - {name: d, type: trojan, server: t.example.com, port: 443, password: pw, network: h2}\n"
            f"  - {{name: e, type: vless, server: v.example.com, port: 443, uuid: {UUID}, network: quic}}\n")
        by_name = {n["name"]: n for n in nodes}
        self.check("h2 keeps its hosts and path",
                   (by_name["a"].get("network"), by_name["a"].get("ws_host"), by_name["a"].get("ws_path"))
                   == ("h2", "a.example.com,b.example.com", "/h2"), by_name.get("a"))
        self.check("http keeps the first path and the Host header",
                   (by_name["b"].get("network"), by_name["b"].get("ws_path"), by_name["b"].get("ws_host"))
                   == ("http", "/one", "c.example.com"), by_name.get("b"))
        self.check("xhttp keeps its path, host and mode",
                   (by_name["c"].get("network"), by_name["c"].get("ws_path"), by_name["c"].get("ws_host"),
                    by_name["c"].get("xhttp_mode")) == ("xhttp", "/x", "d.example.com", "stream-one"), by_name.get("c"))
        self.check("a transport the protocol does not have skips the proxy, with the reason",
                   set(by_name) == {"a", "b", "c"} and len(errors) == 2 and "trojan" in errors[0]
                   and "quic" in errors[1], errors)


class RenderTest(support.TestCase):

    def test_options_for_mihomo(self):
        h2 = rendered({"type": "vless", "name": "a", "server": "v.example.com", "port": 443, "uuid": UUID, "tls": True,
                       "network": "h2", "ws_path": "/h2", "ws_host": "a.example.com, b.example.com"})
        self.check("h2 is rendered with h2-opts, the hosts as a list",
                   h2.get("network") == "h2" and h2.get("h2-opts") == {"path": "/h2",
                                                                        "host": ["a.example.com", "b.example.com"]}, h2)
        http = rendered({"type": "vmess", "name": "b", "server": "v.example.com", "port": 80, "uuid": UUID,
                         "network": "http", "ws_path": "/dl", "ws_host": "c.example.com"})
        self.check("http is rendered with http-opts: method, a path list and the Host header",
                   http.get("network") == "http" and http.get("http-opts") == {
                       "method": "GET", "path": ["/dl"], "headers": {"Host": ["c.example.com"]}}, http)
        bare = rendered({"type": "vless", "name": "c", "server": "v.example.com", "port": 443, "uuid": UUID,
                         "network": "xhttp"})
        self.check("xhttp without a path or host gets the path /",
                   bare.get("network") == "xhttp" and bare.get("xhttp-opts") == {"path": "/"}, bare)
        xhttp = rendered({"type": "vless", "name": "c", "server": "v.example.com", "port": 443, "uuid": UUID,
                          "network": "xhttp", "ws_path": "/x", "ws_host": "d.example.com", "xhttp_mode": "auto"})
        self.check("xhttp is rendered with its path, host and mode",
                   xhttp.get("xhttp-opts") == {"path": "/x", "host": "d.example.com", "mode": "auto"}, xhttp)

    def test_network_the_protocol_does_not_have(self):
        """A transport that a hand-edited state gives a protocol without it is not written: mihomo would take
        it for plain TCP anyway."""
        for node in ({"type": "trojan", "network": "h2"}, {"type": "vmess", "network": "xhttp"},
                     {"type": "vless", "network": "quic"}):
            proxy = rendered(dict(node, name="x", server="x.example.com", port=443, uuid=UUID, password="p"))
            self.check(f"{node['type']} with {node['network']}: no network", "network" not in proxy, proxy)
