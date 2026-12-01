"""Malformed requests to every endpoint of the panel's API: each is answered with 400 (413 for a body
that is too large) and the reason, never with 500, and changes nothing."""

import json
import socket

from tests import support
from tests.test_webui import PanelTest, request, send
from exitwarden import deploy, webui
from exitwarden.store import Store

WRITES = sorted((method, path) for method, path in webui.ROUTES if method != "GET")


def target(path):
    """A request path for a route: a route that stands for the paths below it gets a node id."""
    return path + "n1" if path.endswith("/") else path


def raw_request(port, method, path, headers, body=b"", close_after=False):
    """Send a request as bytes, as a client that may break the rules does. Returns (status, body)."""
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        head = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        connection.sendall(f"{method} {path} HTTP/1.0\r\n{head}\r\n".encode() + body)
        if close_after:
            connection.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            data += chunk
    status = int(data.split(b" ", 2)[1]) if data.startswith(b"HTTP/") else 0
    return status, data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")


class MalformedTest(PanelTest):

    def setUp(self):
        super().setUp()
        self.port, self.path, status, self.auth = self.serve_two_nodes()
        self.nodes = [n["id"] for n in Store(self.path).data["nodes"]]
        self.patch(deploy, "spawn_uninstall", lambda purge=False, delay=1, log=print: (True, "started"))

    def headers(self, **more):
        return dict({"X-Requested-With": "exitwarden", "Content-Type": "application/json"}, **self.auth, **more)

    def refused(self, name, status, body, word="", code=400):
        try:
            answer = json.loads(body)
        except ValueError:
            answer = {}
        self.check(name, status == code and answer.get("ok") is False and bool(answer.get("error"))
                   and word.lower() in answer["error"].lower(), f"{status} {body}")

    def test_body_that_is_not_a_json_object(self):
        before = json.dumps(Store(self.path).data, sort_keys=True)
        for method, path in WRITES:
            for raw, word in ((b"{", "not valid JSON"), (b"[1, 2]", "JSON object"), (b"5", "JSON object"),
                              (b'"text"', "JSON object"), (b"null", "JSON object"), (b"\xff\xfe", "not valid JSON"),
                              (b"[" * 100000 + b"]" * 100000, "")):
                status, body = send(self.port, method, target(path), self.headers(), raw)
                self.refused(f"{method} {path} with {raw[:12]!r}", status, body, word)
        self.check("nothing was changed", json.dumps(Store(self.path).data, sort_keys=True) == before)

    def test_body_that_cannot_be_read(self):
        for method, path in (("POST", "/api/nodes"), ("PUT", "/api/rules"), ("POST", "/api/login")):
            status, body = raw_request(self.port, method, path, self.headers(**{"Content-Length": "abc"}))
            self.refused(f"{path}: a Content-Length that is not a number", status, body, "Content-Length")
            status, body = raw_request(self.port, method, path, self.headers(**{"Content-Length": "-5"}))
            self.refused(f"{path}: a negative Content-Length", status, body, "negative")
            status, body = raw_request(self.port, method, path, self.headers(**{"Content-Length": "50"}),
                                       b'{"text": ', close_after=True)
            self.refused(f"{path}: a body shorter than its Content-Length", status, body, "ended")
            status, body = raw_request(self.port, method, path, self.headers(**{"Content-Length": str(5 << 20)}))
            self.refused(f"{path}: a body over the size limit", status, body, "4 MB", code=413)

    def test_fields_of_the_wrong_type_or_out_of_range(self):
        first, second = self.nodes
        chained = request(self.port, "POST", "/api/nodes", self.auth, body={"node": {
            "type": "socks5", "name": "exit", "server": "res.example.net", "port": 1080, "dialer_proxy": first}})
        chained_id = json.loads(chained[1])["added"][0]["id"]
        hy2 = {"type": "hysteria2", "name": "h", "server": "h.example.com", "port": 443, "password": "p"}
        cases = [
            ("POST", "/api/login", {"password": 5}, "password must be a string"),
            ("POST", "/api/login", {}, "password is missing"),
            ("POST", "/api/rule-test", {"value": 5}, "value must be a string"),
            ("POST", "/api/rule-test", {}, "value is missing"),
            ("POST", "/api/rule-test", {"value": "a.example", "udp": "yes"}, "udp must be true or false"),
            ("POST", "/api/rule-test", {"value": "a.example", "port": 0}, "port must be a whole number"),
            ("POST", "/api/rule-test", {"value": "a.example", "port": 70000}, "port must be a whole number"),
            ("POST", "/api/rule-test", {"value": "not a name!"}, "neither a domain name nor an IP address"),
            ("POST", "/api/restore", {"state": [1]}, "state must be an object"),
            ("POST", "/api/restore", {}, "state is missing"),
            ("POST", "/api/parse", {"text": 5}, "text must be a string"),
            ("POST", "/api/parse", {}, "text is missing"),
            ("POST", "/api/nodes", {"text": ["hy2://a"]}, "text must be a string"),
            ("POST", "/api/nodes", {"node": [1]}, "node must be an object"),
            ("POST", "/api/nodes", {}, "neither text nor node"),
            ("POST", "/api/nodes", {"node": dict(hy2, port="443")}, "port must be a whole number"),
            ("POST", "/api/nodes", {"node": dict(hy2, port=70000)}, "port must be a whole number from 1 to 65535"),
            ("POST", "/api/nodes", {"node": dict(hy2, name=2024)}, "name must be a string"),
            ("POST", "/api/nodes", {"node": dict(hy2, skip_cert_verify="false")}, "true or false"),
            ("POST", "/api/nodes", {"node": dict(hy2, alpn="h3")}, "alpn must be a list"),
            ("POST", "/api/nodes", {"node": dict(hy2, colour="red")}, "Unknown node field: colour"),
            ("POST", "/api/nodes", {"node": dict(hy2, password="")}, "password is missing"),
            ("POST", "/api/nodes", {"node": {"type": "wireguard", "server": "w.example", "port": 51820}}, "type must"),
            ("POST", "/api/nodes", {"node": dict(hy2, server="")}, "server is missing"),
            ("POST", "/api/nodes", {"node": {"type": "socks5", "server": "s.example", "port": 1080}}, "front node"),
            ("POST", "/api/nodes", {"node": {"type": "socks5", "server": "s.example", "port": 1080,
                                             "dialer_proxy": "ghost"}}, "does not exist"),
            ("POST", "/api/nodes", {"node": {"type": "socks5", "server": "s.example", "port": 1080,
                                             "dialer_proxy": chained_id}}, "chained exit itself"),
            ("POST", "/api/nodes/order", {"order": first}, "order must be a list"),
            ("POST", "/api/nodes/order", {"order": [1, 2]}, "list of node ids"),
            ("POST", "/api/nodes/order", {}, "order is missing"),
            ("PUT", f"/api/nodes/{first}", {"port": "x"}, "port must be a whole number"),
            ("PUT", f"/api/nodes/{first}", {"name": 5}, "name must be a string"),
            ("PUT", f"/api/nodes/{first}", {"password": ""}, "password is missing"),
            ("PUT", f"/api/nodes/{first}", {"obfs": "rot13"}, "obfs must be"),
            ("PUT", f"/api/nodes/{first}", {"tls": "yes"}, "true or false"),
            ("PUT", f"/api/nodes/{first}", {"nonsense": 1}, "Unknown node field"),
            ("PUT", f"/api/nodes/{first}", {"dialer_proxy": first}, "its own front node"),
            ("PUT", f"/api/nodes/{first}", {"dialer_proxy": second}, "front node of exit"),
            ("PUT", f"/api/nodes/{chained_id}", {"dialer_proxy": ""}, "front node"),
            ("POST", "/api/active", {"id": 5}, "id must be a string"),
            ("POST", "/api/active", {}, "id is missing"),
            ("POST", "/api/subs", {"url": 5}, "url must be a string"),
            ("POST", "/api/subs", {}, "url is missing"),
            ("POST", "/api/subs", {"url": "ftp://sub.example"}, "must start with http"),
            ("POST", "/api/subs", {"url": "https://sub.example", "name": 5}, "name must be a string"),
            ("POST", "/api/subs/update", {"id": 5}, "id must be a string"),
            ("PUT", "/api/rules", {"rules": "a.example"}, "rules must be a list"),
            ("PUT", "/api/rules", {}, "rules is missing"),
            ("PUT", "/api/rules", {"rules": [5]}, "rules[0] must be an object"),
            ("PUT", "/api/rules", {"rules": [{"value": 5}]}, "rules[0].value must be a string"),
            ("PUT", "/api/rules", {"rules": [{"value": " "}]}, "rules[0].value is empty"),
            ("PUT", "/api/rules", {"rules": [{"value": "a.example", "type": "regex"}]}, "rules[0].type must be"),
            ("PUT", "/api/rules", {"rules": [{"value": "a.example", "policy": "SOMETIMES"}]}, "policy must be"),
            ("PUT", "/api/rules", {"rules": [{"value": "a.example", "policy": "NODE"}]}, "does not exist"),
            ("PUT", "/api/rules", {"rules": [{"value": "a.example", "policy": "NODE", "node": "ghost"}]},
             "the node ghost does not exist"),
            ("PUT", "/api/rules", {"rules": [{"value": "a.example", "policy": "DIRECT", "node": first}]},
             "only with the policy NODE"),
            ("PUT", "/api/rules", {"rules": [{"value": "1.2.3.4/99", "type": "ip-cidr"}]}, "Not a valid IP"),
            ("PUT", "/api/settings", {"settings": [1]}, "settings must be an object"),
            ("PUT", "/api/settings", {"settings": {"mixed_port": "abc"}}, "mixed_port"),
            ("PUT", "/api/settings", {"sub_interval_hours": "x"}, "sub_interval_hours must be a whole number"),
            ("PUT", "/api/settings", {"sub_interval_hours": 0}, "from 1 to 8760"),
            ("PUT", "/api/webui", {"port": "x"}, "port must be a whole number"),
            ("PUT", "/api/webui", {"port": 70000}, "from 1 to 65535"),
            ("PUT", "/api/webui", {"bind": 5}, "bind must be a string"),
            ("PUT", "/api/webui", {"bind": "the-lan"}, "IP address or localhost"),
            ("PUT", "/api/webui", {"password": 5}, "password must be a string"),
            ("PUT", "/api/webui", {"https": "on"}, "https must be true or false"),
            ("POST", "/api/notify/test", {"settings": [1]}, "settings must be an object"),
            ("POST", "/api/notify/test", {"settings": {"webhook_format": "fax"}}, "webhook_format"),
            ("POST", "/api/notify/test", {"settings": {"mixed_port": 1}}, "Only the webhook settings"),
            ("POST", "/api/notify/test", {}, "No webhook URL is set"),
            ("POST", "/api/service", {"action": 5}, "action must be a string"),
            ("POST", "/api/service", {"action": "explode"}, "action must be one of"),
            ("POST", "/api/selftest", {"probe_ip": "yes"}, "probe_ip must be true or false"),
            ("POST", "/api/uninstall", {"confirm": "yes"}, "confirm must be true or false"),
            ("POST", "/api/uninstall", {"confirm": False}, "explicit confirmation"),
            ("POST", "/api/uninstall", {"confirm": True, "purge": "yes"}, "purge must be true or false"),
        ]
        before = json.dumps(Store(self.path).data, sort_keys=True)
        for method, path, body, word in cases:
            status, text = request(self.port, method, path, self.auth, body=body)
            self.refused(f"{method} {path} {json.dumps(body)[:70]}", status, text, word)
        self.check("nothing was changed by the refused requests",
                   json.dumps(Store(self.path).data, sort_keys=True) == before)
        for query, word in (("n=abc", "n must be a whole number"), ("n=-1", "n must be a whole number"),
                            ("level=LOUD", "level must be one of")):
            status, text = request(self.port, "GET", "/api/syslogs?" + query, self.auth)
            self.refused(f"GET /api/syslogs?{query}", status, text, word)

    def test_no_request_ends_in_500(self):
        """Every field an endpoint reads, given a value of every JSON type."""
        fields = {
            "/api/rule-test": ("value", "udp", "port"), "/api/restore": ("state",), "/api/parse": ("text",),
            "/api/nodes": ("text", "node"), "/api/nodes/order": ("order",), "/api/active": ("id",),
            "/api/subs": ("url", "name"), "/api/subs/update": ("id",), "/api/rules": ("rules",),
            "/api/settings": ("settings", "sub_interval_hours"), "/api/webui": ("port", "bind", "password", "https"),
            "/api/notify/test": ("settings",), "/api/service": ("action",), "/api/selftest": ("probe_ip",),
            "/api/uninstall": ("confirm", "purge"),
        }
        values = (1, -1, 1.5, "", "text", [], ["text"], {}, {"value": 1}, None, True, False)
        seen = set()
        for method, path in WRITES:
            for key in fields.get(path, ()):
                for value in values:
                    status, text = request(self.port, method, target(path), self.auth, body={key: value})
                    seen.add(status)
                    self.check(f"{method} {path} with {key}={value!r} is not a 500", status != 500, text)
        for value in (1, "text", [], {}, None, True):
            status, text = request(self.port, "PUT", f"/api/nodes/{self.nodes[0]}", self.auth,
                                   body={"type": "vless", "uuid": value, "network": value, "alpn": value})
            self.check(f"an edit with fields of {type(value).__name__} is not a 500", status != 500, text)
        self.check("the sweep saw answers other than 400 as well", 200 in seen and 400 in seen, sorted(seen))
