"""Requests the tool makes itself (net and notify): the addresses a host name is pinned to, the
webhook, and the fetch of a subscription."""

import json
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler
from unittest import mock

from tests import support
from exitwarden import controller, net, notify


def unresolved(host, settings):
    """Whether resolve_public refuses `host`."""
    try:
        net.resolve_public(host, settings)
    except ValueError:
        return True
    return False


class ResolveTest(support.TestCase):

    def test_host_name_behind_fake_ip(self):
        """A placeholder address from mihomo's fake-ip resolver is replaced by the real records.

        Where mihomo is the system's resolver, a lookup gives a placeholder. The real records are
        asked from mihomo's controller, and they are what is checked and pinned."""
        placeholder = {"sub.example.net": "198.18.0.77", "lan.example.net": "198.18.0.78"}
        real = {"sub.example.net": "93.184.216.34", "lan.example.net": "192.168.1.9"}
        getaddrinfo = socket.getaddrinfo

        def system_resolver(host, *args, **kwargs):
            if host in placeholder:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (placeholder[host], 0))]
            return getaddrinfo(host, *args, **kwargs)

        def dns_query(method, path, settings, body=None, timeout=10):
            name = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["name"][0]
            return {"Status": 0, "Answer": [
                {"name": name + ".", "type": 5, "TTL": 1, "data": "alias.example.net."},
                {"name": name + ".", "type": 1, "TTL": 1, "data": real[name]}]}

        settings = support.settings()
        self.patch(socket, "getaddrinfo", system_resolver)
        with mock.patch.object(controller, "request", dns_query):
            self.check("a fake-ip answer is replaced by the real address",
                       net.resolve_public("sub.example.net", settings) == ["93.184.216.34"])
            self.check("a real address on the LAN is still refused", unresolved("lan.example.net", settings))
        self.check("no address without the controller", unresolved("sub.example.net", settings))
        self.check("the fake-ip range of the settings is honoured",
                   net._is_fake_ip("28.0.0.9", dict(settings, fake_ip_range="28.0.0.1/8"))
                   and not net._is_fake_ip("28.0.0.9", settings) and net._is_fake_ip("198.18.0.77", {}))


class RequestTest(support.TestCase):

    def capture_server(self):
        """Start an HTTP server on a free loopback port that answers every request with "ok".
        Returns (its port, the requests it has received as (method, path, Host header, body))."""
        seen = []

        class Capture(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, self.headers.get("Host"), self.rfile.read(length)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = do_POST = answer

        return self.serve_http(Capture), seen

    def test_webhook_and_subscription_reach_the_named_server(self):
        port, seen = self.capture_server()
        # The made-up host name of the URLs resolves to the capture server.
        self.patch(net, "resolve_public", lambda host, settings=None: ["127.0.0.1"])
        notify.notify({"webhook_url": "http://hooks.example.test:%d/send?key=K&x=1" % port}, "t", "m")
        self.check("the webhook keeps its query string",
                   bool(seen) and seen[-1][:2] == ("POST", "/send?key=K&x=1"), str(seen[-1:]))
        self.check("the Host header carries a non-default port",
                   bool(seen) and seen[-1][2] == "hooks.example.test:%d" % port, str(seen[-1:]))
        self.check("the alert is posted as JSON, with the event general unless another is named",
                   bool(seen) and json.loads(seen[-1][3]) == {"title": "t", "message": "m", "event": "general"},
                   str(seen[-1:]))
        notify.notify({"webhook_url": "http://hooks.example.test:%d/send" % port}, "t", "m", event="subscription")
        self.check("the event named by the caller is posted",
                   json.loads(seen[-1][3]).get("event") == "subscription", str(seen[-1:]))
        self.check("a subscription is fetched through the pinned connection",
                   net.fetch_text("http://hooks.example.test:%d/sub?token=T" % port) == "ok"
                   and seen[-1][1] == "/sub?token=T")

    def test_host_header(self):
        self.check("the Host header omits a default port and brackets IPv6",
                   net.host_header("a.example", 443, "https") == "a.example"
                   and net.host_header("::1", 8080, "http") == "[::1]:8080")

    def test_alert_that_cannot_be_sent(self):
        """An alert that has no webhook to go to, or a refused one, raises nothing.

        A webhook on a local address and one that is not http(s) are refused."""
        notify.notify({}, "t", "m")
        notify.notify({"webhook_url": "http://127.0.0.1:9/x"}, "t", "m")
        notify.notify({"webhook_url": "ftp://x"}, "t", "m")
        self.check("notify never raises", True)
