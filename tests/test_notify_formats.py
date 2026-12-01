"""Alerts to the webhook in each format: the exact request each service's API expects, the answers
that say a message was refused, the events webhook_events chooses, the refusal of a webhook in the
local network for every format, and the panel's test message."""

import json
from http.server import BaseHTTPRequestHandler

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import net, notify, settings
from exitwarden.store import Store


class WebhookTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.seen = []                       # (method, path, headers, body) of each request
        self.answers = {}                    # path -> (status, body) to answer with; else 200 "ok"
        seen, answers = self.seen, self.answers

        class Capture(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, dict(self.headers), self.rfile.read(length)))
                status, body = answers.get(self.path, (200, "ok"))
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.port = self.serve_http(Capture)
        self.base = f"http://hooks.example.test:{self.port}"

    def public_names(self):
        """Made-up host names resolve to the capture server, as a public host would."""
        self.patch(net, "resolve_public", lambda host, settings=None: ["127.0.0.1"])

    def sent(self, kind, url_path, chat="", title="Kill switch", message="exit node a answers again",
             event="kill_switch"):
        """Send an alert in the format `kind`; returns (the result of send, the request it made)."""
        before = len(self.seen)
        result = notify.send({"webhook_url": self.base + url_path, "webhook_format": kind,
                              "webhook_chat_id": chat}, title, message, event=event)
        return result, (self.seen[before:] or [None])[-1]

    def test_request_of_each_format(self):
        self.public_names()
        text = "exitwarden: Kill switch\nexit node a answers again"
        cases = [
            ("json", "/send?key=K", "", "/send?key=K",
             {"title": "Kill switch", "message": "exit node a answers again", "event": "kill_switch"}),
            ("slack", "/services/T0/B0/XX", "", "/services/T0/B0/XX", {"text": text}),
            ("discord", "/api/webhooks/1/tok", "", "/api/webhooks/1/tok", {"content": text}),
            ("telegram", "/bot123:ABC", "-1001234567890", "/bot123:ABC/sendMessage",
             {"chat_id": -1001234567890, "text": text}),
            ("telegram", "/bot123:ABC/sendMessage", "@mychannel", "/bot123:ABC/sendMessage",
             {"chat_id": "@mychannel", "text": text}),
            ("feishu", "/open-apis/bot/v2/hook/abc", "", "/open-apis/bot/v2/hook/abc",
             {"msg_type": "text", "content": {"text": text}}),
            ("dingtalk", "/robot/send?access_token=T", "", "/robot/send?access_token=T",
             {"msgtype": "text", "text": {"content": text}}),
            ("bark", "/DeviceKey123", "", "/push",
             {"device_key": "DeviceKey123", "title": "Kill switch", "body": "exit node a answers again",
              "group": "exitwarden"}),
            ("bark", "/bark/DeviceKey123/", "", "/bark/push",
             {"device_key": "DeviceKey123", "title": "Kill switch", "body": "exit node a answers again",
              "group": "exitwarden"}),
        ]
        for kind, url_path, chat, path, body in cases:
            result, seen = self.sent(kind, url_path, chat)
            self.check(f"{kind} {url_path}: a JSON POST to {path}",
                       result == (True, "HTTP 200") and seen is not None and seen[:2] == ("POST", path)
                       and seen[2].get("Content-Type") == "application/json" and json.loads(seen[3]) == body,
                       f"{result} {seen}")
        result, seen = self.sent("ntfy", "/mytopic", title="Kill switch")
        self.check("ntfy: the message as text to the topic, the title and the event in headers",
                   result == (True, "HTTP 200") and seen[:2] == ("POST", "/mytopic")
                   and seen[2].get("Content-Type") == "text/plain; charset=utf-8" and seen[2].get("Title") == "Kill switch"
                   and seen[2].get("Tags") == "kill_switch" and seen[3] == b"exit node a answers again", seen)
        result, seen = self.sent("ntfy", "/mytopic", title="出口节点", message="节点恢复")
        self.check("ntfy: a title that is not ASCII is RFC 2047 encoded, the body is UTF-8",
                   seen[2].get("Title") == "=?UTF-8?B?5Ye65Y+j6IqC54K5?=" and seen[3] == "节点恢复".encode(), seen)
        result, seen = self.sent("discord", "/api/webhooks/1/tok", message="x" * 5000)
        self.check("discord: at most 2000 characters", len(json.loads(seen[3])["content"]) == 2000)
        result, seen = self.sent("telegram", "/bot1:A", message="y" * 5000, chat="42")
        self.check("telegram: at most 4096 characters", len(json.loads(seen[3])["text"]) == 4096)
        self.check("every request names exitwarden as its client", all(
            request[2].get("User-Agent", "").startswith("exitwarden/") for request in self.seen))

    def test_settings_that_cannot_make_a_request(self):
        self.public_names()
        for kind, url_path, word in (("telegram", "/bot1:A", "webhook_chat_id"), ("bark", "/", "device key")):
            result, seen = self.sent(kind, url_path)
            self.check(f"{kind}: refused with the reason, nothing sent", result[0] is False and word in result[1]
                       and seen is None, f"{result} {seen}")

    def test_answers_that_refuse_the_message(self):
        self.public_names()
        for kind, path, answer, word in (
                ("feishu", "/hook", (200, '{"code": 19024, "msg": "Key Words Not Found"}'), "Key Words Not Found"),
                ("dingtalk", "/robot", (200, '{"errcode": 310000, "errmsg": "keywords not in content"}'),
                 "keywords not in content"),
                ("telegram", "/bot1:A/sendMessage", (400, '{"ok": false, "error_code": 400, '
                                                          '"description": "Bad Request: chat not found"}'),
                 "chat not found"),
                ("bark", "/push", (200, '{"code": 400, "message": "failed to get device token"}'), "device token"),
                ("slack", "/hook", (404, "no_team"), "HTTP 404: no_team"),
                ("json", "/hook", (500, ""), "HTTP 500")):
            self.answers[path] = answer
            url_path = {"telegram": "/bot1:A", "bark": "/KEY"}.get(kind, path)
            result, seen = self.sent(kind, url_path, chat="7")
            self.check(f"{kind}: a refusal is reported", result[0] is False and word in result[1], result)

    def test_events_that_are_sent(self):
        self.public_names()
        chosen = {"webhook_url": self.base + "/hook", "webhook_events": ["kill_switch"]}
        notify.notify(chosen, "t", "m", event="subscription")
        self.check("an event webhook_events leaves out is not sent", self.seen == [])
        notify.notify(chosen, "t", "m", event="kill_switch")
        notify.notify(chosen, "t", "m", event="general")
        self.check("one it chooses is sent, and one that is not among the events always",
                   [json.loads(s[3])["event"] for s in self.seen] == ["kill_switch", "general"], self.seen)
        del self.seen[:]
        everything = {"webhook_url": self.base + "/hook"}
        for event in notify.EVENTS:
            notify.notify(everything, "t", "m", event=event)
        self.check("without webhook_events every event is sent", len(self.seen) == len(notify.EVENTS))

    def test_local_network_is_refused_for_every_format(self):
        """The SSRF check: a webhook on a loopback or private address is never posted to."""
        for kind in notify.FORMATS:
            for host in ("127.0.0.1", "192.168.1.1", "[::1]"):
                result = notify.send({"webhook_url": f"http://{host}:{self.port}/KEY", "webhook_format": kind,
                                      "webhook_chat_id": "1"}, "t", "m")
                self.check(f"{kind} to {host} is refused", result[0] is False and "private" in result[1], result)
        self.check("nothing reached the server", self.seen == [], self.seen)

    def test_settings(self):
        self.check("the defaults keep the JSON of before, for every event",
                   settings.default("webhook_format") == "json" and settings.default("webhook_events")
                   == ["subscription", "kill_switch", "exit_ip", "apply"] and settings.default("webhook_chat_id") == "")
        for name, value in (("webhook_format", "fax"), ("webhook_events", ["subscription", "weather"]),
                            ("webhook_events", "apply"), ("webhook_chat_id", "my chat"), ("webhook_chat_id", "@ab")):
            try:
                settings.validate(name, value)
                refused = False
            except ValueError:
                refused = True
            self.check(f"{name} {value!r} is refused", refused)
        self.check("chat ids", settings.validate("webhook_chat_id", -1001234567890) == "-1001234567890"
                   and settings.validate("webhook_chat_id", " @mychannel ") == "@mychannel")


class PanelTestMessageTest(PanelTest):

    def test_message_with_unsaved_settings(self):
        seen = []

        class Capture(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.path, self.rfile.read(length)))
                status = 500 if self.path == "/broken" else 200
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        hook = self.serve_http(Capture)
        self.patch(net, "resolve_public", lambda host, settings=None: ["127.0.0.1"])
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "POST", "/api/notify/test", auth, body={"settings": {
            "webhook_url": f"http://hooks.example.test:{hook}/services/A", "webhook_format": "slack"}})
        self.check("the test message goes out with the settings of the form",
                   status == 200 and json.loads(body)["ok"] is True and seen and seen[-1][0] == "/services/A"
                   and json.loads(seen[-1][1]) == {"text": "exitwarden: Test message\n"
                                                           "This is a test message from the exitwarden panel"}, body)
        self.check("which are not saved by it", Store(path).data["settings"]["webhook_url"] == "")
        status, body = request(port, "POST", "/api/notify/test", auth, body={"settings": {
            "webhook_url": f"http://hooks.example.test:{hook}/broken"}})
        self.check("a message the service does not take is reported with 502",
                   status == 502 and "HTTP 500" in json.loads(body)["error"], body)
