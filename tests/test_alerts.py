"""Alerts that a failed subscription update raises, from the panel and from the command line, and
the event they name. The watchdog's report of an outage is in test_guard."""

import contextlib
import io

from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import deploy, notify, subscription


def fetch_nothing(url, usage=None):
    """A subscription fetch that gets no node."""
    return [], ["Fetch failed: no route to the host"]


class SubscriptionAlertTest(PanelTest):

    def setUp(self):
        super().setUp()
        self.alerts = []
        self.patch(subscription, "fetch_nodes", fetch_nothing)
        self.patch(deploy, "install_sub_timer", lambda hours=12, log=print: None)
        self.patch(notify, "notify", lambda settings, title, msg, event="general": self.alerts.append((event, msg)))

    def test_panel(self):
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "POST", "/api/subs", auth, body={"url": "https://sub.example.net/a", "name": "a"})
        self.check("a new subscription that gets no node raises a subscription alert",
                   status == 200 and self.alerts == [("subscription", "a: Fetch failed: no route to the host")],
                   f"{body} {self.alerts}")
        del self.alerts[:]
        status, body = request(port, "POST", "/api/subs/update", auth, body={"id": "all"})
        self.check("so does an update of it that gets no node",
                   status == 200 and [event for event, _ in self.alerts] == ["subscription"], f"{body} {self.alerts}")

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = cli.build_parser().parse_args(list(argv))
            args.func(args)
        return out.getvalue()

    def test_command_line(self):
        self.run_cli("sub", "add", "https://sub.example.net/b", "--name", "b")
        self.check("a subscription added on the command line that gets no node raises a subscription alert",
                   self.alerts == [("subscription", "b: Fetch failed: no route to the host")], str(self.alerts))
        del self.alerts[:]
        self.run_cli("sub", "update", "all")
        self.check("so does an update of it", [event for event, _ in self.alerts] == ["subscription"], str(self.alerts))
