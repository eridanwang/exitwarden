"""Subscriptions: an edit that the user makes to a node of a subscription survives a refresh and
can be dropped, and the traffic and expiry figures of the subscription-userinfo header are read,
kept and shown."""

import contextlib
import io
import json
import time

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import net, notify, store, subscription

OFFERED = [{"type": "hysteria2", "name": "HK-01", "server": "hk1.example.net", "port": 443, "password": "p1"},
           {"type": "hysteria2", "name": "JP-01", "server": "jp1.example.net", "port": 443, "password": "p2"}]

# What the panel's edit dialog sends for a hysteria2 node: every text field, an empty one included,
# and the switches.
DIALOG_FIELDS = ("name", "server", "port", "password", "sni", "ports", "obfs", "obfs_password", "up", "down",
                 "alpn", "fingerprint", "pin_sha256")


def dialog(node, **changes):
    """The body the edit dialog sends for `node`, with `changes` typed in."""
    body = {key: node.get(key, [] if key == "alpn" else "") for key in DIALOG_FIELDS}
    body.update(skip_cert_verify=bool(node.get("skip_cert_verify")), fast_open=bool(node.get("fast_open")))
    body.update(changes)
    return body


def subscribed():
    """A state with a subscription that offers OFFERED; returns (store, subscription id)."""
    st = store.Store(support.tmp_path())
    sid = st.add_subscription("airport", "https://sub.example.net/x")["id"]
    st.set_subscription_nodes(sid, [dict(n) for n in OFFERED])
    return st, sid


def node_named(st, name):
    return next(n for n in st.data["nodes"] if n["name"] == name)


class LocalEditTest(support.TestCase):

    def test_edit_survives_a_refresh(self):
        st, sid = subscribed()
        hk = node_named(st, "HK-01")
        st.update_node(hk["id"], dialog(hk, name="My HK", skip_cert_verify=True))
        self.check("an edit of a subscription's node is recorded with the subscription's values",
                   hk["local_edits"] == {"name": "HK-01", "skip_cert_verify": None}, str(hk))
        st.set_subscription_nodes(sid, [dict(n) for n in OFFERED])
        refreshed = st.get_node(hk["id"])
        self.check("after a refresh the node has the same id and the user's values",
                   refreshed and refreshed["name"] == "My HK" and refreshed["skip_cert_verify"] is True, str(refreshed))
        moved = [dict(OFFERED[0], port=8443, password="p1-new"), dict(OFFERED[1])]
        st.set_subscription_nodes(sid, moved)
        refreshed = st.get_node(hk["id"])
        self.check("a refresh that changes other fields takes them, and keeps the edited ones",
                   refreshed["port"] == 8443 and refreshed["password"] == "p1-new" and refreshed["name"] == "My HK"
                   and refreshed["local_edits"] == {"name": "HK-01", "skip_cert_verify": None}, str(refreshed))
        renamed = [dict(moved[0], name="HK-01 [x2]"), dict(OFFERED[1])]
        st.set_subscription_nodes(sid, renamed)
        refreshed = st.get_node(hk["id"])
        self.check("when the subscription renames the node, the record takes that name and the user's stays",
                   refreshed["name"] == "My HK" and refreshed["local_edits"]["name"] == "HK-01 [x2]", str(refreshed))

    def test_dialog_that_changes_nothing_records_nothing(self):
        st, sid = subscribed()
        hk = node_named(st, "HK-01")
        st.update_node(hk["id"], dialog(hk))
        self.check("saving the dialog unchanged is no local edit", "local_edits" not in st.get_node(hk["id"]),
                   str(st.get_node(hk["id"])))
        st.update_node(hk["id"], dialog(hk, sni="hk.example.org"))
        st.update_node(hk["id"], dialog(st.get_node(hk["id"]), sni=""))
        self.check("a field edited back to the subscription's value is not a local edit",
                   "local_edits" not in st.get_node(hk["id"]), str(st.get_node(hk["id"])))
        own = st.add_node(support.node(name="own"))
        st.update_node(own["id"], {"name": "own renamed"})
        self.check("a node of the user's own records no local edit", "local_edits" not in st.get_node(own["id"]))

    def test_dropping_the_local_edits(self):
        st, sid = subscribed()
        hk = node_named(st, "HK-01")
        st.update_node(hk["id"], dialog(hk, name="My HK", sni="mine.example", skip_cert_verify=True))
        node = st.drop_local_edits(hk["id"])
        self.check("dropping the local edits gives the node the subscription's values at once",
                   node["name"] == "HK-01" and "sni" not in node and "skip_cert_verify" not in node
                   and "local_edits" not in node, str(node))
        self.check("a node that does not exist cannot drop anything", st.drop_local_edits("ghost") is None)

    def test_record_without_a_subscription_is_dropped(self):
        st, sid = subscribed()
        hk = node_named(st, "HK-01")
        st.update_node(hk["id"], dialog(hk, name="My HK"))
        st.delete_subscription(sid, remove_nodes=False)
        self.check("a node that becomes the user's own keeps its values and loses the record",
                   st.get_node(hk["id"])["name"] == "My HK" and "local_edits" not in st.get_node(hk["id"]))
        repairs = []
        state = store.migrate_state({"nodes": [dict(support.node(id="n1"), local_edits={"name": "x"}),
                                               dict(support.node(id="n2", sub="s1"), local_edits="bad"),
                                               dict(support.node(id="n3", sub="s1"), local_edits={"name": "x"})],
                                     "subscriptions": [{"id": "s1", "name": "s", "url": "u"}]}, repairs)
        self.check("a loaded state keeps a record only on a node of a subscription, as a dict",
                   ["local_edits" in n for n in state["nodes"]] == [False, False, True]
                   and len([r for r in repairs if "local edits" in r]) == 2,
                   str(repairs))


class UsageTest(support.TestCase):

    def test_header(self):
        parse = subscription.parse_userinfo
        self.check("the four figures are read",
                   parse("upload=455727941; download=6174315083; total=1073741824000; expire=1735689600")
                   == {"upload": 455727941, "download": 6174315083, "total": 1073741824000, "expire": 1735689600})
        self.check("spellings providers use are read, and what is no number is left out",
                   parse("Upload=1.5E+3;download = 2; total=; expire=never; junk; other=1") == {"upload": 1500,
                                                                                               "download": 2})
        self.check("a negative or huge value is left out", parse("upload=-1; total=1e30") == {})
        self.check("no header, no figures", parse("") == {} and parse(None) == {})

    def test_text(self):
        now = time.mktime((2026, 6, 1, 12, 0, 0, 0, 0, -1))
        expire = int(time.mktime((2026, 12, 31, 12, 0, 0, 0, 0, -1)))
        self.check("traffic used of total, and the expiry",
                   subscription.usage_text({"upload": 1024 ** 3, "download": 4 * 1024 ** 3, "total": 100 * 1024 ** 3,
                                            "expire": expire}, now)
                   == "traffic 5.00 GB of 100.00 GB used, expires on 2026-12-31")
        self.check("an expiry that has passed",
                   subscription.usage_text({"expire": int(now) - 86400}, now) == "expired on 2026-05-31")
        self.check("without a total, the traffic used",
                   subscription.usage_text({"download": 512}) == "traffic 512 B used")
        self.check("no figures, no text", subscription.usage_text({}) == "")

    def test_figures_are_kept_with_the_subscription(self):
        st, sid = subscribed()
        st.set_subscription_nodes(sid, [dict(n) for n in OFFERED], {"upload": 1, "download": 2, "total": 3})
        self.check("a fetch's figures are stored", st.get_subscription(sid)["usage"] == {"upload": 1, "download": 2,
                                                                                         "total": 3})
        st.mark_subscription_error(sid, "HTTP 502", {})
        self.check("a failed fetch without figures keeps the ones from before",
                   st.get_subscription(sid)["usage"]["total"] == 3)
        st.mark_subscription_error(sid, "expired", {"expire": 5})
        self.check("one with figures stores them", st.get_subscription(sid)["usage"] == {"expire": 5})
        st.set_subscription_nodes(sid, [dict(n) for n in OFFERED], {})
        self.check("a fetch that brought none clears them", "usage" not in st.get_subscription(sid))
        repairs = []
        state = store.migrate_state({"nodes": [], "subscriptions": [
            {"id": "s1", "name": "a", "url": "u", "usage": {"total": 3, "upload": "lots", "expire": True}},
            {"id": "s2", "name": "b", "url": "u2", "usage": [1]}]}, repairs)
        self.check("a loaded state keeps the usable figures only",
                   state["subscriptions"][0]["usage"] == {"total": 3} and "usage" not in state["subscriptions"][1]
                   and len([r for r in repairs if "traffic and expiry" in r]) == 2, str(state["subscriptions"]))

    def test_fetch_reads_the_header_and_redacts_errors(self):
        body = "trojan://tr-secret@\nhysteria2://pw@hy.example.com:443#ok"

        def fetch_text(url, timeout=30, max_bytes=0, _max_redirects=5, headers=None):
            headers["subscription-userinfo"] = "upload=1; download=2; total=30; expire=1735689600"
            headers["content-type"] = "text/plain"
            return body

        self.patch(net, "fetch_text", fetch_text)
        usage = {}
        nodes, errors = subscription.fetch_nodes("https://sub.example.net/x", usage)
        self.check("the figures of the header come with the nodes",
                   len(nodes) == 1 and usage == {"upload": 1, "download": 2, "total": 30, "expire": 1735689600},
                   f"{nodes} {usage}")
        self.check("an error that quotes a share link carries no credential",
                   errors and "tr-secret" not in " ".join(errors) and "trojan://******" in " ".join(errors),
                   str(errors))

    def test_update_of_a_stored_subscription(self):
        st = store.Store()
        sid = st.add_subscription("airport", "https://sub.example.net/x")["id"]
        st.save()
        alerts = []
        self.patch(notify, "notify", lambda settings, title, msg, event="general": alerts.append(event))
        self.patch(subscription, "fetch_nodes",
                   lambda url, usage=None: (usage.update(total=10) or [dict(n) for n in OFFERED], []))
        count, errors = subscription.update(sid)
        saved = store.Store()
        self.check("the nodes and figures are stored", count == 2 and len(saved.data["nodes"]) == 2
                   and saved.get_subscription(sid)["usage"] == {"total": 10} and not alerts)
        self.patch(subscription, "fetch_nodes", lambda url, usage=None: ([], ["Fetch failed: timed out"]))
        count, errors = subscription.update(sid)
        self.check("a failure is stored with its reason and raises a subscription alert",
                   count == 0 and store.Store().get_subscription(sid)["last_error"] == "Fetch failed: timed out"
                   and alerts == ["subscription"], str(alerts))



class CommandLineTest(support.TestCase):

    def test_list_shows_traffic_and_expiry(self):
        st = store.Store()
        sid = st.add_subscription("airport", "https://sub.example.net/x")["id"]
        st.set_subscription_nodes(sid, [dict(n) for n in OFFERED], {"upload": 0, "download": 1024, "total": 2048})
        st.save()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = cli.build_parser().parse_args(["sub", "list"])
            args.func(args)
        self.check("exitwarden sub list shows the traffic used of the total",
                   "traffic 1.00 KB of 2.00 KB used" in out.getvalue(), out.getvalue())


class PanelEditTest(PanelTest):

    def test_edit_and_revert_through_the_panel(self):
        port, path, status, auth = self.serve_two_nodes()
        st = store.Store(path)
        sid = st.add_subscription("airport", "https://sub.example.net/x")["id"]
        st.set_subscription_nodes(sid, [dict(n) for n in OFFERED])
        st.save()
        hk = node_named(st, "HK-01")
        status, body = request(port, "PUT", "/api/nodes/" + hk["id"], auth, body=dialog(hk, name="My HK"))
        state = json.loads(request(port, "GET", "/api/state", auth)[1])
        shown = next(n for n in state["nodes"] if n["id"] == hk["id"])
        self.check("the panel's state says that the node has local edits",
                   status == 200 and shown["local_edits"] == {"name": "HK-01"}, str(shown))
        status, body = request(port, "POST", "/api/nodes/revert/" + hk["id"], auth)
        self.check("POST /api/nodes/revert/<id> drops them",
                   status == 200 and store.Store(path).get_node(hk["id"])["name"] == "HK-01"
                   and "local_edits" not in store.Store(path).get_node(hk["id"]), body)
        status, body = request(port, "POST", "/api/nodes/revert/ghost", auth)
        self.check("of a node that does not exist", status == 404, body)
