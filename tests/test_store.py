"""The persisted state: what a load repairs, what a refresh of a subscription keeps, restoring the
default settings, the panel password, and the mode of the state file's directory."""

import json
import os
import stat

from tests import support
from exitwarden import config_gen, store

SS_NODE = {"type": "ss", "name": "x", "server": "a.com", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"}

# Entries that are no objects, a node name that is a number, an id used twice, settings and panel
# access of the wrong type, and a selected node that does not exist.
WRONG_STRUCTURE = {"nodes": ["x",
                             {"name": 2024, "type": "ss", "server": "a", "port": "443", "id": "n1"},
                             {"type": "ss", "server": "b", "id": "n1"}],
                   "settings": "pwned", "webui": ["x"],
                   "rules": ["bad", {"value": "a", "policy": "DIRECT"}], "active": "ghost"}


def stored(content):
    """A Store on a state file with this content."""
    path = support.tmp_path()
    with open(path, "w") as f:
        json.dump(content, f)
    return store.Store(path)


class LoadTest(support.TestCase):
    """A state file edited by hand, or restored from a backup, can hold anything."""

    def test_wrong_structure_is_repaired(self):
        st = stored(WRONG_STRUCTURE)
        self.check("non-dict nodes dropped", all(isinstance(x, dict) for x in st.data["nodes"]))
        self.check("settings repaired to dict", isinstance(st.data["settings"], dict))
        self.check("webui repaired to dict", isinstance(st.data["webui"], dict))
        self.check("secret regenerated", isinstance(st.data["settings"].get("secret"), str)
                   and bool(st.data["settings"]["secret"]))
        self.check("node ids unique", len({x["id"] for x in st.data["nodes"]}) == len(st.data["nodes"]))
        self.check("repaired state renders", "rules:" in st.render_config())

    @support.needs_pyyaml
    def test_repaired_state_renders_as_yaml(self):
        self.check("repaired render valid YAML",
                   isinstance(support.pyyaml.safe_load(stored(WRONG_STRUCTURE).render_config()), dict))

    def test_id_that_is_unsafe_in_the_panel_is_reissued(self):
        """An id with quotes or brackets is replaced when the state is loaded.

        In the panel's inline handlers such an id would be script."""
        data = stored({
            "nodes": [{"id": "x');evil//", "type": "ss", "name": "bad", "server": "b.com", "port": 8388,
                       "cipher": "aes-256-gcm", "password": "p"}],
            "subscriptions": [{"id": "s';x//", "name": "sub", "url": "u", "count": 0, "updated": ""}]}).data
        self.check("malicious node id reissued",
                   all(store._SAFE_ID_RE.fullmatch(str(n["id"])) for n in data["nodes"])
                   and data["nodes"][0]["id"] != "x');evil//")
        self.check("malicious sub id reissued",
                   all(store._SAFE_ID_RE.fullmatch(str(s["id"])) for s in data["subscriptions"]))

    def test_value_types_are_cleaned(self):
        data = stored({
            "nodes": [{"id": "n1\n", "type": "ss", "name": "a", "server": "a.example.com", "port": 8388,
                       "cipher": "aes-256-gcm", "password": "p"}],
            "subscriptions": [{"id": "s1", "name": "x", "url": "u", "count": "<img src=x onerror=alert(1)>"}],
            "rules": [{"value": 123, "policy": 5}], "webui": {"port": "eighty", "bind": "not-an-ip"},
            "settings": {"dns_nameservers": "1.1.1.1"}, "sub_interval_hours": "soon"}).data
        self.check("id with a trailing newline reissued",
                   bool(store._SAFE_ID_RE.fullmatch(data["nodes"][0]["id"])), repr(data["nodes"][0]["id"]))
        self.check("subscription count is a number", data["subscriptions"][0]["count"] == 0)
        self.check("rule fields are text",
                   data["rules"][0] == {"value": "123", "type": "auto", "policy": "5"}, str(data["rules"]))
        self.check("panel port and address are usable",
                   data["webui"]["port"] == 8088 and data["webui"]["bind"] == "0.0.0.0", str(data["webui"]))
        self.check("list settings are lists",
                   data["settings"]["dns_nameservers"] == config_gen.DEFAULT_SETTINGS["dns_nameservers"]
                   and data["sub_interval_hours"] == 12)

    def test_subscription_without_last_error(self):
        data = stored({"nodes": [], "subscriptions": [
            {"id": "s1", "name": "old", "url": "u", "count": 0, "updated": ""}]}).data
        self.check("migrate backfills last_error", "last_error" in data["subscriptions"][0])

    def test_fresh_state_has_lists_of_its_own(self):
        first, second = store._new_state(), store._new_state()
        first["rules"].append({"value": "x.example", "type": "auto", "policy": "DIRECT"})
        first["settings"]["dns_china"].append("192.0.2.1")
        self.check("a fresh state shares no list with the defaults or with another fresh state",
                   second["rules"] == store.DEFAULT_RULES and len(first["rules"]) == len(store.DEFAULT_RULES) + 1
                   and "192.0.2.1" not in config_gen.DEFAULT_SETTINGS["dns_china"]
                   and "192.0.2.1" not in second["settings"]["dns_china"])


class SettingsAndRulesTest(support.TestCase):

    def test_restore_default_settings(self):
        """Restoring the defaults resets the settings and keeps the controller secret and the nodes."""
        st = store.Store(support.tmp_path())
        st.add_node(SS_NODE)
        st.data["settings"]["mixed_port"] = 1234
        st.data["settings"]["log_level"] = "debug"
        st.data["settings"]["github_mirror"] = "https://m.example/"
        secret = st.data["settings"]["secret"]
        st.restore_default_settings()
        self.check("restore resets changed setting", st.data["settings"]["mixed_port"] == 7890)
        self.check("restore clears mirror", st.data["settings"]["github_mirror"] == "")
        self.check("restore keeps clash secret", st.data["settings"]["secret"] == secret)
        self.check("restore keeps nodes", len(st.data["nodes"]) == 1)
        self.check("restore equals DEFAULT_SETTINGS sans secret",
                   {k: v for k, v in st.data["settings"].items() if k != "secret"}
                   == {k: v for k, v in config_gen.DEFAULT_SETTINGS.items() if k != "secret"})
        # A list among the restored settings is a copy: changing it leaves the defaults alone.
        st.data["settings"]["dns_china"].append("8.8.4.4")
        self.check("restore does not alias DEFAULT_SETTINGS lists",
                   "8.8.4.4" not in config_gen.DEFAULT_SETTINGS["dns_china"])

    def test_node_of_a_rule(self):
        """The node a rule names is kept only when it is an id, that is non-empty text."""
        st = store.Store(support.tmp_path())
        st.set_rules([
            {"value": "a.com", "policy": "NODE", "node": "n5"},
            {"value": "b.com", "policy": "NODE", "node": 123},
            {"value": "c.com", "policy": "PROXY"},
        ])
        rules = {r["value"]: r for r in st.data["rules"]}
        self.check("set_rules keeps valid node id", rules["a.com"].get("node") == "n5", str(rules["a.com"]))
        self.check("set_rules strips non-string node", "node" not in rules["b.com"], str(rules["b.com"]))
        self.check("set_rules leaves no-node rule alone", "node" not in rules["c.com"], str(rules["c.com"]))


class SubscriptionTest(support.TestCase):

    def test_reason_of_a_failed_update(self):
        path = support.tmp_path()
        st = store.Store(path)
        sub = st.add_subscription("s", "https://x.invalid/y")
        # The message is non-ASCII on purpose: it has to come back from the state file, which is
        # written and read as UTF-8.
        st.mark_subscription_error(sub["id"], "拉取超时")
        st.save()
        self.check("sub last_error recorded",
                   store.Store(path).get_subscription(sub["id"])["last_error"] == "拉取超时")
        st = store.Store(path)
        st.set_subscription_nodes(sub["id"], [dict(SS_NODE, name="z", server="z.com", password="p")])
        self.check("sub last_error cleared on success", st.get_subscription(sub["id"])["last_error"] == "")

    def test_refresh_keeps_what_refers_to_the_nodes(self):
        """A node that a refresh offers again keeps its id, also under another name.

        Chained exits, rules and the selected exit refer to nodes by id."""
        st = store.Store(support.tmp_path())
        sub = st.add_subscription("airport", "https://sub.example.net/x")
        offered = [{"type": "hysteria2", "name": "HK-01", "server": "hk1.example.net", "port": 443, "password": "p1"},
                   {"type": "hysteria2", "name": "JP-01", "server": "jp1.example.net", "port": 443, "password": "p2"}]
        st.set_subscription_nodes(sub["id"], offered)
        front = next(n for n in st.data["nodes"] if n["name"] == "HK-01")["id"]
        exit_id = st.add_node({"type": "socks5", "name": "US-res", "server": "203.0.113.9", "port": 1080,
                               "dialer_proxy": front})["id"]
        st.set_rules([{"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": exit_id},
                      {"value": "github.com", "type": "domain-suffix", "policy": "NODE", "node": front}])
        st.set_active(exit_id)
        st.set_subscription_nodes(sub["id"], offered)
        self.check("refresh with the same nodes keeps their ids",
                   next(n for n in st.data["nodes"] if n["name"] == "HK-01")["id"] == front)
        self.check("the subscription's block keeps its place",
                   [n["name"] for n in st.data["nodes"]] == ["HK-01", "JP-01", "US-res"])
        cfg = config_gen.build_config(st.nodes_active_first(), st.data["rules"], st.data["settings"])
        self.check("chained exit survives a refresh",
                   any(p["name"] == "US-res" and p.get("dialer-proxy") == "HK-01" for p in cfg["proxies"]))
        self.check("per-node rules survive a refresh",
                   "DOMAIN-SUFFIX,netflix.com,US-res" in cfg["rules"]
                   and "DOMAIN-SUFFIX,github.com,HK-01" in cfg["rules"])
        self.check("the exit stays selected after a refresh",
                   st.data["active"] == exit_id and cfg["proxy-groups"][0]["proxies"][0] == "US-res")
        st.set_subscription_nodes(sub["id"], [dict(offered[0], name="HK-01 [x2]"), offered[1]])
        self.check("a renamed node keeps its id",
                   next(n for n in st.data["nodes"] if n["server"] == "hk1.example.net")["id"] == front)
        st.set_subscription_nodes(sub["id"], [offered[1]])
        self.check("a node no longer offered is gone",
                   all(n["server"] != "hk1.example.net" for n in st.data["nodes"]))
        self.check("its chained exit is left out of the config",
                   all(p["name"] != "US-res" for p in config_gen.build_config(
                       st.nodes_active_first(), st.data["rules"], st.data["settings"]).get("proxies", [])))


class StateFileTest(support.TestCase):

    def test_mode_of_the_directory(self):
        """Only a directory that is created for the state file is made private.

        One that exists, such as a shared temporary directory, keeps its mode."""
        store.Store(support.tmp_path()).save()
        mode = stat.S_IMODE(os.stat(support.TMP).st_mode)
        self.check("saving a state file leaves a shared directory's mode alone", mode == 0o1777, oct(mode))
        own = os.path.join(support.tmp_path(), "state.json")
        store.Store(own).save()
        self.check("a directory created for the state is private",
                   stat.S_IMODE(os.stat(os.path.dirname(own)).st_mode) == 0o700)


class PanelPasswordTest(support.TestCase):

    def test_hash(self):
        hashed = store.hash_password("correct horse")
        self.check("password stored as a salted hash",
                   store.password_is_hashed(hashed) and "correct horse" not in hashed
                   and hashed != store.hash_password("correct horse"))
        self.check("the hash verifies the right password only",
                   store.verify_password(hashed, "correct horse") and not store.verify_password(hashed, "wrong"))
        self.check("a plain stored password still verifies",
                   store.verify_password("legacy", "legacy") and not store.verify_password("legacy", "x"))
        self.check("an empty stored password never verifies", not store.verify_password("", ""))
