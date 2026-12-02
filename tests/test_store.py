"""The persisted state: the format version and its migrations, what a load repairs, what a refresh
of a subscription keeps, restoring the default settings, the panel password, and the mode of the
state file's directory."""

import contextlib
import io
import json
import os
import stat

from tests import support
from exitwarden import __main__ as cli
from exitwarden import backup, config_gen, host, settings, store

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


def written(content):
    """The path of a new state file that holds `content`: as JSON, or a string as it is."""
    path = support.tmp_path()
    with open(path, "w") as f:
        if isinstance(content, str):
            f.write(content)
        else:
            json.dump(content, f)
    return path


def read(path):
    with open(path, "rb") as f:
        return f.read()


def kept_beside(path):
    """The files that a load or a repair left next to the state file."""
    folder, name = os.path.split(path)
    return sorted(other[len(name):] for other in os.listdir(folder) if other.startswith(name + "."))


def state_as_written():
    """A Store whose file holds a state as exitwarden writes it: a subscription and its node,
    another node, a rule, settings that are not the defaults, and a panel password."""
    st = store.Store(support.tmp_path())
    sub = st.add_subscription("airport", "https://sub.example.net/x")
    st.set_subscription_nodes(sub["id"], [{"type": "hysteria2", "name": "HK", "server": "hk.example.net",
                                           "port": 443, "password": "p"}])
    st.add_node(SS_NODE)
    st.set_rules([{"value": "example.org", "type": "auto", "policy": "DIRECT"}])
    st.set_settings({"kill_switch": True, "dns_china": ["1.1.1.1"], "presets": ["ads"]})
    st.data["webui"].update(port=9000, password=store.hash_password("pw"))
    st.save()
    return st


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
                   data["settings"]["dns_nameservers"] == settings.default("dns_nameservers")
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
                   and "192.0.2.1" not in settings.default("dns_china")
                   and "192.0.2.1" not in second["settings"]["dns_china"])


class FormatVersionTest(support.TestCase):

    def test_fresh_state(self):
        self.check("a fresh state has the current format",
                   store.Store(support.tmp_path()).data["version"] == store.STATE_VERSION == 2)
        self.check("each format before the current one has its migration",
                   len(store.MIGRATIONS) == store.STATE_VERSION - 1)

    def test_migrations_run_from_the_format_of_the_state(self):
        ran = []
        self.patch(store, "MIGRATIONS", [lambda state, n=n: ran.append(n) for n in (1, 2, 3)])
        self.patch(store, "STATE_VERSION", 4)
        data = stored({"version": 2, "nodes": []}).data
        self.check("the migrations from the format of the state on run, in order",
                   ran == [2, 3] and data["version"] == 4, str(ran))
        del ran[:]
        stored({"nodes": []})
        self.check("a state without a version is of format 1", ran == [1, 2, 3], str(ran))

    def test_first_migration_drops_the_mux_setting(self):
        state = {"settings": {"mux_enabled": True, "ipv6": True}}
        store.MIGRATIONS[0](state)
        self.check("format 1 to 2 drops mux_enabled", state == {"settings": {"ipv6": True}})
        store.MIGRATIONS[0]({"settings": "not an object"})

    def test_state_of_format_1_is_not_a_repair(self):
        state = support.pihy2_state()
        state["settings"]["mux_enabled"] = True
        path = written(state)
        before = read(path)
        data = store.Store(path).data
        self.check("a state of format 1 is upgraded on load, without the mux switch",
                   data["version"] == store.STATE_VERSION and "mux_enabled" not in data["settings"])
        self.check("and left as it is on disk until the next save", read(path) == before and kept_beside(path) == [])

    def test_state_of_a_newer_format_is_left_alone(self):
        path = written(dict(support.pihy2_state(), version=store.STATE_VERSION + 1))
        before = read(path)
        with self.assertRaises(store.NewerStateError) as caught:
            store.Store(path)
        self.check("loading says that a newer exitwarden wrote the state",
                   "written by a newer exitwarden" in str(caught.exception), str(caught.exception))
        self.check("the file is neither rewritten nor set aside", read(path) == before and kept_beside(path) == [])

    def test_backup_of_a_newer_format_is_refused(self):
        st = state_as_written()
        before = read(st.path)
        ok, message = backup.restore_state(dict(support.pihy2_state(), version=9), st.path)
        self.check("a backup of a newer format is refused with the reason",
                   not ok and "written by a newer exitwarden" in message and read(st.path) == before, message)
        source = written(dict(support.pihy2_state(), version=9))
        ok, message = backup.import_pihy2(source, st.path)
        self.check("so is such a state file to import", not ok and "written by a newer exitwarden" in message
                   and source in message and read(st.path) == before, message)

    def test_command_line_with_a_state_of_a_newer_format(self):
        with open(store.STATE_FILE, "w") as f:
            json.dump({"version": 9, "nodes": []}, f)
        self.patch(cli, "setup_logging", lambda *args, **kwargs: None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            cli.main(["sub", "list"])
        self.check("the command line says so and exits with the status that stops systemd's restarts",
                   caught.exception.code == host.EXIT_NEWER_STATE == 78
                   and "written by a newer exitwarden" in out.getvalue(), out.getvalue())


class RepairTest(support.TestCase):
    """A state with parts that cannot be used is repaired on load, and the file as it was is kept."""

    def test_state_as_exitwarden_writes_it_is_not_repaired(self):
        st = state_as_written()
        before = read(st.path)
        self.check("a state that exitwarden wrote loads as it was written, and the file stays",
                   store.Store(st.path).data == st.data and read(st.path) == before and kept_beside(st.path) == [])

    def test_part_of_the_wrong_type_is_replaced_alone(self):
        parts = ("nodes", "subscriptions", "rules", "settings", "webui")
        for part, wrong in (("nodes", {"n1": {}}), ("subscriptions", "s1"), ("rules", 5), ("settings", ["x"]),
                            ("webui", "open")):
            st = state_as_written()
            data = json.loads(read(st.path))
            data[part] = wrong
            path = written(data)
            original = read(path)
            loaded = store.Store(path).data
            fresh = store._new_state()
            replaced = ({k: v for k, v in loaded[part].items() if k != "secret"}
                        == {k: v for k, v in fresh[part].items() if k != "secret"}
                        if part == "settings" else loaded[part] == ([] if part != "webui" else fresh[part]))
            self.check(f"{part} of the wrong type is replaced", replaced, str(loaded[part]))
            self.check(f"with {part} replaced, the other parts stay",
                       all(loaded[other] == st.data[other] for other in parts if other != part))
            self.check(f"with {part} replaced, the file as it was is kept next to it",
                       kept_beside(path) == [".before-repair"] and read(path + ".before-repair") == original)
            self.check(f"with {part} replaced, the repaired state is saved",
                       json.loads(read(path)) == loaded and store.Store(path).data == loaded
                       and kept_beside(path) == [".before-repair"])

    def test_entries_that_cannot_be_used(self):
        st = state_as_written()
        data = json.loads(read(st.path))
        data["nodes"] += ["not a node", dict(data["nodes"][1], name="twin")]
        data["settings"].update(kill_switch_interval=1, no_such_setting=True)
        data["settings"]["dns_china"].append("no server")
        data["webui"]["port"] = "eighty"
        data["subscriptions"][0]["count"] = "many"
        data["extra"] = 1
        loaded = store.Store(written(data)).data
        ids = [n["id"] for n in loaded["nodes"]]
        self.check("a node that is not an object is dropped, and a repeated id is reissued",
                   [n["name"] for n in loaded["nodes"]] == ["HK", "x", "twin"] and len(set(ids)) == 3
                   and ids[:2] == [n["id"] for n in st.data["nodes"]], str(loaded["nodes"]))
        self.check("a setting that cannot be used gets its default, the others stay",
                   loaded["settings"]["kill_switch_interval"] == 30 and loaded["settings"]["kill_switch"] is True
                   and loaded["settings"]["dns_china"] == ["1.1.1.1"] and loaded["settings"]["presets"] == ["ads"]
                   and "no_such_setting" not in loaded["settings"])
        self.check("a panel port that cannot be used is replaced, the password stays",
                   loaded["webui"]["port"] == 8088 and loaded["webui"]["password"] == st.data["webui"]["password"])
        self.check("so is the count of a subscription", loaded["subscriptions"][0]["count"] == 0)
        self.check("a key that is not part of the state is dropped, the rules stay",
                   "extra" not in loaded and loaded["rules"] == st.data["rules"])

    def test_values_that_break_a_conversion(self):
        path = written('{"nodes": [{"id": "n1", "type": "ss", "name": "a", "server": "a.example.com", "port": 1'
                       + "0" * 400 + ', "cipher": "aes-256-gcm", "password": "p"}],'
                       ' "subscriptions": [{"id": "s1", "name": "x", "url": "u", "count": Infinity}],'
                       ' "webui": {"port": Infinity, "bind": "0.0.0.0", "password": ""},'
                       ' "_seq": "abc", "_subseq": [1], "sub_interval_hours": NaN,'
                       ' "settings": {"mixed_port": 1e400, "secret": 7}}')
        loaded = store.Store(path).data
        self.check("such a state is repaired, not set aside", kept_beside(path) == [".before-repair"])
        self.check("each such value is replaced",
                   loaded["nodes"][0]["port"] == 443 and loaded["subscriptions"][0]["count"] == 0
                   and loaded["webui"]["port"] == 8088 and loaded["sub_interval_hours"] == 12
                   and loaded["settings"]["mixed_port"] == 7890 and loaded["_seq"] == 1 and loaded["_subseq"] == 1
                   and isinstance(loaded["settings"]["secret"], str) and loaded["settings"]["secret"], str(loaded))

    def test_id_counters_that_cannot_be_used(self):
        path = written({"nodes": [{"type": "ss", "name": "a", "server": "a.example.com", "port": 8388,
                                   "cipher": "aes-256-gcm", "password": "p"}],
                        "settings": {"secret": "s"}, "_seq": 1e300, "_subseq": -4})
        data = store.Store(path).data
        self.check("a counter too large for an id is not used, and the node gets a usable id",
                   data["_seq"] == 1 and data["_subseq"] == 0 and data["nodes"][0]["id"] == "n1", str(data))
        store.Store(path)
        self.check("the state that was saved loads without a further repair", kept_beside(path) == [".before-repair"])

    def test_repeated_repairs_keep_every_copy(self):
        path = written({"nodes": "first", "settings": {"secret": "s"}})
        first = read(path)
        store.Store(path)
        data = json.loads(read(path))
        data["rules"] = "second"
        with open(path, "w") as f:
            json.dump(data, f)
        second = read(path)
        store.Store(path)
        self.check("a later repair keeps its copy under a name of its own",
                   kept_beside(path) == [".before-repair", ".before-repair.1"]
                   and read(path + ".before-repair") == first and read(path + ".before-repair.1") == second)
        self.check("the copies are readable by their owner only",
                   all(stat.S_IMODE(os.stat(path + name).st_mode) == 0o600 for name in kept_beside(path)))

    def test_file_that_is_no_state_object_is_set_aside(self):
        for label, content in (("not JSON", "{broken"), ("a list", "[1, 2]"), ("a string", '"text"')):
            path = written(content)
            data = store.Store(path).data
            self.check(f"a file that is {label} is set aside and a fresh state is used",
                       kept_beside(path) == [".bad"] and read(path + ".bad") == content.encode()
                       and data["nodes"] == [] and not os.path.exists(path))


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
        self.check("restore gives the defaults of the settings table, the secret aside",
                   {k: v for k, v in st.data["settings"].items() if k != "secret"}
                   == {k: v for k, v in settings.defaults().items() if k != "secret"})
        # A list among the restored settings is a copy: changing it leaves the defaults alone.
        st.data["settings"]["dns_china"].append("8.8.4.4")
        self.check("restore shares no list with the settings table",
                   "8.8.4.4" not in settings.default("dns_china"))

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
                   store.verify_password("plain", "plain") and not store.verify_password("plain", "x"))
        self.check("an empty stored password never verifies", not store.verify_password("", ""))


class GeneratedPasswordTest(support.TestCase):

    def test_generated_passwords(self):
        """Generated panel passwords are long, unambiguous, and never look like an option."""
        passwords = [store.generate_password() for _ in range(200)]
        self.check("each has 16 characters", all(len(p) == 16 for p in passwords))
        self.check("of letters and digits only, none of them easily mistaken",
                   all(p.isalnum() and not set(p) & set("l1IoO0") for p in passwords))
        self.check("none starts with a dash, and no two are the same",
                   not any(p.startswith("-") for p in passwords) and len(set(passwords)) == 200)

