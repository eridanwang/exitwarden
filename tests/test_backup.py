"""Backup and restore of the state, and taking over the state of a pi-hy2 installation."""

import json

from tests import support
from exitwarden import backup, paths, store


def json_file(content):
    """The path of a new file that holds `content` as JSON."""
    path = support.tmp_path(".json")
    with open(path, "w") as f:
        json.dump(content, f)
    return path


def read(path):
    with open(path, "rb") as f:
        return f.read()


class RestoreTest(support.TestCase):

    def set_up_host(self):
        """A state file with one node, panel port 9000 and a panel password; returns its Store."""
        st = store.Store(support.tmp_path())
        st.add_node(support.node())
        st.data["webui"]["password"] = store.hash_password("panel-pass")
        st.data["webui"]["port"] = 9000
        st.save()
        return st

    def test_backup_then_restore(self):
        path = support.tmp_path()
        st = store.Store(path)
        st.add_node({"type": "ss", "name": "bk", "server": "bk.com", "port": 8388,
                     "cipher": "aes-256-gcm", "password": "p"})
        st.data["settings"]["mixed_port"] = 9999
        st.save()
        state = backup.backup_state(path)
        self.check("backup returns full state",
                   isinstance(state, dict) and state.get("settings", {}).get("mixed_port") == 9999)
        ok, message = backup.restore_state(state, path)
        self.check("restore ok with counts", ok and "State restored: nodes 1" in message, message)
        ok, _ = backup.restore_state(["not", "a", "dict"], path)
        self.check("restore rejects non-dict backup", not ok)

    def test_what_is_no_state_is_refused(self):
        path = self.set_up_host().path
        for label, payload in (("an empty object", {}), ("unrelated JSON", {"foo": 1}), ("a list", [1, 2]),
                               ("a node list that is no list", {"nodes": 5, "settings": {}}),
                               ("a wrapper around something else", {"ok": True, "state": {"foo": 1}}),
                               ("nothing", None)):
            ok, message = backup.restore_state(payload, path)
            self.check(f"restore refuses {label}", not ok and len(store.Store(path).data["nodes"]) == 1, message)

    def test_panel_access_and_controller_secret_stay(self):
        """A restore keeps the panel access and the controller secret of the host.

        With the panel's port and password kept, a restore can neither lock the panel nor open
        it; the secret is the one the running mihomo was started with."""
        st = self.set_up_host()
        other = json.loads(json.dumps(st.data))
        other.update(nodes=[], webui={"port": 1234, "bind": "127.0.0.1", "password": ""})
        other["settings"].update(secret="other-secret", mixed_port=7999)
        ok, message = backup.restore_state({"ok": True, "state": other}, st.path)
        after = store.Store(st.path).data
        self.check("restore accepts the state wrapped as /api/backup returns it",
                   ok and after["nodes"] == [] and after["settings"]["mixed_port"] == 7999, message)
        self.check("restore keeps panel access",
                   after["webui"]["port"] == 9000 and store.verify_password(after["webui"]["password"], "panel-pass"))
        self.check("restore keeps the controller secret",
                   after["settings"]["secret"] == st.data["settings"]["secret"])
        with open(st.path + ".pre-restore") as f:
            self.check("the state before the restore is kept next to the file", len(json.load(f)["nodes"]) == 1)

    def test_host_without_a_panel_password_takes_the_one_of_the_backup(self):
        state = json.loads(json.dumps(self.set_up_host().data))
        path = support.tmp_path()
        store.Store(path).save()
        backup.restore_state(state, path)
        self.check("restore brings panel access to a host that has none",
                   store.verify_password(store.Store(path).data["webui"]["password"], "panel-pass"))
        path = support.tmp_path()
        store.Store(path).save()
        backup.restore_state({"nodes": [], "settings": {},
                              "webui": {"port": 8088, "bind": "0.0.0.0", "password": "old-plain"}}, path)
        password = store.Store(path).data["webui"]["password"]
        self.check("a plain panel password in a backup is stored as a hash",
                   store.password_is_hashed(password) and store.verify_password(password, "old-plain"), password)


class Pihy2ImportTest(support.TestCase):

    def test_state_is_taken_over(self):
        source = json_file(support.pihy2_state())
        source_bytes = read(source)
        target = support.tmp_path()
        ok, message = backup.import_pihy2(source, target)
        data = store.Store(target).data
        self.check("a pi-hy2 state is imported with its nodes, subscriptions and rules",
                   ok and [n["name"] for n in data["nodes"]] == ["tokyo", "home"]
                   and len(data["subscriptions"]) == 1
                   and [r["value"] for r in data["rules"]] == ["example.org"], f"{message} {data}")
        self.check("the message says where from and how much",
                   source in message and "nodes 2" in message and "subscriptions 1" in message
                   and "rules 1" in message, message)
        self.check("references between the imported entries hold",
                   data["nodes"][1]["dialer_proxy"] == "n1" and data["rules"][0].get("node") == "n2"
                   and data["active"] == "n2", str(data))
        self.check("imported settings are kept",
                   data["settings"]["mixed_port"] == 7891 and data["settings"]["gateway_mode"] is True
                   and data["settings"]["final"] == "DIRECT" and data["settings"]["default_up"] == "50 Mbps"
                   and data["sub_interval_hours"] == 6, str(data["settings"]))
        self.check("what pi-hy2 does not have stays off",
                   not data["settings"].get("kill_switch") and not data["settings"].get("cloudflared_coexist")
                   and data["auto_select"] is False)
        self.check("the panel answers where it did under pi-hy2, and its password is stored as a hash",
                   data["webui"]["port"] == 9090 and store.password_is_hashed(data["webui"]["password"])
                   and store.verify_password(data["webui"]["password"], "plain-pass"), str(data["webui"]))
        self.check("the pi-hy2 file is only read", read(source) == source_bytes)
        config = store.Store(target).render_config()
        self.check("the imported state renders, chained exit included",
                   'name: "tokyo"' in config and 'dialer-proxy: "tokyo"' in config
                   and "DOMAIN-SUFFIX,example.org,home" in config, config)

    def test_import_into_an_exitwarden_that_is_set_up(self):
        target = support.tmp_path()
        st = store.Store(target)
        st.add_node(support.node())
        st.data["webui"].update(port=8123, password=store.hash_password("mine"))
        st.save()
        ok, message = backup.import_pihy2(json_file(support.pihy2_state()), target)
        data = store.Store(target).data
        self.check("an exitwarden that is set up keeps its panel access and controller secret",
                   ok and data["webui"]["port"] == 8123 and store.verify_password(data["webui"]["password"], "mine")
                   and data["settings"]["secret"] == st.data["settings"]["secret"] and len(data["nodes"]) == 2,
                   message)
        with open(target + ".pre-restore") as f:
            self.check("the state from before the import is kept next to the file",
                       [n["name"] for n in json.load(f)["nodes"]] == [support.node()["name"]])

    def test_backup_from_the_pihy2_panel(self):
        """The pi-hy2 panel hands out its state wrapped in the answer of its backup request."""
        ok, message = backup.import_pihy2(json_file({"ok": True, "state": support.pihy2_state()}),
                                          support.tmp_path())
        self.check("a backup downloaded from the pi-hy2 panel is accepted", ok and "nodes 2" in message, message)

    def test_unusable_source_is_refused(self):
        target = support.tmp_path()
        store.Store(target).save()
        before = read(target)
        for label, content in (("a missing file", None), ("a file that is not JSON", b"{broken"),
                               ("JSON that is no state", b'{"foo": 1}'),
                               ("a file that is not text", b"\xff\xfe\x00")):
            source = support.tmp_path(".json")
            if content is not None:
                with open(source, "wb") as f:
                    f.write(content)
            ok, message = backup.import_pihy2(source, target)
            self.check(f"import refuses {label}, names it and leaves the state alone",
                       not ok and source in message and read(target) == before, message)
        ok, message = backup.import_pihy2(None, target)
        self.check("without a file the pi-hy2 state path is the source",
                   not ok and paths.PIHY2_STATE in message, message)

    def test_installed_pihy2_stands_in_the_way_of_deploying(self):
        self.check("no pi-hy2 unit, no conflict", backup.pihy2_conflict() == "")
        open(paths.PIHY2_UNITS[1], "w").close()
        conflict = backup.pihy2_conflict()
        self.check("an installed pi-hy2 unit is named, with the way out",
                   "pihy2-sub-update.timer" in conflict and "pihy2-web.service" not in conflict
                   and "pihy2 uninstall" in conflict, conflict)
