"""A new controller secret (`exitwarden rotate-secret` and the panel's button), and the difference
between the config on disk and the one applying would write (`exitwarden config --diff` and the
panel), with secrets redacted on both sides."""

import contextlib
import io
import json
import os

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import apply, configdiff, paths
from exitwarden.store import Store


def run_cli(*argv):
    """Run the command line; returns (exit code, what it printed)."""
    out, code = io.StringIO(), 0
    with contextlib.redirect_stdout(out):
        try:
            args = cli.build_parser().parse_args(list(argv))
            args.func(args)
        except SystemExit as e:
            code = e.code or 0
    return code, out.getvalue()


class RotateSecretTest(PanelTest):

    def setUp(self):
        super().setUp()
        self.applied = []
        self.answer = (True, "Config applied (mihomo restarted)")
        self.patch(apply, "apply_config", lambda st, restart=True, log=print: self.applied.append(
            st.data["settings"]["secret"]) or self.answer)

    def test_command_line(self):
        Store().save()
        before = Store().data["settings"]["secret"]
        code, out = run_cli("rotate-secret")
        after = Store().data["settings"]["secret"]
        self.check("a new secret is stored and applied, which restarts mihomo",
                   code == 0 and after != before and len(after) == 32 and self.applied == [after]
                   and "mihomo restarted" in out, out)
        self.answer = (False, "The config check failed")
        code, out = run_cli("rotate-secret")
        self.check("a failed apply shows in the exit code and says which secret mihomo has",
                   code == 1 and "still runs with the controller secret it had" in out, out)

    def test_panel(self):
        port, path, status, auth = self.serve_two_nodes()
        before = Store(path).data["settings"]["secret"]
        status, body = request(port, "POST", "/api/rotate-secret", auth)
        after = Store(path).data["settings"]["secret"]
        self.check("the panel stores a new secret and applies it",
                   status == 200 and json.loads(body)["ok"] is True and after != before and self.applied == [after],
                   body)
        self.check("the panel's session goes on", request(port, "GET", "/api/state", auth)[0] == 200)
        self.check("the secret is not shown to the panel", after not in request(port, "GET", "/api/state", auth)[1])


class ConfigDiffTest(PanelTest):

    def write_disk_config(self, text):
        os.makedirs(paths.MIHOMO_DIR, exist_ok=True)
        with open(paths.MIHOMO_CONFIG, "w") as f:
            f.write(text)

    def test_no_config_on_disk(self):
        st = Store()
        st.add_node(support.node(password="node-password"))
        result = configdiff.diff(st)
        self.check("every line is one that applying adds", result["changed"] and result["notes"][0] == "There is no config on disk yet"
                   and result["diff"].startswith("--- config.yaml on disk\n+++ config.yaml after applying\n"), result)
        self.check("and secrets are redacted", "node-password" not in result["diff"]
                   and st.data["settings"]["secret"] not in result["diff"]
                   and '+    password: "******"' in result["diff"], result["diff"])
        self.check("mihomo is not there to check it", "mihomo is not installed" in " ".join(result["notes"]))

    def test_same_config(self):
        st = Store()
        self.write_disk_config(st.render_config())
        result = configdiff.diff(st)
        self.check("no difference", result == {"changed": False, "diff": "", "notes": []}, result)

    def test_changes_and_redacted_secrets(self):
        st = Store()
        st.add_node(support.node(password="old-password"))
        self.write_disk_config(st.render_config())
        st.data["nodes"][0]["password"] = "new-password"
        st.data["settings"]["secret"] = "new-secret-value"
        st.data["rules"].append({"value": "example.org", "type": "auto", "policy": "DIRECT"})
        result = configdiff.diff(st)
        text = result["diff"]
        self.check("a changed rule shows", '+  - "DOMAIN-SUFFIX,example.org,DIRECT"' in text, text)
        self.check("a changed secret shows as a changed line whose value is hidden on both sides",
                   '-secret: "******"' in text and '+secret: "******"' in text
                   and '-    password: "******"' in text and '+    password: "******"' in text, text)
        self.check("no secret of either side is in it",
                   not any(word in text for word in ("old-password", "new-password", "new-secret-value")), text)

    def test_what_mihomo_rejects_is_left_out(self):
        st = Store()
        st.add_node(support.node())
        self.write_disk_config("# an older config\n")
        open(paths.MIHOMO_BIN, "w").close()
        self.patch(apply, "validated_render", lambda store: (True, "checked: true\n", [
            {"kind": "node", "name": "US", "reason": "unknown method: rc4"}], ""))
        result = configdiff.diff(st)
        self.check("the config mihomo accepts is what the diff shows, with what it leaves out",
                   "+checked: true" in result["diff"] and "node 'US' (unknown method: rc4)" in result["notes"][0],
                   result)
        self.patch(apply, "validated_render", lambda store: (False, "", [], "level=fatal msg=bad config"))
        result = configdiff.diff(st)
        self.check("a config mihomo refuses is shown, and the note says that applying keeps the one on disk",
                   result["changed"] and "keeps the config on disk: level=fatal msg=bad config" in result["notes"][0],
                   result)

    def test_command_line_and_panel(self):
        Store().save()
        code, out = run_cli("config", "--diff")
        self.check("config --diff prints the notes and the diff",
                   code == 0 and out.startswith("There is no config on disk yet\n") and "+++ config.yaml after" in out,
                   out)
        self.write_disk_config(Store().render_config())
        code, out = run_cli("config", "--diff")
        self.check("and says when there is no difference", out.strip() ==
                   "No difference: applying would write the config that is on disk", out)
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "GET", "/api/config/diff", auth)
        answer = json.loads(body)
        self.check("the panel gets the diff with the secrets redacted",
                   status == 200 and answer["ok"] and answer["changed"] and "******" in answer["diff"]
                   and Store(path).data["settings"]["secret"] not in body, body)
