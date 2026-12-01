"""The deployment wizard: the download mirror, the offer to take over a pi-hy2 state or
installation, the bandwidth, the kill switch, when a subscription is fetched, how the answers are
saved, the exit IP, and the deployment from a backup."""

import json
import os
from unittest import mock

from tests import support
from exitwarden import apply, backup, health, host, net, paths, store, subscription, wizard


def resolve(host):
    """A resolver that knows two mirror hosts with public addresses and refuses every other."""
    if host in ("ghproxy.com", "gh.test"):
        return ["1.2.3.4"]
    raise ValueError("blocked/internal/unresolvable")


class PromptTest(support.TestCase):
    """The wizard with its output discarded and its prompts answered by the test: `typed` is the
    answer to every prompt, and an empty answer is Enter, which takes the prompt's default."""

    def setUp(self):
        super().setUp()
        self.asked, self.typed = [], ""
        self.patch(wizard, "_p", lambda msg="": None)
        self.patch(wizard, "ask", self.ask)

    def ask(self, prompt, default=""):
        self.asked.append(prompt)
        return self.typed or default


class MirrorPromptTest(PromptTest):

    def setUp(self):
        super().setUp()
        self.patch(net, "resolve_public", resolve)

    def mirror(self, lines, stored=""):
        """What the mirror prompt returns when `lines` are typed one after another and `stored`
        is the mirror from an earlier deployment."""
        lines = iter(lines)
        with mock.patch.object(wizard, "ask", lambda prompt, default="": next(lines) or default):
            return wizard._ask_mirror(stored)

    def test_answer_becomes_an_https_mirror_or_direct(self):
        self.check("mirror empty -> direct", self.mirror([""]) == "")
        self.check("mirror '-' -> direct", self.mirror(["-"]) == "")
        self.check("mirror bare host -> https", self.mirror(["ghproxy.com"]) == "https://ghproxy.com")
        self.check("mirror http rejected then accepts https",
                   self.mirror(["http://gh.test", "https://gh.test/"]) == "https://gh.test/")
        self.check("mirror LAN rejected then direct", self.mirror(["https://192.168.1.2:8080/", "-"]) == "")

    def test_stored_mirror(self):
        """Enter keeps a stored mirror that resolves and cannot get stuck on one that does not.

        A stored mirror that is refused is dropped, so that the next Enter means direct."""
        self.check("stale default mirror does not trap on enter",
                   self.mirror(["", ""], "https://gh-proxy.org/") == "")
        self.check("valid default mirror kept on enter",
                   self.mirror([""], "https://ghproxy.com/") == "https://ghproxy.com/")


class Pihy2OfferTest(PromptTest):

    def test_import_is_offered_once_there_is_a_state_and_nothing_set_up(self):
        imports = []
        self.patch(wizard, "Store", lambda: "the imported store")
        self.patch(backup, "import_pihy2",
                   lambda source=None, path=None: imports.append(source) or (True, "imported"))
        fresh = store.Store(support.tmp_path())
        self.check("no pi-hy2 state: the wizard does not ask",
                   wizard._offer_pihy2_import(fresh) == (fresh, False) and not self.asked)
        with open(paths.PIHY2_STATE, "w") as f:
            json.dump(support.pihy2_state(), f)
        self.check("a pi-hy2 state and Enter: the wizard imports and goes on with the imported state",
                   wizard._offer_pihy2_import(fresh) == ("the imported store", True) and imports == [None]
                   and len(self.asked) == 1)
        self.typed = "n"
        self.check("a pi-hy2 state and 'n': nothing is imported",
                   wizard._offer_pihy2_import(fresh) == (fresh, False) and imports == [None])
        busy = store.Store(support.tmp_path())
        busy.add_node(support.node())
        asked = len(self.asked)
        self.check("with nodes already there the wizard does not offer the import",
                   wizard._offer_pihy2_import(busy) == (busy, False) and len(self.asked) == asked)
        self.patch(backup, "import_pihy2", lambda source=None, path=None: (False, "refused"))
        self.typed = ""
        self.check("a refused import leaves the wizard with the state it had",
                   wizard._offer_pihy2_import(fresh) == (fresh, False))


class BandwidthPromptTest(PromptTest):

    def test_answer_is_a_bandwidth_with_a_unit(self):
        self.check("Enter keeps the bandwidth that is set", wizard._ask_mbps("up", "50 Mbps") == "50 Mbps")
        self.typed = "80"
        self.check("a bare number is taken as Mbps", wizard._ask_mbps("up", "50 Mbps") == "80 Mbps")
        self.typed = "1 Gbps"
        self.check("a value with its own unit is kept as typed", wizard._ask_mbps("up", "50 Mbps") == "1 Gbps")


class ScriptedTest(support.TestCase):
    """The wizard with its prompts answered from a script, one answer per prompt in order; an
    empty answer is Enter. What it prints is kept in `said`."""

    def setUp(self):
        super().setUp()
        self.said, self.asked, self.script = [], [], []
        self.patch(wizard, "_p", lambda msg="": self.said.append(str(msg)))
        self.patch(wizard, "ask", self.ask)
        self.patch(wizard, "read_links", lambda: "hysteria2://pw@hy.example.com:443#pasted")

    def ask(self, prompt, default=""):
        self.asked.append(prompt)
        answer = self.script.pop(0) if self.script else ""
        return answer or default

    def printed(self):
        return "\n".join(self.said)


class AnswersTest(ScriptedTest):

    def test_answers_are_saved_over_what_was_saved_meanwhile(self):
        """The wizard saves with a read-modify-write: what the panel saved meanwhile stays."""
        store.Store().save()
        answers = wizard._Answers(store.Store())
        answers.change(wizard._set_setting("default_up", "50 Mbps"))
        answers.change(lambda st: st.add_nodes([support.node(name="from the wizard")]))
        panel = store.Store()
        panel.add_node(support.node(name="from the panel", server="p.example.com"))
        panel.data["settings"]["log_level"] = "debug"
        panel.save()
        saved = answers.save()
        on_disk = store.Store()
        self.check("the wizard's answers and the panel's save are both kept",
                   sorted(n["name"] for n in on_disk.data["nodes"]) == ["from the panel", "from the wizard"]
                   and on_disk.data["settings"]["default_up"] == "50 Mbps"
                   and on_disk.data["settings"]["log_level"] == "debug", str(on_disk.data["nodes"]))
        self.check("and the wizard goes on with the state as saved", saved.data == on_disk.data)
        answers.change(wizard._set_setting("final", "DIRECT"))
        other = store.Store()
        other.data["settings"]["default_up"] = "70 Mbps"
        other.save()
        answers.save()
        self.check("a later save makes only the changes since the one before",
                   store.Store().data["settings"]["default_up"] == "70 Mbps"
                   and store.Store().data["settings"]["final"] == "DIRECT")

    def test_kill_switch_prompt(self):
        answers = wizard._Answers(store.Store())
        wizard._step_routing(answers, fresh=True)
        self.check("the wizard asks about the kill switch",
                   any("kill switch" in prompt for prompt in self.asked), str(self.asked))
        self.check("on a first installation Enter switches it on", answers.store.data["settings"]["kill_switch"] is True
                   and len(answers.pending) == 1)
        answers = wizard._Answers(store.Store())
        wizard._step_routing(answers, fresh=False)
        self.check("otherwise Enter keeps its value, which is no change",
                   answers.store.data["settings"]["kill_switch"] is False and answers.pending == [])
        on = store.Store()
        on.data["settings"]["kill_switch"] = True
        answers = wizard._Answers(on)
        self.script = ["", "", "", "n"]
        wizard._step_routing(answers, fresh=False)
        self.check("and 'n' switches it off", answers.store.data["settings"]["kill_switch"] is False)


class SubscriptionPromptTest(ScriptedTest):

    def setUp(self):
        super().setUp()
        self.fetched = []

        def fetch_nodes(url, usage=None):
            self.fetched.append(url)
            usage.update(total=100)
            return [{"type": "hysteria2", "name": "from the subscription", "server": "s.example.com", "port": 443,
                     "password": "p"}], []

        self.patch(subscription, "fetch_nodes", fetch_nodes)

    def test_with_links_the_subscription_is_fetched_once_mihomo_is_up(self):
        answers = wizard._Answers(store.Store())
        self.script = ["y", "https://sub.example.com/x", "", "y", ""]
        sub = wizard._step_nodes(answers)
        self.check("with a pasted link the subscription is not fetched before a proxy runs",
                   self.fetched == [] and sub == ("My subscription", "https://sub.example.com/x"), str(self.fetched))
        self.check("it is added, to be fetched later, and the wizard says so",
                   [s["url"] for s in answers.store.data["subscriptions"]] == ["https://sub.example.com/x"]
                   and "fetched through the proxy once mihomo is up" in self.printed())
        answers.save()
        updated, applied = [], []
        self.patch(subscription, "update", lambda sid: updated.append(sid) or (1, []))
        self.patch(apply, "apply_config", lambda st, restart=True, log=print: applied.append(True) or (True, "ok"))
        wizard._after_start(store.Store(), sub)
        self.check("once mihomo is up the subscription is fetched, through the proxy, and applied",
                   updated == [store.Store().data["subscriptions"][0]["id"]] and applied == [True], str(updated))

    def test_subscription_as_the_only_source(self):
        answers = wizard._Answers(store.Store())
        self.script = ["y", "https://sub.example.com/x", "", "", ""]
        sub = wizard._step_nodes(answers)
        self.check("the wizard says that the first fetch goes out directly from this host, and asks",
                   "directly from this host" in self.printed() and any("directly" in p for p in self.asked),
                   self.printed())
        self.check("Enter fetches it then, with its nodes and figures",
                   self.fetched == ["https://sub.example.com/x"] and sub is None
                   and answers.store.data["subscriptions"][0]["usage"] == {"total": 100}
                   and [n["name"] for n in answers.store.data["nodes"]] == ["from the subscription"])

    def test_direct_fetch_declined(self):
        answers = wizard._Answers(store.Store())
        self.script = ["y", "https://sub.example.com/x", "", "", "n", ""]
        sub = wizard._step_nodes(answers)
        self.check("declined, the wizard asks for a link and leaves the subscription for later",
                   self.fetched == [] and sub == ("My subscription", "https://sub.example.com/x")
                   and [n["name"] for n in answers.store.data["nodes"]] == ["pasted"], str(self.fetched))


class TakeoverTest(ScriptedTest):

    def test_declined_takeover_stops_the_wizard(self):
        open(paths.PIHY2_UNITS[0], "w").close()
        self.patch(host, "is_root", lambda: True)
        self.script = ["n"]
        with self.assertRaises(SystemExit) as stopped:
            wizard._run_wizard()
        self.check("the wizard offers the takeover in place, and declined it stops and names pi-hy2",
                   stopped.exception.code == 1 and any("Take over pi-hy2 in place" in p for p in self.asked)
                   and "pihy2-web.service" in self.printed() and "pihy2 uninstall" in self.printed(),
                   self.printed())


class ExitIpTest(ScriptedTest):

    def test_lookup_that_fails_says_so(self):
        self.patch(health, "current_ip", lambda timeout=8, retries=3: "(lookup failed: timed out)")
        text, found = wizard._exit_ip()
        self.check("a failed lookup says that the address could not be looked up, with the reason",
                   not found and "could not be looked up (timed out)" in text, text)
        self.patch(health, "current_ip", lambda timeout=8, retries=3: "203.0.113.9")
        text, found = wizard._exit_ip()
        self.check("a lookup that works gives the address", found and "203.0.113.9" in text, text)


class FromBackupTest(ScriptedTest):

    def run_install(self, backup_state, yes=True):
        path = support.tmp_path(".json")
        with open(path, "w") as f:
            json.dump(backup_state, f)
        deployed = []
        self.patch(wizard, "setup_logging", lambda *a, **k: None)
        self.patch(host, "is_root", lambda: True)
        self.patch(wizard, "_deploy", lambda answers, take_over=False, ask_questions=True:
                   deployed.append(ask_questions) or answers.store)
        self.patch(wizard, "_after_start", lambda st, sub: None)
        self.patch(wizard, "_verify", lambda st: None)
        wizard.install_from_backup(path, yes=yes)
        return deployed

    def test_backup_with_a_password(self):
        state = support.pihy2_state()
        deployed = self.run_install(state)
        saved = store.Store().data
        self.check("the backup is deployed without a question", deployed == [False] and self.asked == [],
                   str(self.asked))
        self.check("its nodes and its panel password are kept",
                   len(saved["nodes"]) == 2 and store.verify_password(saved["webui"]["password"], "plain-pass")
                   and saved["webui"]["port"] == 9090, str(saved["webui"]))

    def test_backup_without_a_password(self):
        state = support.pihy2_state()
        state["webui"]["password"] = ""
        self.run_install(state)
        password = store.Store().data["webui"]["password"]
        printed = [line for line in self.said if "Access password" in line]
        generated = printed[0].split("Access password: ", 1)[1].replace(wizard.C_OK, "").replace(wizard.C_END, "") \
            if printed else ""
        self.check("a password is generated, stored as a hash and printed",
                   generated and store.verify_password(password, generated), self.printed())

    def test_confirmation_without_yes(self):
        self.script = ["n"]
        deployed = self.run_install(support.pihy2_state(), yes=False)
        self.check("without --yes it asks once, and 'n' changes nothing",
                   deployed == [] and len(self.asked) == 1 and not os.path.exists(store.STATE_FILE))
