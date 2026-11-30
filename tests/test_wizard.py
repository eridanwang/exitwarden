"""The deployment wizard's prompts: the download mirror, the offer to take over a pi-hy2 state,
and the bandwidth."""

import json
from unittest import mock

from tests import support
from exitwarden import backup, net, paths, store, wizard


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
