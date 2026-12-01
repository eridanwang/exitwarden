"""The panel's rule preview and the server agree on how a rule value is classified.

tests/web/rule_cases.json lists rule values and types with the result that both must give: a
mihomo rule type and value, or an error where saving refuses the value. The preview in
web/js/classify.js is checked against the same cases by tests/web/classify.test.mjs (Node)."""

import json
import os

from tests import support
from exitwarden import config_gen

CASES = os.path.join(support.REPO, "tests", "web", "rule_cases.json")


class RulePreviewCasesTest(support.TestCase):

    def test_server_classifies_every_case_as_the_preview_does(self):
        with open(CASES, encoding="utf-8") as f:
            cases = json.load(f)
        self.assertGreater(len(cases), 50)
        for case in cases:
            name = "%r as %r" % (case["value"], case["type"])
            try:
                got = list(config_gen.classify_rule(case["value"], case["type"]))
            except ValueError as e:
                got = "refused: %s" % e
            if "error" in case:
                self.check(name, isinstance(got, str), "expected a refusal, got %r" % (got,))
            else:
                self.check(name, got == case["rule"], "expected %r, got %r" % (case["rule"], got))
