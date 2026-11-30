"""Reading the YAML of Clash subscriptions: yaml_lite, and the nodes the parser makes of it."""

import json

from tests import support
from exitwarden import parser, yaml_lite

# A subscription with block mappings, a nested mapping and a flow mapping.
SUBSCRIPTION = """proxies:
  - name: a
    type: ss
    server: a.com
    port: 8388
    cipher: aes-256-gcm
    password: "p#1"
  - name: b
    type: vmess
    server: b.com
    port: 443
    uuid: bb
    network: ws
    ws-opts:
      path: /x
      headers: {Host: h.com}
"""

# Escape sequences in double quotes, and unquoted values that look like numbers where a node
# needs text: a password with leading zeros, a short id that reads as a float, one of only zeros.
ESCAPES_AND_NUMBER_LIKE_TEXT = r'''proxies:
  - name: "\U0001F1ED\U0001F1F0 \u9999\u6E2F 01"
    type: trojan
    server: a.example.com
    port: 443
    password: "tab\there\x21"
  - name: zero
    type: trojan
    server: b.example.com
    port: 443
    password: 0123456
  - name: reality
    type: vless
    server: c.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    reality-opts: {public-key: PUBKEY, short-id: 12e4}
  - {name: r2, type: vless, server: d.example.com, port: 443, uuid: u, reality-opts: {public-key: K, short-id: 00000000}}
'''


class ClashYamlTest(support.TestCase):

    def test_nested_and_flow_mappings(self):
        doc = yaml_lite.load(SUBSCRIPTION)
        self.check("yaml_lite proxies count", len(doc["proxies"]) == 2, str(doc))
        self.check("yaml_lite nested header", doc["proxies"][1]["ws-opts"]["headers"]["Host"] == "h.com")
        nodes, errors = parser.parse_clash_yaml(SUBSCRIPTION)
        self.check("parse_clash_yaml nodes", len(nodes) == 2, f"{len(nodes)} {errors}")

    @support.needs_pyyaml
    def test_document_reads_as_pyyaml_reads_it(self):
        doc = yaml_lite.load(SUBSCRIPTION)
        self.check("yaml_lite agrees with PyYAML", doc == support.pyyaml.safe_load(SUBSCRIPTION), str(doc))

    def test_block_scalar(self):
        """A literal block scalar keeps the indentation of its lines relative to its first line."""
        doc = yaml_lite.load("root:\n  text: |\n    line1\n      indented2\n    line3\n")
        self.check("block scalar keeps relative indent",
                   doc["root"]["text"] == "line1\n  indented2\nline3", repr(doc["root"]["text"]))

    def test_escapes_and_number_like_text(self):
        nodes, errors = parser.parse_clash_yaml(ESCAPES_AND_NUMBER_LIKE_TEXT)
        self.check("all four proxies read", len(nodes) == 4, str(errors))
        # The expected name is non-ASCII on purpose: the escapes of the document stand for a flag
        # and two Chinese characters, and decoding them has to give exactly these.
        self.check("escapes in double quotes decoded",
                   nodes[0]["name"] == "\U0001F1ED\U0001F1F0 香港 01" and nodes[0]["password"] == "tab\there!",
                   repr((nodes[0]["name"], nodes[0]["password"])))
        self.check("unquoted password keeps leading zeros",
                   nodes[1]["password"] == "0123456", repr(nodes[1]["password"]))
        self.check("short-id that looks like a float stays text",
                   nodes[2]["reality_sid"] == "12e4", repr(nodes[2]["reality_sid"]))
        self.check("all-zero short-id stays text",
                   nodes[3]["reality_sid"] == "00000000", repr(nodes[3]["reality_sid"]))
        self.check("port is still a number", nodes[0]["port"] == 443 and type(nodes[0]["port"]) is int)
        self.check("nodes from YAML are JSON-serialisable", bool(json.dumps(nodes)))

    def test_surrogate_pair_written_as_two_escapes(self):
        """A character outside the basic plane may be written as two escapes, as JSON writes it."""
        self.check("surrogate pair written as two escapes",
                   yaml_lite.load(r'a: "\ud83c\udded"')["a"] == "\U0001F1ED")
