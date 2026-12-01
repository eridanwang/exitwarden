"""The config as text: values that must not break or extend the YAML, and the redacted form for
previews."""

from tests import support
from exitwarden import config_gen, yaml_out

# Names with YAML syntax in them and names of mihomo's own groups, a password with characters that
# mean something in YAML and in URLs, and a rule value that tries to add keys of its own.
NODES = [
    {"id": "n1", "type": "hysteria2", "name": 'weird: #n "q\' {b}',
     "server": "1.2.3.4", "port": 443, "password": "p:a#s s/+w@rd"},
    {"id": "n2", "type": "vless", "name": "PROXY", "server": "2001:db8::1", "port": 8443,
     "uuid": "uuidsecretZ", "tls": True, "network": "ws", "ws_path": "/p", "ws_host": "a.com"},
    {"id": "n3", "type": "ss", "name": "AUTO", "server": "e.com", "port": 8388,
     "cipher": "aes-256-gcm", "password": "pw"},
]
RULES = [{"value": "*.cn", "policy": "DIRECT", "type": "auto"},
         {"value": 'evil"\ninjected: true\nrules: [x]', "policy": "PROXY", "type": "domain"}]

# Characters that JSON leaves as they are and a YAML reader rejects or reads as something else.
UNSAFE_CHARACTERS = (("DEL", "\x7f"), ("a C1 control", "\x90"), ("NEL", "\x85"),
                     ("a line separator", "\u2028"), ("a byte-order mark", "\ufeff"), ("U+FFFE", "\ufffe"))


def rendered():
    return config_gen.render(NODES, RULES, support.settings(secret="deadbeefcafe"))


class YamlTextTest(support.TestCase):

    def test_untidy_values_render(self):
        text = rendered()
        self.check("render returns text", bool(text) and "proxies:" in text)

    @support.needs_pyyaml
    def test_values_stay_values(self):
        """No name, password or rule value changes the structure of the document."""
        doc = support.pyyaml.safe_load(rendered())
        self.check("output parses as YAML", isinstance(doc, dict))
        self.check("no top-level YAML injection", "injected" not in doc)
        self.check("rules stays a list", isinstance(doc.get("rules"), list))
        self.check("all 3 proxies present", len(doc.get("proxies", [])) == 3, str(len(doc.get("proxies", []))))
        self.check("reserved name PROXY renamed", all(p["name"] != "PROXY" for p in doc["proxies"]))
        hysteria2 = [p for p in doc["proxies"] if p["type"] == "hysteria2"][0]
        self.check("special-char password intact",
                   hysteria2["password"] == "p:a#s s/+w@rd", repr(hysteria2["password"]))

    def test_unsafe_character_in_a_name_is_escaped(self):
        for label, character in UNSAFE_CHARACTERS:
            text = config_gen.render([support.node(name="a%sb" % character)], [], support.settings())
            self.check(f"{label} in a name is written as an escape", character not in text)

    @support.needs_pyyaml
    def test_escaped_character_reads_back(self):
        for label, character in UNSAFE_CHARACTERS:
            text = config_gen.render([support.node(name="a%sb" % character)], [], support.settings())
            self.check(f"{label} in a name reads back unchanged",
                       support.pyyaml.safe_load(text)["proxies"][0]["name"] == "a%sb" % character)

    def test_lone_surrogate_in_a_name(self):
        """Half of a surrogate pair cannot be written as UTF-8; the config text still can."""
        self.check("a lone surrogate does not break rendering",
                   bool(config_gen.render([support.node(name="a\ud800b")], [], support.settings())
                        .encode("utf-8")))

    def test_keys(self):
        """A key is written bare only when a YAML reader takes it as plain text."""
        self.check("key ending in a newline is quoted",
                   yaml_out.to_yaml({"o": {"mode\n": "x"}}) == 'o:\n  "mode\\n": "x"',
                   repr(yaml_out.to_yaml({"o": {"mode\n": "x"}})))
        self.check("keys a YAML reader would retype are quoted",
                   yaml_out.to_yaml({"o": {"7": 1, "true": 2, "Host": 3}})
                   == 'o:\n  "7": 1\n  "true": 2\n  Host: 3')


class RedactionTest(support.TestCase):

    def test_credentials_are_masked(self):
        redacted = config_gen.redact_secrets(rendered())
        self.check("password redacted", "p:a#s s/+w@rd" not in redacted)
        self.check("uuid redacted", "uuidsecretZ" not in redacted)
        self.check("clash secret redacted", "deadbeefcafe" not in redacted)
        self.check("mask present", "******" in redacted)
        self.check("non-secret field intact (server)", "1.2.3.4" in redacted)

    @support.needs_pyyaml
    def test_redacted_text_is_yaml(self):
        self.check("redacted still valid YAML",
                   isinstance(support.pyyaml.safe_load(config_gen.redact_secrets(rendered())), dict))

    def test_user_name_of_a_chained_exit_is_masked(self):
        redacted = config_gen.redact_secrets(config_gen.render([
            {"id": "n1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080,
             "username": "secretuser", "password": "pw", "dialer_proxy": "n0"},
            {"id": "n0", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "fp"},
        ], [], support.settings()))
        self.check("socks5 username redacted", "secretuser" not in redacted)
