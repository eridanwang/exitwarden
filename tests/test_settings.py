"""The table of settings: the defaults, the kinds of value, cleaning a stored settings object,
validating a value from the panel or the command line, and `exitwarden settings`."""

import contextlib
import io
import json
from unittest import mock

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import backup, net, settings, store
from exitwarden.store import Store


def refusal(name, value, current=None):
    """The message validate gives for `value`, or None when it accepts it."""
    try:
        settings.validate(name, value, current)
    except ValueError as e:
        return str(e)
    return None


def public(host, *rest):
    """A resolver that gives every host a public address."""
    return ["93.184.216.34"]


def unresolvable(host, *rest):
    """A resolver that knows no host."""
    raise ValueError("The host name cannot be resolved")


class TableTest(support.TestCase):

    def test_defaults(self):
        first, second = settings.defaults(), settings.defaults()
        self.check("the defaults name every setting of the table, in its order", list(first) == settings.names())
        first["dns_china"].append("192.0.2.1")
        self.check("each call gives lists of its own",
                   "192.0.2.1" not in second["dns_china"] and "192.0.2.1" not in settings.default("dns_china"))
        for setting in settings.TABLE:
            self.check(f"the default of {setting.name} is a value of its kind",
                       setting.kind.convert(setting.default) == setting.default, repr(setting.default))
            self.check(f"{setting.name} has a description", bool(setting.description.strip()))
        self.check("names are unique", len(set(settings.names())) == len(settings.TABLE))

    def test_booleans(self):
        for value, want in ((True, True), (False, False), (1, True), (0, False), ("true", True), (" Yes ", True),
                            ("on", True), ("1", True), ("false", False), ("0", False), ("no", False),
                            ("OFF", False), ("", False)):
            self.check(f"{value!r} is {want}", settings.validate("kill_switch", value) is want)
        for value in ("maybe", 2, None, [], "falsy"):
            self.check(f"{value!r} is no boolean", "kill_switch" in (refusal("kill_switch", value) or ""))

    def test_whole_numbers_with_a_range(self):
        for value, want in ((5, 5), (3600, 3600), ("30", 30), (" 45 ", 45), (30.0, 30)):
            self.check(f"{value!r} is {want}", settings.validate("kill_switch_interval", value) == want)
        for value in (4, 3601, 0, -5, "abc", "1e3", 30.5, True, None, "99999999999999999999999"):
            message = refusal("kill_switch_interval", value)
            self.check(f"{value!r} is refused, with the range", message is not None and "5 to 3600" in message,
                       str(message))
        self.check("a keep-alive of 0 leaves mihomo's default", settings.validate("keep_alive_interval", 0) == 0)
        self.check("a port is 1 to 65535",
                   refusal("mixed_port", 0) and refusal("mixed_port", 65536) and not refusal("mixed_port", 7891))

    def test_choices(self):
        self.check("a TUN stack is accepted as it is", settings.validate("tun_stack", "gvisor") == "gvisor")
        for name, value in (("tun_stack", "lwip"), ("tun_stack", "GVISOR"), ("log_level", "verbose"),
                            ("log_level", 3), ("final", "REJECT")):
            message = refusal(name, value)
            self.check(f"{name} {value!r} is refused, with the choices",
                       message is not None and name in message and "one of" in message, str(message))
        self.check("the fallback is PROXY or DIRECT", settings.validate("final", "DIRECT") == "DIRECT")

    def test_texts(self):
        self.check("a fake-ip range is a CIDR, stored without blanks",
                   settings.validate("fake_ip_range", " 198.18.0.1/16 ") == "198.18.0.1/16")
        for value in ("", "198.18.0.1/40", "not a range", 16):
            self.check(f"fake-ip range {value!r} is refused", refusal("fake_ip_range", value) is not None)
        for value in ("50 Mbps", "100", "1.5 Gbps", "800 kbps", 50):
            self.check(f"bandwidth {value!r} is accepted", refusal("default_up", value) is None)
        for value in ("fast", "", " Mbps", "50 Mbs"):
            self.check(f"bandwidth {value!r} is refused", refusal("default_up", value) is not None)
        for value in ("", "https://hooks.example.com/alert?k=1", "http://hooks.example.com:8080/x"):
            self.check(f"webhook {value!r} is accepted", refusal("webhook_url", value) is None)
        for value in ("ftp://hooks.example.com/", "http://", "hooks.example.com", "https://h.example.com:99999/"):
            self.check(f"webhook {value!r} is refused", refusal("webhook_url", value) is not None)

    def test_controller_address(self):
        for value in ("127.0.0.1:9090", "[::1]:9090", "localhost:9091", " 127.0.0.1:9090 "):
            self.check(f"{value!r} is a loopback address", refusal("external_controller", value) is None)
        for value in ("0.0.0.0:9090", "192.168.1.5:9090", "127.0.0.1", "http://127.0.0.1:9090",
                      "127.0.0.1:9090/x", "127.0.0.1:99999", "127.0.0.1:0", "user@127.0.0.1:9090", 9090):
            message = refusal("external_controller", value)
            self.check(f"{value!r} is refused", message is not None and "loopback" in message, str(message))

    def test_lists(self):
        servers = ["1.1.1.1", "1.1.1.1:53", "[2001:db8::1]:53", "2001:db8::1", "https://dns.example/dns-query",
                   "tls://1.1.1.1", "system", "dhcp", "223.5.5.5#en0"]
        self.check("DNS servers of every form are accepted", settings.validate("dns_china", servers) == servers)
        message = refusal("dns_nameservers", ["1.1.1.1", "dnsserver"])
        self.check("a DNS server that is none is named in the refusal",
                   message is not None and "dns_nameservers" in message and "'dnsserver'" in message, str(message))
        self.check("a DNS list must be a list", refusal("dns_china", "1.1.1.1") is not None)
        self.check("an empty DNS list is accepted (the generator uses the defaults then)",
                   settings.validate("dns_nameservers", []) == [])
        self.check("DNS hijack targets", settings.validate("tun_dns_hijack", ["any:53", "tcp://any:53", "198.18.0.2:53"])
                   == ["any:53", "tcp://any:53", "198.18.0.2:53"] and settings.validate("tun_dns_hijack", []) == [])
        self.check("a DNS hijack target needs a port", refusal("tun_dns_hijack", ["any"]) is not None)
        self.check("presets are the keys of the presets",
                   settings.validate("presets", ["ads", "google"]) == ["ads", "google"]
                   and "'nope'" in (refusal("presets", ["ads", "nope"]) or ""))

    def test_download_mirror(self):
        self.patch(net, "resolve_public", public)
        self.check("an https mirror on a public host is accepted",
                   settings.validate("github_mirror", "https://mirror.example/") == "https://mirror.example/")
        self.check("an empty mirror means GitHub", settings.validate("github_mirror", "") == "")
        self.check("a plain http mirror is refused", "https" in (refusal("github_mirror", "http://mirror.example/") or ""))
        self.patch(net, "resolve_public", unresolvable)
        message = refusal("github_mirror", "https://mirror.example/")
        self.check("a changed mirror whose host has no public address is refused",
                   message is not None and "public address" in message, str(message))
        self.check("the stored mirror is not looked up again",
                   refusal("github_mirror", "https://mirror.example/", "https://mirror.example/") is None)

    def test_unknown_and_hidden_settings(self):
        self.check("a key that is not a setting is refused", refusal("nope", 1) == "Unknown setting: nope")
        self.check("the controller secret is not set this way", "secret" in (refusal("secret", "x") or ""))

    def test_clean(self):
        repairs = []
        cleaned = settings.clean({"mixed_port": "7891", "kill_switch": "false", "log_level": "verbose",
                                  "dns_china": ["1.1.1.1", "not a server", 5], "presets": "ads",
                                  "external_controller": "0.0.0.0:9090", "no_such_setting": 1}, repairs)
        self.check("every setting is there, and nothing else", list(cleaned) == settings.names())
        self.check("a value that can be read is converted",
                   cleaned["mixed_port"] == 7891 and cleaned["kill_switch"] is False)
        self.check("a value that cannot be used gets the default",
                   cleaned["log_level"] == "warning" and cleaned["presets"] == []
                   and cleaned["external_controller"] == "127.0.0.1:9090")
        self.check("a list keeps the entries that can be used", cleaned["dns_china"] == ["1.1.1.1"])
        self.check("a missing setting gets its default", cleaned["dns_nameservers"] == settings.default("dns_nameservers"))
        named = {line.split(":")[0] for line in repairs}
        self.check("what was replaced or dropped is reported, one line each",
                   named == {"settings.log_level", "settings.presets", "settings.external_controller",
                             "settings.dns_china", "settings.no_such_setting"}, str(repairs))

    def test_command_line_values(self):
        self.check("a list is typed with commas", settings.parse("dns_china", "1.1.1.1, 8.8.8.8,") == ["1.1.1.1", "8.8.8.8"])
        self.check("an empty list is typed as nothing", settings.parse("presets", "") == [])
        self.check("other values are passed on as typed", settings.parse("kill_switch", "yes") == "yes")
        self.check("values are printed the way they are typed",
                   settings.show("kill_switch", True) == "true" and settings.show("dns_china", ["a", "b"]) == "a,b"
                   and settings.show("webhook_url", "") == '""' and settings.show("presets", []) == '""'
                   and settings.show("mixed_port", 7890) == "7890")


class StoreTest(support.TestCase):

    def test_load_and_restore_clean_the_settings(self):
        path = support.tmp_path()
        with open(path, "w") as f:
            json.dump({"nodes": [], "settings": {"kill_switch_interval": "15", "log_level": "verbose", "foo": 1}}, f)
        loaded = Store(path).data["settings"]
        self.check("a load converts, replaces and drops",
                   loaded["kill_switch_interval"] == 15 and loaded["log_level"] == "warning" and "foo" not in loaded)
        ok, message = backup.restore_state({"nodes": [], "settings": {"tun_stack": "lwip", "bar": 2}}, path)
        restored = Store(path).data["settings"]
        self.check("a restore cleans the same way",
                   ok and restored["tun_stack"] == "system" and "bar" not in restored, message)

    def test_only_settings_are_written(self):
        st = Store(support.tmp_path())
        secret = st.data["settings"]["secret"]
        st.set_settings({"kill_switch": True, "secret": "taken", "no_such_setting": 1})
        self.check("set_settings writes settings of the table only, and never the secret",
                   st.data["settings"]["kill_switch"] is True and st.data["settings"]["secret"] == secret
                   and "no_such_setting" not in st.data["settings"])


class PanelSettingsTest(PanelTest):

    def put(self, sent, **extra):
        """PUT /api/settings with `sent` as the settings; returns (status, body, stored settings)."""
        body = dict(extra, settings=sent)
        status, text = request(self.port, "PUT", "/api/settings", self.auth, body=body)
        return status, text, Store(self.path).data["settings"]

    def setUp(self):
        super().setUp()
        self.port, self.path, status, self.auth = self.serve_two_nodes()

    def test_what_the_panel_sends(self):
        """The settings page sends every setting it shows, as it read them, on each save."""
        shown = json.loads(request(self.port, "GET", "/api/state", self.auth)[1])["settings"]
        sent = dict(shown, kill_switch=True, dns_china=["223.5.5.5", "119.29.29.29", "1.1.1.1"], log_level="info",
                    default_up="50 Mbps", external_controller="")
        status, body, stored = self.put(sent)
        self.check("the settings page can save what it shows", status == 200, body)
        self.check("the values are stored",
                   stored["kill_switch"] is True and stored["dns_china"][-1] == "1.1.1.1"
                   and stored["log_level"] == "info" and stored["default_up"] == "50 Mbps")
        self.check("an emptied controller field keeps the stored address",
                   stored["external_controller"] == "127.0.0.1:9090")
        status, body, stored = self.put({"final": "DIRECT", "presets": ["ads"]})
        self.check("the routing page saves the fallback and the presets",
                   status == 200 and stored["final"] == "DIRECT" and stored["presets"] == ["ads"], body)
        status, body, _ = self.put({}, sub_interval_hours=6)
        self.check("the subscription interval is saved with the settings",
                   status == 200 and Store(self.path).data["sub_interval_hours"] == 6, body)

    def test_first_invalid_value_is_refused(self):
        status, body, stored = self.put({"kill_switch": True, "kill_switch_interval": 1, "tun_stack": "lwip"})
        self.check("the first invalid value is refused with its reason",
                   status == 400 and "kill_switch_interval" in body and "5 to 3600" in body, body)
        self.check("nothing is saved", stored["kill_switch"] is False and stored["kill_switch_interval"] == 30)

    def test_key_that_is_not_a_setting(self):
        for sent in ({"no_such_setting": 1}, {"secret": "mine"}, {"mux_enabled": True}):
            status, body, stored = self.put(sent)
            self.check(f"{list(sent)[0]} is refused", status == 400 and list(sent)[0] in body, body)
        status, body, stored = self.put(["not", "an", "object"])
        self.check("settings that are not an object are refused", status == 400, body)

    def test_checks_of_the_settings_page(self):
        """What the settings page could always not save, and booleans given as text."""
        self.patch(net, "resolve_public", unresolvable)
        for sent, word in (({"external_controller": "192.168.1.5:9090"}, "loopback"),
                           ({"dns_nameservers": ["1.1.1.1", "dnsserver"]}, "dnsserver"),
                           ({"fake_ip_range": "198.18.0.1/40"}, "fake_ip_range"),
                           ({"tun_stack": "lwip"}, "tun_stack"), ({"log_level": "verbose"}, "log_level"),
                           ({"gateway_mode": "maybe"}, "gateway_mode"),
                           ({"kill_switch_interval": 3601}, "kill_switch_interval"),
                           ({"github_mirror": "http://mirror.example/"}, "https"),
                           ({"github_mirror": "https://mirror.example/"}, "public address")):
            status, body, stored = self.put(sent)
            self.check(f"{sent} is refused", status == 400 and word in body, body)
        status, body, stored = self.put({"gateway_mode": "false", "ipv6": "yes", "tun_auto_redirect": "off"})
        self.check("booleans given as text are converted",
                   status == 200 and stored["gateway_mode"] is False and stored["ipv6"] is True
                   and stored["tun_auto_redirect"] is False, body)


class CommandTest(support.TestCase):

    def run_settings(self, *argv):
        """Run `exitwarden settings ARGV`; returns (exit code, output)."""
        out, code = io.StringIO(), 0
        with contextlib.redirect_stdout(out):
            try:
                args = cli.build_parser().parse_args(["settings", *argv])
                args.func(args)
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue()

    def test_list_and_show(self):
        Store().save()
        code, out = self.run_settings()
        lines = out.splitlines()
        self.check("every setting but the secret is listed with its value and description",
                   code == 0 and [line.split(" = ")[0] for line in lines[::2]]
                   == [name for name in settings.names() if name != "secret"]
                   and "kill_switch_interval = 30" in lines and "secret" not in out, out)
        code, out = self.run_settings("dns_china")
        self.check("one setting is shown with its kind and default",
                   code == 0 and out.startswith("dns_china = 223.5.5.5,119.29.29.29\n")
                   and "a list of DNS servers" in out and "default: 223.5.5.5,119.29.29.29" in out, out)

    def test_change(self):
        code, out = self.run_settings("kill_switch_interval", "10")
        self.check("a valid value is stored, and the command says how it takes effect",
                   code == 0 and Store().data["settings"]["kill_switch_interval"] == 10
                   and "exitwarden apply" in out, out)
        code, out = self.run_settings("dns_china", "1.1.1.1,8.8.8.8")
        self.check("a list is given with commas", code == 0 and Store().data["settings"]["dns_china"]
                   == ["1.1.1.1", "8.8.8.8"], out)
        code, out = self.run_settings("presets", "")
        self.check("an empty list", code == 0 and Store().data["settings"]["presets"] == [], out)
        code, out = self.run_settings("kill_switch_interval", "1")
        self.check("an invalid value is refused with its reason and not stored",
                   code == 1 and "5 to 3600" in out and Store().data["settings"]["kill_switch_interval"] == 10, out)

    def test_names_that_cannot_be_used(self):
        Store().save()
        secret = Store().data["settings"]["secret"]
        for argv in (("no_such_setting",), ("secret",), ("secret", "mine")):
            code, out = self.run_settings(*argv)
            self.check(f"settings {' '.join(argv)} is refused", code == 1 and argv[0] in out, out)
        self.check("the secret stays", Store().data["settings"]["secret"] == secret)

    def test_mirror_is_looked_up_when_it_changes(self):
        with mock.patch.object(net, "resolve_public", unresolvable):
            code, out = self.run_settings("github_mirror", "https://mirror.example/")
        self.check("a mirror without a public address is refused", code == 1 and "public address" in out, out)
        with mock.patch.object(net, "resolve_public", public):
            code, out = self.run_settings("github_mirror", "https://mirror.example/")
        self.check("one with a public address is stored",
                   code == 0 and Store().data["settings"]["github_mirror"] == "https://mirror.example/", out)
