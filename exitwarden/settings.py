"""Every setting in one table: its name, the kind of value it takes, its default and what it does.

The table is the only list of settings. It gives the defaults of a fresh state (defaults), cleans
a stored settings object when store loads or restores a state (clean), validates a value that the
panel or the command line hands in (validate), and lists the settings for `exitwarden settings`.
A key that is not in the table is not a setting: clean drops it and validate refuses it.
"""

from __future__ import annotations

import collections
import copy
import ipaddress
import re
import types
import urllib.parse

from . import net, notify, rules


class Kind:
    """The values a setting takes. `text` says what they are, for messages and the command line.

    convert: the value in the form it is stored in, or ValueError with the reason;
    check:   a check of a converted value that needs the network, made only for a value that
             differs from the stored one (see validate);
    clean:   a stored value, or the default with a note when it cannot be used;
    parse:   a value typed on the command line, in a form convert takes;
    show:    a value as the command line prints it, in the form parse reads.
    """

    text = ""

    def convert(self, value):
        raise NotImplementedError

    def check(self, value) -> None:
        pass

    def clean(self, value, default):
        try:
            return self.convert(value), ""
        except ValueError:
            return copy.deepcopy(default), "not usable, replaced by the default"

    def parse(self, text: str):
        return text

    def show(self, value) -> str:
        return str(value) if value != "" else '""'

    def _refuse(self):
        raise ValueError(f"it must be {self.text}")


class Bool(Kind):
    """True or false. A string is read by its word: true, 1, yes and on are true, false, 0, no, off
    and the empty string are false, and any other string is refused. bool() would take every
    non-empty string for true, "false" included, and switch the setting on."""

    text = "true or false"
    _WORDS = {"true": True, "1": True, "yes": True, "on": True,
              "false": False, "0": False, "no": False, "off": False, "": False}

    def convert(self, value):
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        if isinstance(value, str) and value.strip().lower() in self._WORDS:
            return self._WORDS[value.strip().lower()]
        self._refuse()

    def show(self, value) -> str:
        return "true" if value else "false"


class Int(Kind):
    """A whole number from `low` to `high`; a string of digits is read as one."""

    def __init__(self, low: int, high: int):
        self.low, self.high = low, high
        self.text = f"a whole number from {low} to {high}"

    def convert(self, value):
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        elif isinstance(value, str) and re.fullmatch(r"\s*[+-]?\d{1,18}\s*", value):
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int):
            self._refuse()
        if not self.low <= value <= self.high:
            self._refuse()
        return value


class Choice(Kind):
    """One of a few words, written exactly as listed."""

    def __init__(self, *choices: str):
        self.choices = choices
        self.text = "one of " + ", ".join(choices)

    def convert(self, value):
        if value not in self.choices:
            self._refuse()
        return value


class Cidr(Kind):
    """An address range, such as the one fake-ip answers come from."""

    text = "an address range in CIDR notation, such as 198.18.0.1/16"

    def convert(self, value):
        if isinstance(value, str):
            try:
                ipaddress.ip_network(value.strip(), strict=False)
                return value.strip()
            except ValueError:
                pass
        self._refuse()


class Bandwidth(Kind):
    """A bandwidth for hysteria2: a number with an optional unit; a bare number means Mbps."""

    text = "a bandwidth such as 50 Mbps"
    _RE = re.compile(r"\d+(?:\.\d+)?\s*(?:[kmgt]?bps)?", re.IGNORECASE)

    def convert(self, value):
        if isinstance(value, int) and not isinstance(value, bool):
            value = str(value)
        if not isinstance(value, str) or not self._RE.fullmatch(value.strip()):
            self._refuse()
        return value.strip()


class Url(Kind):
    """An http(s) URL with a host, or the empty string, which switches what it is for off. With
    `public`, a changed URL must name a host with a public address (net.resolve_public), so that
    a request to it cannot reach the local network."""

    def __init__(self, schemes: tuple, text: str, public: bool = False):
        self.schemes, self.text, self.public = schemes, text, public

    def convert(self, value):
        if not isinstance(value, str):
            self._refuse()
        url = value.strip()
        if not url:
            return ""
        try:
            parts = urllib.parse.urlsplit(url)
            parts.port                           # raises ValueError for a port that is not one
        except ValueError:
            self._refuse()
        if parts.scheme.lower() not in self.schemes or not parts.hostname:
            self._refuse()
        return url

    def check(self, value) -> None:
        if not self.public or not value:
            return
        try:
            net.resolve_public(urllib.parse.urlsplit(value).hostname or "")
        except Exception as e:
            raise ValueError(f"it must resolve to a public address ({e})")


class LoopbackAddress(Kind):
    """host:port of a loopback address. Requests to mihomo's controller carry its secret, so any
    other address would mean SSRF and a leaked secret."""

    text = "a loopback address with a port, such as 127.0.0.1:9090"

    def convert(self, value):
        if isinstance(value, str):
            address = value.strip()
            try:
                parts = urllib.parse.urlsplit("//" + address)
                port = parts.port
            except ValueError:
                self._refuse()
            if (parts.hostname in ("127.0.0.1", "::1", "localhost") and port
                    and not (parts.path or parts.query or parts.fragment or parts.username)):
                return address
        self._refuse()


class DnsServer(Kind):
    """One DNS server in a form that `_valid_dns` accepts, or the empty string."""

    text = "empty or a DNS server such as 192.168.1.1"

    def convert(self, value):
        if isinstance(value, str) and (not value.strip() or _valid_dns(value.strip())):
            return value.strip()
        self._refuse()


class HostPort(Kind):
    """host:port, the host a name or an IP address (an IPv6 address in brackets)."""

    text = "a host and port such as stun.example.com:3478"

    def convert(self, value):
        if isinstance(value, str):
            try:
                parts = urllib.parse.urlsplit("//" + value.strip())
                port = parts.port
            except ValueError:
                self._refuse()
            if (parts.hostname and port and not (parts.path or parts.query or parts.fragment
                                                 or parts.username)):
                return value.strip()
        self._refuse()


class Secret(Kind):
    """The controller secret: any string. store makes a new one when it is empty."""

    text = "a string"

    def convert(self, value):
        if not isinstance(value, str):
            self._refuse()
        return value


class List(Kind):
    """A list of strings, each one checked by `entry_ok` and described by `entry_text`. On the
    command line the entries are separated by commas. A stored list keeps the entries that can be
    used."""

    def __init__(self, entry_ok, entry_text: str, text: str):
        self.entry_ok, self.entry_text, self.text = entry_ok, entry_text, text

    def _entry(self, entry) -> str:
        if not isinstance(entry, str) or not self.entry_ok(entry.strip()):
            raise ValueError(f"{entry!r} is not {self.entry_text}")
        return entry.strip()

    def convert(self, value):
        if not isinstance(value, list):
            self._refuse()
        return [self._entry(entry) for entry in value]

    def clean(self, value, default):
        if not isinstance(value, list):
            return copy.deepcopy(default), "not a list, replaced by the default"
        kept = []
        for entry in value:
            try:
                kept.append(self._entry(entry))
            except ValueError:
                pass
        dropped = len(value) - len(kept)
        if not dropped:
            return kept, ""
        return kept, f"{dropped} unusable entr{'y' if dropped == 1 else 'ies'} dropped"

    def parse(self, text: str):
        return [entry.strip() for entry in text.split(",") if entry.strip()]

    def show(self, value) -> str:
        return ",".join(value) if value else '""'


_DNS_URL_SCHEMES = ("https://", "tls://", "quic://", "h3://", "udp://", "tcp://",
                    "dhcp://", "system://", "rcode://")


def _valid_dns(entry) -> bool:
    """Whether a DNS server entry has a usable form: an IP, IP:port, [IPv6] or [IPv6]:port, a DNS
    URL (DoH, DoT, DoQ and the like), `system` or `dhcp`. A mistyped entry is refused before it
    is saved: rendered into config.yaml it would make every later apply fail."""
    e = str(entry).strip()
    if not e:
        return False
    low = e.lower()
    if low in ("system", "dhcp") or low.startswith(_DNS_URL_SCHEMES):
        return True
    # mihomo accepts an IP with a #interface or #policy suffix (223.5.5.5#en0); it is cut off here.
    e = e.split("#", 1)[0].strip()
    if not e:
        return False
    try:
        if e.startswith("[") and "]" in e:           # [IPv6] or [IPv6]:port
            ipaddress.ip_address(e[1:e.index("]")])
            return True
        if e.count(":") == 1:                          # IPv4:port
            e = e.rsplit(":", 1)[0]
        ipaddress.ip_address(e)                        # a bare IPv4 or IPv6 address
        return True
    except ValueError:
        return False


def _valid_hijack(entry: str) -> bool:
    """A target of the TUN device's DNS hijacking: host:port, the host `any` for every address,
    optionally with tcp:// or udp:// in front (any:53, tcp://any:53, 198.18.0.2:53)."""
    return bool(re.fullmatch(r"(?:(?:tcp|udp)://)?[^\s/,]+:\d{1,5}", entry))


def _valid_probe_url(entry: str) -> bool:
    """An http:// or https:// URL with a host, which mihomo fetches through a node."""
    try:
        parts = urllib.parse.urlsplit(entry)
        parts.port                                   # raises ValueError for a port that is not one
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname) and "," not in entry
class ChatId(Kind):
    """The chat a Telegram message goes to: its number (negative for a group or a channel) or a
    channel's @name; the empty string when there is none."""

    text = "empty, a chat number such as -1001234567890, or a channel such as @mychannel"

    def convert(self, value):
        if isinstance(value, int) and not isinstance(value, bool):
            value = str(value)
        if isinstance(value, str) and re.fullmatch(r"-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31}|", value.strip()):
            return value.strip()
        self._refuse()


BOOL = Bool()
DNS_SERVERS = List(_valid_dns, "a DNS server (use an IP, IP:port, or an https, tls or udp URL)",
                   "a list of DNS servers")

Setting = collections.namedtuple("Setting", "name kind default description")

TABLE = (
    Setting("mixed_port", Int(1, 65535), 7890, "Port of the mixed HTTP and SOCKS5 proxy"),
    Setting("allow_lan", BOOL, False, "Open the mixed proxy port to devices on the local network"),
    Setting("gateway_mode", BOOL, False,
            "Be the gateway of the devices on the local network: allow-lan plus IP forwarding"),
    Setting("log_level", Choice("silent", "error", "warning", "info", "debug"), "warning",
            "How much mihomo logs"),
    Setting("ipv6", BOOL, False, "Proxy IPv6 too; when off, mihomo answers no AAAA queries"),
    Setting("dns_respect_rules", BOOL, True,
            "Send mihomo's own DNS queries through the routing rules (DoH through the proxy)"),
    Setting("tun_stack", Choice("system", "gvisor", "mixed"), "system",
            "Network stack of the TUN device"),
    Setting("tun_dns_hijack", List(_valid_hijack, "a DNS hijack target such as any:53",
                                   "a list of DNS hijack targets such as any:53"), ["any:53"],
            "DNS traffic the TUN device takes over; change or empty it next to Pi-hole or dnsmasq"),
    Setting("tun_auto_redirect", BOOL, True,
            "Redirect traffic into the TUN device with nftables (off next to Docker or firewalld)"),
    Setting("fake_ip_range", Cidr(), "198.18.0.1/16",
            "Addresses that fake-ip DNS answers come from"),
    Setting("dns_nameservers", DNS_SERVERS,
            ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            "DNS servers for the names that go through the proxy"),
    Setting("dns_china", DNS_SERVERS, ["223.5.5.5", "119.29.29.29"],
            "DNS servers for direct traffic and for the addresses of the nodes"),
    Setting("default_up", Bandwidth(), "20 Mbps",
            "Upload bandwidth of a hysteria2 node whose link names none"),
    Setting("default_down", Bandwidth(), "100 Mbps",
            "Download bandwidth of a hysteria2 node whose link names none"),
    Setting("tcp_concurrent", BOOL, True,
            "Dial all addresses of a host at once (faster TCP connects)"),
    Setting("keep_alive_interval", Int(0, 86400), 30,
            "TCP keep-alive interval in seconds (0: mihomo's default)"),
    Setting("keep_alive_idle", Int(0, 86400), 600,
            "TCP keep-alive idle time in seconds (0: mihomo's default)"),
    Setting("disable_proxy_udp", BOOL, False,
            "Carry TCP only: no UDP through a proxy that has the switch (not hysteria2 or tuic)"),
    Setting("auto_interval", Int(30, 86400), 300,
            "Seconds between the latency tests of the AUTO group"),
    Setting("auto_tolerance", Int(0, 10000), 50,
            "Latency difference in ms below which the AUTO group keeps its node"),
    Setting("presets", List(lambda key: key in rules.RULE_PRESETS,
                            "a preset (" + ", ".join(rules.RULE_PRESETS) + ")",
                            "a list of presets (" + ", ".join(rules.RULE_PRESETS) + ")"), [],
            "The enabled routing presets"),
    Setting("final", Choice("PROXY", "DIRECT"), "PROXY", "Policy for traffic that no rule matches"),
    Setting("github_mirror",
            Url(("https",), "empty or an https:// URL (a download mirror prefix)", public=True), "",
            "Download mirror prefix for mihomo (empty: straight from GitHub)"),
    Setting("webhook_url", Url(("http", "https"), "empty or an http:// or https:// URL"), "",
            "Alert webhook: the URL on a public host that alerts are posted to, in the format of "
            "webhook_format (empty: off)"),
    Setting("external_controller", LoopbackAddress(), "127.0.0.1:9090",
            "Address of mihomo's controller, which the panel uses to switch and test nodes"),
    Setting("secret", Secret(), "",
            "Secret of mihomo's controller, made when the state is created"),
    Setting("cloudflared_coexist", BOOL, False,
            "Keep a Cloudflare Tunnel (cloudflared) on this host working next to the TUN device"),
    Setting("kill_switch", BOOL, False,
            "Block all non-LAN traffic while the exit node does not answer"),
    Setting("kill_switch_interval", Int(5, 3600), 30,
            "Seconds between health checks of the exit node"),
    Setting("kill_switch_firewall", BOOL, True,
            "Also block direct traffic while mihomo is not running (nftables)"),
    # Leak protection
    Setting("ipv6_guard", BOOL, True,
            "While IPv6 is not proxied, reject IPv6 to the internet from this host and from gateway "
            "devices (nftables)"),
    Setting("lan_domains", List(rules.domain_name_ok, "a domain name such as lan",
                                "a list of domain names such as lan"),
            ["lan", "home.arpa", "localdomain", "internal"],
            "Domains of the local network: resolved by its resolver, never given fake-ip addresses"),
    Setting("lan_dns", DnsServer(), "",
            "The local network's resolver for the LAN domains (empty: the default gateway)"),
    Setting("fake_ip_filter", List(rules.name_pattern_ok, "a name pattern such as +.example.com",
                                   "a list of name patterns such as +.example.com"),
            ["*.lan", "*.local", "+.pool.ntp.org", "time.*.com"],
            "Names that get their real addresses instead of fake-ip ones (the LAN domains are added)"),
    Setting("hosts", List(rules.hosts_entry_ok, "a name=address entry such as nas.example=192.168.1.5",
                          "a list of name=address entries"), [],
            "Fixed addresses for names, as name=address"),
    Setting("udp_fallback", Choice("front", "reject"), "front",
            "UDP of an exit that cannot carry it: through a node that can (front), or dropped (reject)"),
    Setting("route_exclude", List(rules.excluded_range_ok, "an address range such as 10.8.0.0/16",
                                  "a list of address ranges such as 10.8.0.0/16"), [],
            "Address ranges that bypass the proxy and are reached with this host's own address"),
    Setting("kill_switch_fails", Int(1, 20), 2,
            "Failed checks in a row before the kill switch blocks"),
    Setting("kill_switch_allow_ntp", BOOL, True,
            "Let NTP through the kill switch's firewall, so that the clock can be set"),
    Setting("kill_switch_probe_urls", List(_valid_probe_url, "an http:// or https:// URL",
                                           "a list of http:// or https:// URLs"),
            ["http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"],
            "Test URLs fetched through the exit node; a check fails when none of them answers"),
    Setting("kill_switch_failover", BOOL, False,
            "When the exit node fails, select another node that answers before blocking"),
    Setting("exit_ip_check_minutes", Int(0, 1440), 10,
            "Minutes between the watchdog's exit IP lookups through the proxy (0: off)"),
    Setting("exit_ip_url", Url(("http", "https"), "empty or an http:// or https:// URL"),
            "https://api.ipify.org",
            "Service that answers with the exit IP (empty: https://api.ipify.org)"),
    Setting("expected_exit", List(rules.address_or_range_ok, "an address or range such as 203.0.113.7",
                                  "a list of addresses or ranges"), [],
            "Addresses the exit IP must be in; outside them the kill switch blocks (empty: any)"),
    Setting("stun_server", HostPort(), "stun.l.google.com:19302",
            "STUN server of the leak self-test's UDP exit check, as host:port"),
    # Notifications
    Setting("webhook_format", Choice(*notify.FORMATS), "json",
            "How alerts are posted to the webhook: json, or the API of " + ", ".join(notify.FORMATS[1:])),
    Setting("webhook_events",
            List(lambda event: event in notify.EVENTS, "an event (" + ", ".join(notify.EVENTS) + ")",
                 "a list of events (" + ", ".join(notify.EVENTS) + ")"), list(notify.EVENTS),
            "The events whose alerts are posted to the webhook"),
    Setting("webhook_chat_id", ChatId(), "", "The Telegram chat that alerts go to, with the format telegram"),
)

# The settings by name, read-only.
BY_NAME = types.MappingProxyType({setting.name: setting for setting in TABLE})

# Settings that neither the panel nor `exitwarden settings` shows or sets.
HIDDEN = ("secret",)


def names() -> list:
    """The names of all settings, in the order of the table."""
    return [setting.name for setting in TABLE]


def defaults() -> dict:
    """Every setting with its default, as a fresh copy: a list in it can be changed without
    changing the table or another copy."""
    return {setting.name: copy.deepcopy(setting.default) for setting in TABLE}


def default(name: str):
    """The default of one setting, as a fresh copy."""
    return copy.deepcopy(BY_NAME[name].default)


def clean(stored: dict, repairs: list | None = None) -> dict:
    """A stored settings object with every setting of the table: a value that can be used is
    converted, and a setting that is missing or whose value cannot be used gets its default. A
    key that is not a setting is dropped. What was replaced or dropped goes to `repairs`, one line
    each, when a list is given."""
    out = {}
    for setting in TABLE:
        if setting.name not in stored:
            out[setting.name] = copy.deepcopy(setting.default)
            continue
        out[setting.name], note = setting.kind.clean(stored[setting.name], setting.default)
        if note and repairs is not None:
            repairs.append(f"settings.{setting.name}: {note}")
    if repairs is not None:
        repairs.extend(f"settings.{key}: not a setting, dropped"
                       for key in stored if key not in BY_NAME)
    return out


def validate(name: str, value, current=None):
    """`value`, handed in by the panel or the command line for the setting `name`, in the form it
    is stored in. Raises ValueError with a message that names the setting and the reason.

    A check that needs the network (the public address of the download mirror) is made only when
    the value differs from `current`, the stored one: the panel sends every setting on each save,
    and a mirror that does not resolve at the moment must not block saving the others."""
    setting = BY_NAME.get(name)
    if setting is None:
        raise ValueError(f"Unknown setting: {name}")
    if name in HIDDEN:
        raise ValueError(f"The setting {name} cannot be changed: "
                         "it is made when the state is created")
    try:
        converted = setting.kind.convert(value)
        if converted != current:
            setting.kind.check(converted)
    except ValueError as e:
        raise ValueError(f"Invalid value for {name}: {e}") from None
    return converted


def parse(name: str, text: str):
    """A value for the setting `name` as it is typed on the command line, for validate."""
    return BY_NAME[name].kind.parse(text)


def show(name: str, value) -> str:
    """A value of the setting `name` as the command line prints it."""
    return BY_NAME[name].kind.show(value)
