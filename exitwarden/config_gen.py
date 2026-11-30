"""Generates mihomo's config.yaml from the nodes, the routing rules and the settings.

Design notes:
  * No PyYAML: a minimal YAML serializer is built in. Strings are written with JSON escaping
    (a JSON string is a valid YAML double-quoted scalar), so characters such as / and + in a
    password are safe.
  * The rules that send private address ranges direct always come first, so that SSH and LAN
    access are never cut off by the proxy.
  * Routing rules may use wildcards. A rule's type is detected from its value (suffix, keyword,
    wildcard, IP-CIDR) or given explicitly (also exact domain, GEOIP, GEOSITE, process name).
  * With two or more nodes there are two proxy groups: PROXY (manual selection) and AUTO
    (automatic selection by latency test).
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import urllib.parse

# Default settings; store uses them as its template.
DEFAULT_SETTINGS = {
    "mixed_port": 7890,
    "allow_lan": False,
    "gateway_mode": False,           # gateway mode: allow-lan plus IP forwarding
    "log_level": "warning",          # silent/error/warning/info/debug
    "ipv6": False,
    "dns_respect_rules": False,      # DNS queries follow the routing rules (DoH via the proxy)
    "tun_stack": "system",           # system/gvisor/mixed
    "tun_dns_hijack": ["any:53"],    # hijacked DNS; change or empty on a Pi-hole/dnsmasq conflict
    "tun_auto_redirect": True,       # nftables redirect (off: no nft, or Docker/firewalld conflict)
    "fake_ip_range": "198.18.0.1/16",
    "dns_nameservers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    "dns_china": ["223.5.5.5", "119.29.29.29"],
    "default_up": "20 Mbps",
    "default_down": "100 Mbps",
    "tcp_concurrent": True,          # try all addresses of a host at once (faster TCP connects)
    "keep_alive_interval": 30,       # TCP keep-alive interval, seconds (0: mihomo's default)
    "keep_alive_idle": 600,          # TCP keep-alive idle time, seconds (0: mihomo's default)
    "mux_enabled": False,            # multiplex vmess/vless/trojan connections (some sites break)
    "disable_proxy_udp": False,      # force TCP: udp:false where it applies (not hysteria2/tuic)
    "auto_interval": 300,            # seconds between latency tests of the AUTO group
    "auto_tolerance": 50,            # tolerance of the AUTO group, in ms
    "presets": [],                   # keys of the enabled rule presets
    "final": "PROXY",                # fallback policy: PROXY or DIRECT
    "github_mirror": "",             # download mirror prefix for mihomo, https:// (empty: GitHub)
    "webhook_url": "",               # alert webhook: JSON POST to a public http(s) URL (empty: off)
    "external_controller": "127.0.0.1:9090",  # controller the panel uses to switch and test nodes
    "secret": "",                    # controller secret (random, set when the state is created)
    "cloudflared_coexist": False,    # keep a Cloudflare Tunnel (cloudflared) on this host working next to the TUN
    "kill_switch": False,            # block all non-LAN traffic while the exit node is unreachable
    "kill_switch_interval": 30,      # seconds between exit-node health checks
    "kill_switch_firewall": True,    # also block direct traffic while mihomo itself is not running (nftables)
}

# Kill switch: the selector that gates all non-LAN traffic, the firewall mark carried by mihomo's
# own connections, and the TUN device name the firewall rules refer to (mihomo's default on Linux).
KILL_SWITCH_GROUP = "KILL-SWITCH"
GUARD_MARK = 0x7068
TUN_DEVICE = "Meta"

# Ranges that always go direct, which keeps SSH working. Their rules precede every user rule.
_SAFE_DIRECT_CIDRS = [
    "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
]

# Edge ranges of Cloudflare Tunnel (cloudflared), sent direct when `cloudflared_coexist` is on.
# cloudflared discovers its edge with its own DNS resolver, which bypasses /etc/hosts; under
# fake-ip hijacking it gets a fake IP and the tunnel enters the proxy, where the TLS handshake to
# port 7844 is so unreliable (EOF, timeouts) that the tunnel keeps reconnecting. cfg["hosts"]
# gives it the real edge IPs, and these ranges send the traffic to those IPs direct.
_EDGE_DIRECT_CIDRS = ["198.41.192.0/24", "198.41.200.0/24"]
EDGE_PORT = 7844                 # cloudflared connects to the edge on this port, over TCP and UDP

# argotunnel edge discovery names -> real edge IPs (anycast and stable; the two regions back each
# other up).
_EDGE_HOSTS = {
    "region1.v2.argotunnel.com": "198.41.192.167",
    "region2.v2.argotunnel.com": "198.41.200.13",
}

# Rule presets: key -> (name, description, [mihomo rule lines]). GEOSITE and GEOIP need geodata
# files, which mihomo downloads at run time (through the proxy), so presets are best enabled once
# deployment is complete.
RULE_PRESETS = {
    "ads":      ("Ad blocking", "Reject advertising and tracking domains",
                 ["GEOSITE,category-ads-all,REJECT"]),
    "streaming": ("Streaming through the proxy",
                  "Netflix, YouTube, Disney and others always go through the proxy",
                  ["GEOSITE,netflix,PROXY", "GEOSITE,youtube,PROXY", "GEOSITE,disney,PROXY",
                   "GEOSITE,bahamut,PROXY", "GEOSITE,hbo,PROXY", "GEOSITE,spotify,PROXY"]),
    "google":   ("Google through the proxy", "All Google services go through the proxy",
                 ["GEOSITE,google,PROXY"]),
    "telegram": ("Telegram through the proxy",
                 "Telegram domains and IP ranges go through the proxy",
                 ["GEOIP,telegram,PROXY,no-resolve", "GEOSITE,telegram,PROXY"]),
    "apple_cn": ("Apple China services direct", "Apple's China-region resources go direct",
                 ["GEOSITE,apple-cn,DIRECT"]),
    "cn_direct": ("Mainland China direct (IP and domain)",
                  "Mainland China IP ranges and domains go direct (broader than the default rule)",
                  ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT"]),
}
# Order of application (earlier wins): reject, then through the proxy, then direct.
_PRESET_ORDER = ["ads", "streaming", "google", "telegram", "apple_cn", "cn_direct"]


def expand_presets(enabled) -> list[str]:
    """The mihomo rule lines of the enabled preset keys, in priority order, without duplicates."""
    # A value that is not a list, tuple or set (a string or number from a hand-edited state or a
    # wrong API call) counts as no presets.
    if not isinstance(enabled, (list, tuple, set)):
        enabled = []
    enabled = set(enabled)
    out, seen = [], set()
    for key in _PRESET_ORDER:
        if key in enabled and key in RULE_PRESETS:
            for line in RULE_PRESETS[key][2]:
                if line not in seen:
                    seen.add(line)
                    out.append(line)
    return out


# ---------------------------------------------------------------- YAML serialization
def _yaml_scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    return _yaml_quote(str(v))


# Characters json.dumps leaves as they are but a YAML reader rejects (DEL, C1 controls, U+FFFE,
# U+FFFF), reads as a line break (NEL, LS, PS) or as a byte-order mark. They are written as escapes.
_YAML_UNSAFE_RE = re.compile("[\x7f-\x9f  ﻿￾￿]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _yaml_quote(s: str) -> str:
    """A string as a YAML double-quoted scalar. A JSON string is one, once the characters above
    are escaped; a lone surrogate cannot be encoded as UTF-8 and becomes U+FFFD."""
    out = json.dumps(_SURROGATE_RE.sub("�", s), ensure_ascii=False)
    return _YAML_UNSAFE_RE.sub(lambda m: "\\u%04x" % ord(m.group()), out)


_SAFE_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]*")
_YAML_WORDS = {"true", "false", "yes", "no", "on", "off", "null", "y", "n"}


def _yaml_key(k) -> str:
    """A dict key as it is written to YAML: an ordinary key bare, an unsafe one (with ':', '#' or
    whitespace, or empty) quoted and escaped. Keys such as those of plugin-opts come from
    untrusted subscriptions and may hold special characters, which would otherwise make the YAML
    invalid or inject into it.
    A key is written bare only when a YAML reader takes it as a plain string: it starts with a
    letter and is not a boolean or null word."""
    k = str(k)
    if _SAFE_KEY_RE.fullmatch(k) and k.lower() not in _YAML_WORDS:
        return k
    return _yaml_quote(k)


def to_yaml(data, indent: int = 0) -> str:
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(data, dict):
        for k, v in data.items():
            key = _yaml_key(k)
            if isinstance(v, dict) and v:
                lines.append(f"{pad}{key}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, list) and v:
                lines.append(f"{pad}{key}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, (dict, list)):  # empty container; _yaml_scalar would quote it
                lines.append(f"{pad}{key}: {'{}' if isinstance(v, dict) else '[]'}")
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(v)}")
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item:
                # A dict in a list: its first key follows '- ' and the others align with it.
                inner = to_yaml(item, indent + 1)
                inner_lines = inner.split("\n")
                first = inner_lines[0][len(pad) + 2:]
                lines.append(f"{pad}- {first}")
                lines.extend(inner_lines[1:])
            elif isinstance(item, list) and item:
                lines.append(f"{pad}-")
                lines.append(to_yaml(item, indent + 1))
            elif isinstance(item, (dict, list)):  # empty container; _yaml_scalar would quote it
                lines.append(f"{pad}- {'{}' if isinstance(item, dict) else '[]'}")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
    return "\n".join(lines)


# ---------------------------------------------------------------- rule classification
def _is_ip_or_cidr(value: str):
    try:
        if "/" in value:
            return ipaddress.ip_network(value, strict=False)
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def classify_rule(value: str, rtype: str = "auto") -> tuple[str, str]:
    """A user rule's value and type as (mihomo rule type, normalized value), for example
    ('DOMAIN-SUFFIX', 'google.com').

    rtype names the type; with 'auto', or a name that is not known, it is detected from the value.
    """
    value = str(value).strip()
    rtype = str(rtype or "auto").strip().lower()
    # mihomo splits a rule line on commas, so a comma in the value would shift the policy field.
    # Only a process name may contain spaces.
    if "," in value:
        raise ValueError("A rule value cannot contain a comma")
    if rtype != "process-name" and re.search(r"\s", value):
        raise ValueError("A rule value cannot contain whitespace")
    # A bracketed IPv6 literal ([2001:db8::1] or [2001:db8::1]/64) loses its brackets first, so
    # that it is recognised as an address.
    mb = re.match(r"^\[([0-9A-Fa-f:]+)\](/\d+)?$", value)
    if mb:
        value = mb.group(1) + (mb.group(2) or "")
    # An IPv6 zone id (fe80::1%eth0) is removed: Go's ParseCIDR, which mihomo uses, rejects %zone.
    # The stripped form is used only when it is a valid IP or CIDR, so that a domain or keyword
    # rule that happens to contain '%' is left alone.
    if "%" in value:
        stripped = re.sub(r"%[^/]+", "", value)
        if _is_ip_or_cidr(stripped) is not None:
            value = stripped

    explicit = {
        "domain": "DOMAIN",
        "domain-suffix": "DOMAIN-SUFFIX",
        "suffix": "DOMAIN-SUFFIX",
        "domain-keyword": "DOMAIN-KEYWORD",
        "keyword": "DOMAIN-KEYWORD",
        "domain-wildcard": "DOMAIN-WILDCARD",
        "wildcard": "DOMAIN-WILDCARD",
        "ip-cidr": "IP-CIDR",
        "ip": "IP-CIDR",
        "geoip": "GEOIP",
        "geosite": "GEOSITE",
        "process-name": "PROCESS-NAME",
    }
    if rtype in explicit:
        kind = explicit[rtype]
        if kind == "IP-CIDR":
            net = _is_ip_or_cidr(value)
            if net is None:
                # Declared as an IP but not a valid IP or CIDR: raise, and build_config skips the
                # rule. Rendered as IP-CIDR, an arbitrary string would fail mihomo's validation.
                raise ValueError(f"Not a valid IP address or CIDR: {value}")
            if "/" not in value:
                value = f"{value}/{32 if net.version == 4 else 128}"
        elif kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD") and not value:
            # An explicit domain type with an empty value: raise, and build_config skips the rule
            # instead of rendering a line such as `DOMAIN-SUFFIX,,`, which `mihomo -t` rejects.
            raise ValueError("The rule value is empty")
        return kind, value

    # Automatic detection
    net = _is_ip_or_cidr(value)
    if net is not None:
        if "/" in value:
            return "IP-CIDR", value
        return "IP-CIDR", f"{value}/{32 if net.version == 4 else 128}"

    if value.startswith("*."):
        sub = value[2:]
        # *.cn and *.example.com become DOMAIN-SUFFIX,<sub>, which matches the domain and its
        # subdomains, a ccTLD included (the README documents this). When nothing is left after
        # the prefix ("*.") or a wildcard remains ("*.*") there is no valid suffix, and the value
        # is kept as a DOMAIN-WILDCARD literal: `mihomo -t` rejects an empty `DOMAIN-SUFFIX,,`.
        if sub and "*" not in sub and "?" not in sub:
            return "DOMAIN-SUFFIX", sub
        return "DOMAIN-WILDCARD", value
    if "*" in value or "?" in value:
        return "DOMAIN-WILDCARD", value
    if value.startswith("."):
        sub = value[1:]
        if not sub:
            raise ValueError("The rule value is empty")
        return "DOMAIN-SUFFIX", sub
    if not value:
        raise ValueError("The rule value is empty")
    if "." in value:
        return "DOMAIN-SUFFIX", value
    # A single word without a dot is a keyword.
    return "DOMAIN-KEYWORD", value


def rule_to_mihomo(rule: dict, id2name: dict | None = None,
                   valid_names: set | None = None) -> str | None:
    """One rule dict as a mihomo rule line, or None when its target dangles (the caller skips it).

    When rule["node"] is set and id2name is given, the rule targets that node by its display name
    (the deduplicated one, the same that dialer-proxy uses). This is how one domain is sent
    through a residential exit and another through a front node. A node that id2name does not
    know, or that is missing from valid_names (deleted, or skipped when the proxies were built),
    gives None, because `mihomo -t` rejects a reference to a proxy that does not exist. Without a
    node, or without id2name, the policy decides.
    Policy NODE without a usable node also returns None: there is nothing to send the traffic to."""
    kind, value = classify_rule(rule.get("value", ""), rule.get("type", "auto"))
    node_id = str(rule.get("node") or "").strip()
    if node_id and id2name is not None:
        target = id2name.get(node_id)
        if not target or (valid_names is not None and target not in valid_names):
            return None                  # the node is deleted or skipped, so the rule is dropped
        suffix = ",no-resolve" if kind == "IP-CIDR" else ""
        return f"{kind},{value},{target}{suffix}"
    policy = str(rule.get("policy", "PROXY")).strip().upper()
    if policy == "NODE":
        return None
    if policy not in ("DIRECT", "PROXY", "REJECT"):
        policy = "PROXY"
    # Only IP-CIDR gets no-resolve: a rule on a literal IP needs no DNS lookup. GEOIP must not get
    # it, or a connection to a domain under fake-ip is never resolved to its real IP and the rule
    # misses it.
    suffix = ",no-resolve" if kind == "IP-CIDR" else ""
    return f"{kind},{value},{policy}{suffix}"


# ---------------------------------------------------------------- node -> proxy
def _safe_int(v, default: int) -> int:
    """Lenient conversion to int: "443" and "1.0" convert; None and text that is not a number give
    the default, so that one bad field does not break generation of the whole config. 'inf' and
    '1e400' (float() accepts them, but int() would raise OverflowError) and nan give the default
    as well."""
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return int(f) if math.isfinite(f) else default


def _port(node: dict) -> int:
    """The node's port as an int in 1..65535. A missing or invalid port becomes 443, so that a bad
    port does not break render."""
    p = _safe_int(node.get("port"), 443)
    return p if 1 <= p <= 65535 else 443


def _bandwidth(value, default: str) -> str:
    """The bandwidth string when it contains a digit, otherwise the default: a value without a
    number, such as ' Mbps', must not be passed on to mihomo."""
    s = str(value or "").strip()
    return s if re.search(r"\d", s) else default


def _udp(node: dict, settings: dict) -> bool:
    """Whether the outbound relays UDP. With `disable_proxy_udp` on it never does (TCP only, so
    browsers do not use QUIC); otherwise the node's own `udp` field decides, True by default.
    hysteria2 and tuic are UDP protocols and do not call this."""
    if settings.get("disable_proxy_udp"):
        return False
    return bool(node.get("udp", True))


def _apply_mux(p: dict, settings: dict) -> None:
    """Sets `mux` and `mux-opts` on a TCP stream protocol (vmess, vless, trojan) when the global
    `mux_enabled` setting is on. Multiplexing lets streams share proxy connections, which saves a
    TCP and TLS handshake per stream; it is off by default because it works poorly with some sites
    and under DPI."""
    if settings.get("mux_enabled"):
        p["mux"] = True
        p["mux-opts"] = {"concurrency": 8}


def _apply_transport(p: dict, node: dict):
    """Writes the transport fields (ws, grpc, httpupgrade) into the mihomo proxy.
    mihomo has no network called httpupgrade: HTTPUpgrade is its WebSocket transport with
    `v2ray-http-upgrade` set in ws-opts, and a network name it does not know is taken for plain
    TCP."""
    net = node.get("network")
    if net in ("ws", "httpupgrade"):
        p["network"] = "ws"
        ws = {"path": node.get("ws_path") or "/"}
        if node.get("ws_host"):
            ws["headers"] = {"Host": node["ws_host"]}
        if net == "httpupgrade":
            ws["v2ray-http-upgrade"] = True
        p["ws-opts"] = ws
    elif net == "grpc":
        p["network"] = net
        if node.get("grpc_service_name"):
            p["grpc-opts"] = {"grpc-service-name": node["grpc_service_name"]}


def _proxy_hysteria2(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "hysteria2",
        "server": node["server"], "port": _port(node),
        "password": str(node.get("password", "")),
        "sni": node.get("sni") or node["server"],
        "skip-cert-verify": bool(node.get("skip_cert_verify", False)),
        "alpn": node.get("alpn") or ["h3"],
        "up": _bandwidth(node.get("up") or settings.get("default_up"), "20 Mbps"),
        "down": _bandwidth(node.get("down") or settings.get("default_down"), "100 Mbps"),
    }
    if node.get("ports"):
        p["ports"] = str(node["ports"])
    if node.get("obfs"):
        p["obfs"] = node["obfs"]
        if node.get("obfs_password"):
            p["obfs-password"] = node["obfs_password"]
    fp = str(node.get("fingerprint", "")).replace(":", "").lower()
    if len(fp) == 64 and all(c in "0123456789abcdef" for c in fp):
        p["fingerprint"] = fp
    if node.get("fast_open"):
        p["fast-open"] = True
    return p


def _proxy_vless(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "vless",
        "server": node["server"], "port": _port(node),
        "uuid": str(node.get("uuid", "")), "udp": _udp(node, settings),
        "tls": bool(node.get("tls", False)),
    }
    # flow (xtls-rprx-vision and the like) works only over plain TCP or REALITY; mihomo rejects it
    # in combination with ws, grpc or httpupgrade.
    if node.get("flow") and node.get("network") in (None, "", "tcp"):
        p["flow"] = node["flow"]
    if node.get("sni"):
        p["servername"] = node["sni"]
    if node.get("alpn"):
        p["alpn"] = node["alpn"]
    if node.get("client_fingerprint"):
        p["client-fingerprint"] = node["client_fingerprint"]
    if node.get("skip_cert_verify"):
        p["skip-cert-verify"] = True
    if node.get("reality_pbk"):
        p["reality-opts"] = {"public-key": node["reality_pbk"],
                             "short-id": node.get("reality_sid", "")}
        p["tls"] = True   # REALITY requires tls: true, also when the panel's TLS box is unticked
    _apply_transport(p, node)
    _apply_mux(p, settings)
    return p


def _proxy_vmess(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "vmess",
        "server": node["server"], "port": _port(node),
        "uuid": str(node.get("uuid", "")), "alterId": _safe_int(node.get("alter_id"), 0),
        "cipher": node.get("cipher") or "auto", "udp": _udp(node, settings),
        "tls": bool(node.get("tls", False)),
    }
    if node.get("sni"):
        p["servername"] = node["sni"]
    if node.get("alpn"):
        p["alpn"] = node["alpn"]
    if node.get("skip_cert_verify"):
        p["skip-cert-verify"] = True
    _apply_transport(p, node)
    _apply_mux(p, settings)
    return p


def _proxy_trojan(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "trojan",
        "server": node["server"], "port": _port(node),
        "password": str(node.get("password", "")), "udp": _udp(node, settings),
        "sni": node.get("sni") or node["server"],
        "skip-cert-verify": bool(node.get("skip_cert_verify", False)),
    }
    if node.get("alpn"):
        p["alpn"] = node["alpn"]
    if node.get("client_fingerprint"):
        p["client-fingerprint"] = node["client_fingerprint"]
    _apply_transport(p, node)
    _apply_mux(p, settings)
    return p


def _proxy_ss(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "ss",
        "server": node["server"], "port": _port(node),
        "cipher": node.get("cipher") or "aes-256-gcm",
        "password": str(node.get("password", "")), "udp": _udp(node, settings),
    }
    if node.get("plugin"):
        p["plugin"] = node["plugin"]
        if node.get("plugin_opts"):
            p["plugin-opts"] = node["plugin_opts"]
    return p


def _proxy_tuic(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "tuic",
        "server": node["server"], "port": _port(node),
        "uuid": str(node.get("uuid", "")), "password": str(node.get("password", "")),
        "sni": node.get("sni") or node["server"],
        "alpn": node.get("alpn") or ["h3"],
        "congestion-controller": node.get("congestion") or "bbr",
        "udp-relay-mode": node.get("udp_relay_mode") or "native",
        "skip-cert-verify": bool(node.get("skip_cert_verify", False)),
    }
    return p


def _proxy_http(node: dict, settings: dict) -> dict:
    """HTTP/HTTPS outbound, used only as a chained exit: a residential proxy that cannot be reached
    directly from mainland China goes out through a front node (dialer-proxy), which yields a
    cleaner exit IP. username and password are rendered only when a username is set; tls, sni and
    skip-cert-verify are optional."""
    p = {
        "name": node["name"], "type": "http",
        "server": node["server"], "port": _port(node),
    }
    if node.get("username"):
        p["username"] = str(node["username"])
        p["password"] = str(node.get("password", ""))   # means something only with a username
    if node.get("tls"):
        p["tls"] = True
        if node.get("sni"):
            p["sni"] = node["sni"]
    if node.get("skip_cert_verify"):
        p["skip-cert-verify"] = True
    return p


def _proxy_socks5(node: dict, settings: dict) -> dict:
    """SOCKS5 outbound, used like `_proxy_http` as a chained exit. `udp` follows the node-level
    switch here; build_config renders every chained exit with `udp: false`, so UDP routed to one
    falls through to the `NETWORK,udp` rule."""
    p = {
        "name": node["name"], "type": "socks5",
        "server": node["server"], "port": _port(node),
        "udp": _udp(node, settings),
    }
    if node.get("username"):
        p["username"] = str(node["username"])
        p["password"] = str(node.get("password", ""))
    if node.get("tls"):
        p["tls"] = True
    if node.get("skip_cert_verify"):
        p["skip-cert-verify"] = True
    return p


_PROXY_BUILDERS = {
    "hysteria2": _proxy_hysteria2, "vless": _proxy_vless, "vmess": _proxy_vmess,
    "trojan": _proxy_trojan, "ss": _proxy_ss, "tuic": _proxy_tuic,
    "http": _proxy_http, "socks5": _proxy_socks5,
}


def node_to_proxy(node: dict, settings: dict) -> dict:
    """A node dict as an entry of mihomo's proxies, built by the builder for its protocol."""
    builder = _PROXY_BUILDERS.get(node.get("type", "hysteria2"), _proxy_hysteria2)
    return builder(node, settings)


def proxy_udp_incapable(p: dict) -> bool:
    """Whether this mihomo proxy must not be handed UDP.

    When UDP is routed to such an outbound, mihomo neither relays nor drops it but goes on to the
    next rule. In an exitwarden config nothing follows MATCH, so the UDP ends up unmatched, and
    mihomo sends unmatched UDP DIRECT: it leaves through the physical interface with the host's
    real public IP (WebRTC, QUIC and every other UDP flow leak). This is how a chained
    residential exit leaks the real IP (mihomo issues #2426 and #1573).

    The test:
      * An outbound with dialer-proxy (a chained http or socks5 exit) never counts as capable:
        HTTP has no UDP at the protocol level, and a chained socks5 exit is rendered with
        `udp: false` (see build_config).
      * Any other type with an explicit udp: false (`disable_proxy_udp`, or UDP switched off on
        the node) does not count as capable.
      * hysteria2 and tuic are UDP-native: mihomo always treats them as UDP-capable (they have no
        udp field), so they count as capable."""
    if p.get("dialer-proxy"):
        return True
    if p.get("type") == "http":
        return True
    return p.get("udp") is False


# Names of mihomo's built-in policies and of the generated proxy groups. A node with one of these
# names would collide with the policy or group, and the config would fail validation.
_RESERVED_NAMES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE",
                   "GLOBAL", "PROXY", "AUTO", KILL_SWITCH_GROUP}


def display_names(nodes: list[dict]) -> dict:
    """A map from node id to the name mihomo knows the node by, deduplicated and clear of reserved
    names.

    build_config passes the node names through _dedup_names (a repeated name gets " #2", a
    reserved one gets "·"), so a proxy name in config.yaml can differ from the `name` in
    state.json. The panel must use the names from here when it switches or tests a node through
    the controller API, and pass the same nodes that were rendered (normally nodes_active_first);
    otherwise it addresses a name that does not exist and the call fails.
    """
    out: dict = {}
    for n in _dedup_names([x for x in (nodes or []) if x.get("server")]):
        if n.get("id"):
            out[n["id"]] = n["name"]
    return out


def _dedup_names(nodes: list[dict]) -> list[dict]:
    """Copies of the nodes with unique names (a repeated name gets " #2", " #3", ...) that avoid
    mihomo's reserved names. The nodes passed in are left as they are.

    The numbers follow a stable key (the node id, or the position for a node without one), not
    the order passed in. build_config (the order at apply) and display_names (the selected node
    first, when the panel acts) therefore map each name to the same node; if they did not, the
    panel would switch or test the wrong node.
    The output keeps the order passed in, so that the PROXY selector can list the selected node
    first, as its default.
    A comma in a name becomes a space, because rule lines are comma-separated and reference
    nodes by name. A numbered name that is already taken gets the next free number."""
    out = [dict(n) for n in nodes]
    order = sorted(range(len(out)), key=lambda i: (str(out[i].get("id") or ""), i))
    used: set = set()
    for i in order:
        n = out[i]
        # str(): a hand-edited state or a form may store the name as an int or a list, and
        # .strip() would fail on those.
        base = re.sub(r"\s*,\s*", " ", str(n.get("name") or n.get("server") or "Node")).strip() or "Node"
        if base.upper() in _RESERVED_NAMES:
            base = base + "·"          # keeps it apart from PROXY, AUTO and built-ins like DIRECT
        name, k = base, 1
        while name in used:
            k += 1
            name = f"{base} #{k}"
        used.add(name)
        n["name"] = name
    return out


# ---------------------------------------------------------------- assembly
def build_config(nodes: list[dict], rules: list[dict], settings: dict, auto_first: bool = False) -> dict:
    """The complete mihomo config as a dict."""
    return build_config_with_origin(nodes, rules, settings, auto_first)[0]


def build_config_with_origin(nodes: list[dict], rules: list[dict], settings: dict,
                             auto_first: bool = False) -> tuple[dict, dict]:
    """The config plus where its proxies and rule lines came from, so that an entry mihomo
    rejects can be traced back: origin["proxies"][i] is the id of the node behind
    cfg["proxies"][i]; origin["rules"][i] is the index into `rules` of the user rule behind
    cfg["rules"][i], or None for a generated line.
    `auto_first` lists the AUTO group first in the PROXY selector, which makes it the exit."""
    s = {**DEFAULT_SETTINGS, **(settings or {})}
    guard = bool(s.get("kill_switch"))
    edge = bool(s.get("cloudflared_coexist"))
    nodes = _dedup_names([n for n in (nodes or []) if n.get("server")])

    mixed_port = _safe_int(s.get("mixed_port"), 7890)   # a bad or out-of-range value falls back
    if not 1 <= mixed_port <= 65535:
        mixed_port = 7890
    # Enumerated settings are clamped here as well. A value from a hand-edited or restored state
    # would otherwise reach config.yaml, fail `mihomo -t` and block every later apply: the panel
    # validates only what it writes, and store and other writers do not.
    log_level = s.get("log_level") if s.get("log_level") in (
        "silent", "error", "warning", "info", "debug") else "warning"
    tun_stack = s.get("tun_stack") if s.get("tun_stack") in (
        "system", "gvisor", "mixed") else "system"
    cfg: dict = {
        "mixed-port": mixed_port,
        # In gateway mode, or with allow_lan set, the mixed proxy port and the DNS serve the LAN.
        "allow-lan": bool(s.get("allow_lan") or s.get("gateway_mode")),
        "mode": "rule",
        "log-level": log_level,
        "ipv6": bool(s.get("ipv6")),
    }
    if cfg["allow-lan"]:
        # The mixed proxy port has no authentication: accept clients from private networks only,
        # also when the host has a public address.
        cfg["lan-allowed-ips"] = list(_SAFE_DIRECT_CIDRS) + ["fc00::/7", "fe80::/10", "::1/128"]
    if guard and s.get("kill_switch_firewall", True):
        cfg["routing-mark"] = GUARD_MARK     # how the firewall recognises mihomo's own connections
    # Performance: concurrent dialling and TCP keep-alive (connections are kept alive and reused,
    # so there are fewer reconnects). A keep-alive value that is 0 or invalid is not rendered and
    # mihomo's default applies.
    if s.get("tcp_concurrent"):
        cfg["tcp-concurrent"] = True
    kai = _safe_int(s.get("keep_alive_interval"), 0)
    if kai > 0:
        cfg["keep-alive-interval"] = kai
    kidle = _safe_int(s.get("keep_alive_idle"), 0)
    if kidle > 0:
        cfg["keep-alive-idle"] = kidle
    ec = s.get("external_controller")
    if ec:
        # external-controller must be a loopback address: any other value (from a hand-edited
        # state, for example) would expose the controller to the LAN. It is clamped here as well,
        # with the same test as _controller_base and the panel's validation.
        _host = urllib.parse.urlparse(
            ec if str(ec).startswith("http") else "http://" + str(ec)).hostname or ""
        if _host not in ("127.0.0.1", "::1", "localhost"):
            ec = "127.0.0.1:9090"
        cfg["external-controller"] = ec
        if s.get("secret"):
            cfg["secret"] = s["secret"]

    lan_open = bool(s.get("allow_lan") or s.get("gateway_mode"))
    # An emptied DNS list, or a value that is not a list (a string in a hand-edited state), falls
    # back to the default. Otherwise the config would get `nameserver: []`, or list() would split
    # the string into single characters, and mihomo could resolve nothing.
    ns_raw = s.get("dns_nameservers")
    nameservers = list(ns_raw) if isinstance(ns_raw, list) and ns_raw else list(DEFAULT_SETTINGS["dns_nameservers"])
    cn_raw = s.get("dns_china")
    china_dns = list(cn_raw) if isinstance(cn_raw, list) and cn_raw else list(DEFAULT_SETTINGS["dns_china"])
    # default-nameserver must hold plain IPs, not DoH hostnames: it resolves the names of the
    # other DNS servers. Without it a DoH nameserver given by hostname may never be resolved under
    # fake-ip, and mihomo cannot start.
    bootstrap = [ip for ip in china_dns if _is_ip_or_cidr(ip) is not None] \
        or ["223.5.5.5", "119.29.29.29"]
    # The fake-ip range must be a valid CIDR. An empty value, or one that does not parse, falls
    # back to the default; persisted as it is, it would fail `mihomo -t` on every apply, the
    # subscription timer's included.
    fake_ip = str(s.get("fake_ip_range") or "").strip()
    if _is_ip_or_cidr(fake_ip) is None:
        fake_ip = DEFAULT_SETTINGS["fake_ip_range"]
    cfg["dns"] = {
        "enable": True,
        # Follows the top-level ipv6 switch explicitly instead of relying on mihomo's default:
        # when it is off mihomo refuses AAAA queries, which rules out DNS and address leaks over
        # IPv6.
        "ipv6": bool(s.get("ipv6")),
        # Listens on 0.0.0.0 only when the LAN is served (allow-lan or gateway mode), otherwise on
        # loopback, to expose as little as possible.
        "listen": ("0.0.0.0:1053" if lan_open else "127.0.0.1:1053"),
        "enhanced-mode": "fake-ip",
        "fake-ip-range": fake_ip,
        "fake-ip-filter": ["*.lan", "*.local", "+.pool.ntp.org", "time.*.com"],
        "default-nameserver": bootstrap,
        "nameserver": nameservers,
        "proxy-server-nameserver": china_dns,
        # Names that leave through DIRECT are resolved by the same servers that resolve the node
        # addresses; `nameserver` is dialled directly too and may not answer from every network.
        "direct-nameserver": china_dns,
    }
    # respect-rules sends the DNS queries themselves through the routing rules, so DoH can leave
    # through the proxy and the ISP does not even see the DNS server's address. Off by default:
    # resolving the node addresses then depends on proxy-server-nameserver for bootstrap, and a
    # bootstrap problem makes resolution slow.
    if s.get("dns_respect_rules"):
        cfg["dns"]["respect-rules"] = True
    # dns-hijack and auto-redirect are configurable. Next to a local Pi-hole or dnsmasq (which
    # holds :53), or Docker or firewalld (which manage nftables), the hijack targets can be
    # changed or the nftables redirect turned off.
    hijack = s.get("tun_dns_hijack")
    if not isinstance(hijack, list):
        hijack = ["any:53"]      # missing or not a list: the default. An explicit [] is kept
    cfg["tun"] = {
        "enable": True,
        "stack": tun_stack,
        "dns-hijack": hijack,
        "auto-route": True,
        "auto-redirect": bool(s.get("tun_auto_redirect", True)),
        "auto-detect-interface": True,
    }
    if "routing-mark" in cfg:
        cfg["tun"]["device"] = TUN_DEVICE    # the firewall rules name this device
    # cloudflared coexistence: static hosts make argotunnel edge discovery return the real IPs
    # (hosts take precedence over fake-ip). They pair with the _EDGE_DIRECT_CIDRS direct rules;
    # see the comment on that constant.
    if edge:
        cfg["hosts"] = dict(_EDGE_HOSTS)

    # proxies. A node that cannot be built (a field of an unexpected type, say) is skipped instead
    # of failing the whole config; when none can be built, the config is the one for zero nodes,
    # in line with the rules and the fallback below.
    #
    # Chained exits (dialer-proxy): an exit node such as http or socks5 goes out through a front
    # node, which dialer-proxy names by its display name in the mihomo config (the deduplicated
    # one that display_names and the controller API use), so the id -> name map comes from the
    # deduplicated nodes. http and socks5 are exit-only and must have a front: a residential IP
    # cannot be reached directly from mainland China, and without a front the node would never
    # connect. A node whose front is missing or deleted is skipped, because a dangling
    # dialer-proxy would fail `mihomo -t`.
    id2name = {n["id"]: n["name"] for n in nodes if n.get("id")}
    built_proxies, kept_nodes = [], []
    for n in nodes:
        try:
            p = node_to_proxy(n, s)
            dp = n.get("dialer_proxy")
            if dp or n.get("type") in ("http", "socks5"):
                front = id2name.get(str(dp)) if dp else ""
                if not front:
                    continue              # no usable front: the chained node is skipped
                p["dialer-proxy"] = front
                if "udp" in p:
                    p["udp"] = False      # a chained exit carries TCP only; see proxy_udp_incapable
            built_proxies.append(p)
            kept_nodes.append(n)
        except Exception:
            continue
    # A front node is itself skipped above when its builder raises, which leaves the chained nodes
    # that refer to it with a dangling dialer-proxy. They are removed by checking against the
    # names that were actually built.
    valid_names = {p["name"] for p in built_proxies}
    _kept = [(p, n) for p, n in zip(built_proxies, kept_nodes)
             if not p.get("dialer-proxy") or p["dialer-proxy"] in valid_names]
    built_proxies = [k[0] for k in _kept]
    nodes = [k[1] for k in _kept]
    valid_names = {p["name"] for p in built_proxies}     # what a rule may name as its target
    if nodes:
        cfg["proxies"] = built_proxies
        names = [n["name"] for n in nodes]  # the caller puts the selected node first
        # The first entry is the selector's default after a restart: the selected node, or AUTO when
        # automatic selection is on. With the kill switch on the selector offers no DIRECT entry,
        # so nothing can route around the proxy through it.
        has_auto = len(names) > 1
        select_list = (["AUTO"] if has_auto and auto_first else []) + names + (["AUTO"] if has_auto else [])
        if not guard:
            select_list.append("DIRECT")
        select_list = list(dict.fromkeys(select_list))  # drops the repeated AUTO, keeps the order
        groups = [{
            "name": "PROXY",
            "type": "select",
            "proxies": select_list,
        }]
        if len(names) > 1:
            groups.append({
                "name": "AUTO",
                "type": "url-test",
                "url": "http://www.gstatic.com/generate_204",
                "interval": max(30, _safe_int(s.get("auto_interval"), 300)),
                "tolerance": max(0, _safe_int(s.get("auto_tolerance"), 50)),
                "proxies": names,
            })
        if guard:
            # REJECT comes first: until the watchdog has seen the exit node answer and selected
            # PASS, non-LAN traffic stays blocked.
            groups.append({"name": KILL_SWITCH_GROUP, "type": "select", "proxies": ["REJECT", "PASS"]})
        cfg["proxy-groups"] = groups

    # rules, in order: the safe direct ranges, the kill switch, the user rules, the presets, the
    # UDP guard, the fallback. Without any node only the first and the last remain, because a
    # rule that refers to the PROXY group would be invalid.
    rule_lines = [f"IP-CIDR,{c},DIRECT,no-resolve"
                for c in _SAFE_DIRECT_CIDRS + (_EDGE_DIRECT_CIDRS if edge else [])]
    if bool(s.get("ipv6")):
        # With IPv6 on, the IPv6 private, link-local and loopback ranges go direct as well, so
        # that LAN access over IPv6 (SSH, local devices) is not cut off by the proxy.
        rule_lines += [f"IP-CIDR6,{c},DIRECT,no-resolve"
                       for c in ("fc00::/7", "fe80::/10", "::1/128")]
    rule_origin: dict = {}                # position in rule_lines -> index of the user rule behind it
    if nodes:
        if guard:
            # Everything that is not covered by the direct rules above reaches this rule first.
            # mihomo skips a rule whose policy resolves to PASS, so the rule does nothing while the
            # group selects PASS and ends every connection while it selects REJECT.
            rule_lines.append(f"MATCH,{KILL_SWITCH_GROUP}")
        for idx, r in enumerate(rules or []):
            if not isinstance(r, dict):   # a malformed entry must not break the whole render
                continue
            rv = r.get("value")
            if rv is None or not str(rv).strip():
                continue
            try:
                line = rule_to_mihomo(r, id2name, valid_names)
            except Exception:
                continue
            if line is not None:
                rule_origin[len(rule_lines)] = idx
                rule_lines.append(line)
        rule_lines.extend(expand_presets(s.get("presets", [])))
    final = str(s.get("final", "PROXY")).upper()
    if final not in ("PROXY", "DIRECT"):
        final = "PROXY"
    if not nodes:
        # Without a usable node nothing can be proxied: go direct, or block when the kill switch is on.
        final = "REJECT" if guard else "DIRECT"
    # UDP leak guard: when some outbound cannot carry UDP, a NETWORK,udp rule goes in before MATCH
    # and pins UDP to a node that can. UDP then never falls past MATCH into "unmatched, so
    # DIRECT", which would expose the real public IP. The target, in order of preference: a
    # UDP-native node (hysteria2, tuic) that is the front of a chained exit; any UDP-native node;
    # a UDP-capable node (vless, vmess, ... with udp: true) that is a front; any UDP-capable node;
    # failing all of these, REJECT, which drops the traffic but does not leak. A config in which
    # every outbound carries UDP gets no such rule.
    # The rule is needed with final=DIRECT as well: UDP matched by a proxy rule whose exit cannot
    # carry it would otherwise continue down to MATCH,DIRECT. Its cost there is that UDP no other
    # rule matches goes to the chosen node instead of direct.
    if built_proxies and any(proxy_udp_incapable(p) for p in built_proxies):
        fronts = {p["dialer-proxy"] for p in built_proxies if p.get("dialer-proxy")}
        native = [p["name"] for p in built_proxies if p.get("type") in ("hysteria2", "tuic")]
        capable = [p["name"] for p in built_proxies if not proxy_udp_incapable(p)]
        target = next((n for n in native if n in fronts), None)
        if target is None:
            target = native[0] if native else None
        if target is None:
            target = next((n for n in capable if n in fronts), None)
        if target is None and capable:
            target = capable[0]
        rule_lines.append(f"NETWORK,udp,{target}" if target else "NETWORK,udp,REJECT")
    rule_lines.append(f"MATCH,{final}")
    cfg["rules"] = rule_lines

    origin = {"proxies": [n.get("id") for n in nodes],
              "rules": [rule_origin.get(i) for i in range(len(rule_lines))]}
    return cfg, origin


_HEADER = "# Generated by exitwarden. Change it through the wizard or the panel, not by hand.\n"


def dump(cfg: dict) -> str:
    """config.yaml text for a config dict built by build_config."""
    return _HEADER + to_yaml(cfg) + "\n"


def render(nodes: list[dict], rules: list[dict], settings: dict, auto_first: bool = False) -> str:
    """config.yaml text for the given nodes, rules and settings."""
    return dump(build_config(nodes, rules, settings, auto_first))


# Sensitive fields of a rendered config that is previewed or printed: node passwords, UUIDs, obfs
# passwords, chained-exit usernames and the controller secret.
_SECRET_LINE_RE = re.compile(r"(?m)^(\s*(?:password|obfs-password|uuid|username|secret):\s*).+$")


def redact_secrets(text: str) -> str:
    """The rendered config with its sensitive values replaced by ``******``. For previews and
    printed output only, so that a screenshot or ``exitwarden config | tee`` does not leak
    credentials into a log or the scrollback.

    The whole line is replaced by key name, whatever the value. No other field is touched, and a
    password that happens to be a substring of something else cannot cause a wrong replacement
    or break the YAML, as a plain str.replace could.
    """
    return _SECRET_LINE_RE.sub(r'\1"******"', text)
