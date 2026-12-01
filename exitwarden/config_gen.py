"""Generates mihomo's config.yaml from the nodes, the routing rules and the settings.

The parts have modules of their own: proxies turns nodes into proxies, rules turns routing rules
into rule lines, yaml_out writes the YAML. This module assembles the config:
  * The rules that send private address ranges direct always come first, so that SSH and LAN
    access are never cut off by the proxy.
  * With two or more nodes there are two proxy groups: PROXY (manual selection) and AUTO
    (automatic selection by latency test).
"""

from __future__ import annotations

import re
import urllib.parse

from . import proxies, values, yaml_out
from . import rules as _rules            # build_config takes a parameter named rules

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
    nodes = proxies.dedup_names([n for n in (nodes or []) if n.get("server")])

    mixed_port = values.safe_int(s.get("mixed_port"), 7890)   # a bad or out-of-range value falls back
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
        cfg["lan-allowed-ips"] = list(_rules.SAFE_DIRECT_CIDRS) + ["fc00::/7", "fe80::/10", "::1/128"]
    if guard and s.get("kill_switch_firewall", True):
        cfg["routing-mark"] = GUARD_MARK     # how the firewall recognises mihomo's own connections
    # Performance: concurrent dialling and TCP keep-alive (connections are kept alive and reused,
    # so there are fewer reconnects). A keep-alive value that is 0 or invalid is not rendered and
    # mihomo's default applies.
    if s.get("tcp_concurrent"):
        cfg["tcp-concurrent"] = True
    kai = values.safe_int(s.get("keep_alive_interval"), 0)
    if kai > 0:
        cfg["keep-alive-interval"] = kai
    kidle = values.safe_int(s.get("keep_alive_idle"), 0)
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
    bootstrap = [ip for ip in china_dns if _rules.is_ip_or_cidr(ip) is not None] \
        or ["223.5.5.5", "119.29.29.29"]
    # The fake-ip range must be a valid CIDR. An empty value, or one that does not parse, falls
    # back to the default; persisted as it is, it would fail `mihomo -t` on every apply, the
    # subscription timer's included.
    fake_ip = str(s.get("fake_ip_range") or "").strip()
    if _rules.is_ip_or_cidr(fake_ip) is None:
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
    # (hosts take precedence over fake-ip). They pair with the rules.EDGE_DIRECT_CIDRS direct rules;
    # see the comment on that constant.
    if edge:
        cfg["hosts"] = dict(_rules.EDGE_HOSTS)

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
            p = proxies.node_to_proxy(n, s)
            dp = n.get("dialer_proxy")
            if dp or n.get("type") in ("http", "socks5"):
                front = id2name.get(str(dp)) if dp else ""
                if not front:
                    continue              # no usable front: the chained node is skipped
                p["dialer-proxy"] = front
                if "udp" in p:
                    p["udp"] = False      # a chained exit carries TCP only; see proxies.proxy_udp_incapable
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
                "interval": max(30, values.safe_int(s.get("auto_interval"), 300)),
                "tolerance": max(0, values.safe_int(s.get("auto_tolerance"), 50)),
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
                for c in _rules.SAFE_DIRECT_CIDRS + (_rules.EDGE_DIRECT_CIDRS if edge else [])]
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
                line = _rules.rule_to_mihomo(r, id2name, valid_names)
            except Exception:
                continue
            if line is not None:
                rule_origin[len(rule_lines)] = idx
                rule_lines.append(line)
        rule_lines.extend(_rules.expand_presets(s.get("presets", [])))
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
    if built_proxies and any(proxies.proxy_udp_incapable(p) for p in built_proxies):
        fronts = {p["dialer-proxy"] for p in built_proxies if p.get("dialer-proxy")}
        native = [p["name"] for p in built_proxies if p.get("type") in ("hysteria2", "tuic")]
        capable = [p["name"] for p in built_proxies if not proxies.proxy_udp_incapable(p)]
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
    return _HEADER + yaml_out.to_yaml(cfg) + "\n"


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

