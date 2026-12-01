"""Generates mihomo's config.yaml from the nodes, the routing rules and the settings.

The parts have modules of their own: proxies turns nodes into proxies, rules turns routing rules
into rule lines, yaml_out writes the YAML. This module assembles the config:
  * The rules that send private address ranges direct always come first, so that SSH and LAN
    access are never cut off by the proxy.
  * With two or more nodes there are two proxy groups: PROXY (manual selection) and AUTO
    (automatic selection by latency test).
  * The DNS section keeps the names of the local network away from fake-ip and has them resolved
    by the local network's resolver; everything else gets fake-ip addresses.
"""

from __future__ import annotations

import re
import socket
import struct
import urllib.parse

from . import killswitch, paths, proxies, values, yaml_out
from . import rules as _rules, settings as _settings     # build_config has parameters of these names

# Kill switch: the selector that gates all non-LAN traffic, the firewall mark carried by mihomo's
# own connections, and the TUN device name the firewall rules refer to (mihomo's default on Linux).
KILL_SWITCH_GROUP = "KILL-SWITCH"
GUARD_MARK = 0x7068
TUN_DEVICE = "Meta"


# ---------------------------------------------------------------- what the settings name
def default_gateway() -> str:
    """The IPv4 address of the default gateway in the kernel's main routing table, or "" when
    there is none. mihomo's auto-route keeps its routes in a table of its own, so the main table
    holds the local network's router also while mihomo runs."""
    try:
        with open(paths.IPV4_ROUTES, encoding="ascii", errors="replace") as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return ""
    best = None
    for line in lines:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            destination, gateway, flags = int(fields[1], 16), int(fields[2], 16), int(fields[3], 16)
            metric, mask = int(fields[6]), int(fields[7], 16)
        except ValueError:
            continue
        # A default route (destination and mask 0) that is up (0x1) and goes via a gateway (0x2).
        if destination == 0 and mask == 0 and flags & 0x3 == 0x3 and gateway:
            if best is None or metric < best[0]:
                best = (metric, gateway)
    if best is None:
        return ""
    # The kernel writes the address in its own byte order.
    return socket.inet_ntoa(struct.pack("=L", best[1]))


def lan_resolver(settings: dict) -> str:
    """The resolver of the local network: `lan_dns`, or the default gateway when that is a private
    address, or "" when there is none. A public gateway (a server in a data centre) is no
    resolver of a local network."""
    configured = str(settings.get("lan_dns") or "").strip()
    if configured:
        return configured
    gateway = default_gateway()
    address = _rules.address_range(gateway) if gateway else None
    if address is not None and any(address.subnet_of(_rules.address_range(c))
                                   for c in _rules.SAFE_DIRECT_CIDRS):
        return gateway
    return ""


def exit_ip_url(settings: dict) -> str:
    """The URL of the service that answers with the exit IP."""
    return str(settings.get("exit_ip_url") or "").strip() or _settings.default("exit_ip_url")


def exit_ip_checks(settings: dict) -> bool:
    """Whether the watchdog looks the exit IP up."""
    return values.safe_int(settings.get("exit_ip_check_minutes"), 0) > 0


def expected_exit(settings: dict) -> list:
    """The ranges the exit IP must be in, as ip_networks; empty when any exit will do."""
    value = settings.get("expected_exit")
    return [net for net in (_rules.address_range(v) for v in (value if isinstance(value, list) else []))
            if net is not None]


def excluded_ranges(settings: dict) -> list:
    """The address ranges of `route_exclude`, in CIDR notation without host bits."""
    value = settings.get("route_exclude")
    found = [_rules.address_range(v) for v in (value if isinstance(value, list) else [])]
    return list(dict.fromkeys(str(net) for net in found if net is not None and net.prefixlen > 0))


def _entries(settings: dict, name: str, valid) -> list:
    """The usable entries of a list setting; its default when the value is not a list."""
    value = settings.get(name)
    if not isinstance(value, list):
        value = _settings.default(name)
    return [str(v).strip() for v in value if isinstance(v, str) and valid(v.strip())]


# ---------------------------------------------------------------- assembly
def build_config(nodes: list[dict], rules: list[dict], settings: dict, auto_first: bool = False) -> dict:
    """The complete mihomo config as a dict."""
    return build_config_with_origin(nodes, rules, settings, auto_first)[0]


def build_config_with_origin(nodes: list[dict], rules: list[dict], settings: dict,
                             auto_first: bool = False, leave_out=frozenset()) -> tuple[dict, dict]:
    """The config plus where its proxies and rule lines came from, so that an entry mihomo
    rejects can be traced back: origin["proxies"][i] is the id of the node behind
    cfg["proxies"][i]; origin["rules"][i] is the index into `rules` of the user rule behind
    cfg["rules"][i], or None for a generated line; origin["presets"][i] is the line itself when
    cfg["rules"][i] comes from a preset, else None.
    `auto_first` lists the AUTO group first in the PROXY selector, which makes it the exit.
    `leave_out` holds preset lines that are left out of the config."""
    s = {**_settings.defaults(), **(settings or {})}
    guard = bool(s.get("kill_switch"))
    edge = bool(s.get("cloudflared_coexist"))
    ipv6 = bool(s.get("ipv6"))
    nodes = proxies.dedup_names([n for n in (nodes or []) if n.get("server")])

    mixed_port = values.safe_int(s.get("mixed_port"), 7890)   # a bad or out-of-range value falls back
    if not 1 <= mixed_port <= 65535:
        mixed_port = 7890
    # Enumerated settings are clamped here as well, so that a value from a writer that bypasses
    # the settings table cannot reach config.yaml, fail `mihomo -t` and block every later apply.
    log_level = s.get("log_level") if s.get("log_level") in (
        "silent", "error", "warning", "info", "debug") else "warning"
    tun_stack = s.get("tun_stack") if s.get("tun_stack") in (
        "system", "gvisor", "mixed") else "system"
    cfg: dict = {
        "mixed-port": mixed_port,
        # In gateway mode, or with allow_lan set, the mixed proxy port serves the LAN.
        "allow-lan": bool(s.get("allow_lan") or s.get("gateway_mode")),
        "mode": "rule",
        "log-level": log_level,
        "ipv6": ipv6,
    }
    if cfg["allow-lan"]:
        # The mixed proxy port has no authentication: accept clients from private networks only,
        # also when the host has a public address.
        cfg["lan-allowed-ips"] = list(_rules.SAFE_DIRECT_CIDRS) + ["fc00::/7", "fe80::/10", "::1/128"]
    if killswitch.firewall_parts(s):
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
        # external-controller must be a loopback address: any other value would expose the
        # controller to the LAN. It is clamped here as well, with the host test that
        # controller._controller_base makes; the settings table refuses such a value when it is
        # saved.
        _host = urllib.parse.urlparse(
            ec if str(ec).startswith("http") else "http://" + str(ec)).hostname or ""
        if _host not in ("127.0.0.1", "::1", "localhost"):
            ec = "127.0.0.1:9090"
        cfg["external-controller"] = ec
        if s.get("secret"):
            cfg["secret"] = s["secret"]

    # An emptied DNS list, or a value that is not a list (a string in a hand-edited state), falls
    # back to the default. Otherwise the config would get `nameserver: []`, or list() would split
    # the string into single characters, and mihomo could resolve nothing.
    ns_raw = s.get("dns_nameservers")
    nameservers = list(ns_raw) if isinstance(ns_raw, list) and ns_raw else _settings.default("dns_nameservers")
    cn_raw = s.get("dns_china")
    china_dns = list(cn_raw) if isinstance(cn_raw, list) and cn_raw else _settings.default("dns_china")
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
        fake_ip = _settings.default("fake_ip_range")
    # The names of the local network get their real addresses from its own resolver: under fake-ip
    # a LAN name would be handed a placeholder that mihomo then sends through the proxy, where it
    # cannot be reached. With Cloudflare Tunnel coexistence the edge names get real addresses as
    # well; the local resolver answers them also while the kill switch blocks, and the proxied
    # nameservers answer them where the local network has no resolver. Whichever answers first is
    # taken.
    lan_domains = [d.lower() for d in _entries(s, "lan_domains", _rules.domain_name_ok)]
    fake_ip_filter = _entries(s, "fake_ip_filter", _rules.name_pattern_ok) + [f"+.{d}" for d in lan_domains]
    if edge:
        fake_ip_filter += _rules.EDGE_NAMES
    lan_dns = lan_resolver(s)
    policy = {}
    if lan_dns:
        policy.update((f"+.{d}", [lan_dns]) for d in lan_domains)
        if edge:
            policy.update((name, [lan_dns] + nameservers) for name in _rules.EDGE_NAMES)
    cfg["dns"] = {
        "enable": True,
        # Follows the top-level ipv6 switch explicitly instead of relying on mihomo's default:
        # when it is off mihomo refuses AAAA queries, which rules out DNS and address leaks over
        # IPv6.
        "ipv6": ipv6,
        # On loopback only. The TUN's DNS hijack answers this host and the devices that use it as
        # their gateway, so no device on the LAN needs the listener.
        "listen": "127.0.0.1:1053",
        "enhanced-mode": "fake-ip",
        "fake-ip-range": fake_ip,
        "fake-ip-filter": list(dict.fromkeys(fake_ip_filter)),
        "default-nameserver": bootstrap,
        "nameserver": nameservers,
    }
    if policy:
        cfg["dns"]["nameserver-policy"] = policy
    cfg["dns"]["proxy-server-nameserver"] = china_dns
    # Names that leave through DIRECT are resolved by the same servers that resolve the node
    # addresses; `nameserver` is dialled through the rules and may not answer from every network.
    cfg["dns"]["direct-nameserver"] = china_dns
    # respect-rules sends mihomo's own DNS queries through the routing rules, so DoH leaves
    # through the proxy and the ISP does not even see the DNS server's address. The node
    # addresses are then resolved by proxy-server-nameserver, directly.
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
    # Ranges that bypass the proxy are not routed into the TUN device at all; the firewall accepts
    # them like local networks (see killswitch.ruleset).
    excluded = excluded_ranges(s)
    if excluded:
        cfg["tun"]["route-exclude-address"] = excluded
    hosts: dict = {}
    for entry in s.get("hosts") if isinstance(s.get("hosts"), list) else []:
        parsed = _rules.parse_hosts_entry(entry)
        if parsed and parsed[1] not in hosts.setdefault(parsed[0], []):
            hosts[parsed[0]].append(parsed[1])
    if hosts:
        cfg["hosts"] = {name: found[0] if len(found) == 1 else found for name, found in hosts.items()}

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
    udp_incapable = {p["name"] for p in built_proxies if proxies.proxy_udp_incapable(p)}
    reject_udp = s.get("udp_fallback") == "reject" and bool(udp_incapable)

    def udp_companion(line: str) -> list:
        """With udp_fallback=reject, the line that drops the UDP of a rule whose exit may not
        carry it: a rule for PROXY, whose selected exit can change at any time, or for a node
        that cannot carry UDP. mihomo passes such UDP on to the next rule, which would let it
        leave through another exit, or directly through a DIRECT rule further down; the line
        right after the rule takes it first. mihomo's logic rules cannot hold a value with
        parentheses, so such a rule has none."""
        kind, value, target, *params = line.split(",")
        if not reject_udp or (target != "PROXY" and target not in udp_incapable) or re.search(r"[()]", value):
            return []
        return [f"AND,(({','.join([kind, value] + params)}),(NETWORK,UDP)),REJECT"]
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

    # rules, in order: the safe direct ranges (with the ranges that bypass the proxy and the
    # tunnel's port on the Cloudflare edge), the kill switch, the user rules, the presets, the UDP
    # guard, the fallback. Without any node only the first and the last remain, because a rule
    # that refers to the PROXY group would be invalid.
    rule_lines = [f"IP-CIDR,{c},DIRECT,no-resolve" for c in _rules.SAFE_DIRECT_CIDRS]
    if ipv6:
        # With IPv6 on, the IPv6 private, link-local and loopback ranges go direct as well, so
        # that LAN access over IPv6 (SSH, local devices) is not cut off by the proxy.
        rule_lines += [f"IP-CIDR6,{c},DIRECT,no-resolve"
                       for c in ("fc00::/7", "fe80::/10", "::1/128")]
    rule_lines += [f"IP-CIDR{'6' if ':' in c else ''},{c},DIRECT,no-resolve" for c in excluded]
    if edge:
        rule_lines += _rules.edge_rule_lines(ipv6)
    rule_origin: dict = {}                # position in rule_lines -> index of the user rule behind it
    preset_origin: dict = {}              # position in rule_lines -> the preset line at it
    if nodes:
        if guard:
            if expected_exit(s) and exit_ip_checks(s):
                # The watchdog looks the exit IP up also while the gate is closed, to see it come
                # back inside the expected ranges: that lookup always goes through the proxy.
                lookup = urllib.parse.urlsplit(exit_ip_url(s)).hostname or ""
                address = _rules.is_ip_or_cidr(lookup) if lookup else None
                if address is not None:
                    rule_lines.append(f"IP-CIDR{'6' if address.version == 6 else ''},{lookup}/"
                                      f"{address.max_prefixlen},PROXY,no-resolve")
                elif lookup:
                    rule_lines.append(f"DOMAIN,{lookup},PROXY")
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
                for generated in [line] + udp_companion(line):
                    rule_origin[len(rule_lines)] = idx
                    rule_lines.append(generated)
        for line in _rules.expand_presets(s.get("presets", [])):
            if line not in leave_out:
                for generated in [line] + udp_companion(line):
                    preset_origin[len(rule_lines)] = line
                    rule_lines.append(generated)
    final = str(s.get("final", "PROXY")).upper()
    if final not in ("PROXY", "DIRECT"):
        final = "PROXY"
    if not nodes:
        # Without a usable node nothing can be proxied: go direct, or block when the kill switch is on.
        final = "REJECT" if guard else "DIRECT"
    # UDP leak guard: when some outbound cannot carry UDP, a NETWORK,udp rule catches the UDP that
    # would otherwise fall past MATCH into "unmatched, so DIRECT", which would expose the real
    # public IP. mihomo passes UDP on to the next rule when a rule's proxy cannot carry it.
    #
    # With udp_fallback=front the rule goes in before MATCH and pins UDP to a node that can carry
    # it. The target, in order of preference: a UDP-native node (hysteria2, tuic) that is the front
    # of a chained exit; any UDP-native node; a UDP-capable node (vless, vmess, ... with udp: true)
    # that is a front; any UDP-capable node; failing all of these, REJECT, which drops the traffic
    # but does not leak. The rule is needed with final=DIRECT as well: UDP matched by a proxy rule
    # whose exit cannot carry it would otherwise continue down to MATCH,DIRECT. Its cost there is
    # that UDP no other rule matches goes to the chosen node instead of direct.
    #
    # With udp_fallback=reject that UDP is dropped, so that it never leaves through another exit
    # than TCP (see udp_companion for the rules above). With the fallback PROXY the rule follows
    # MATCH,PROXY: only UDP that the selected exit cannot carry passes MATCH and reaches it, and
    # UDP that the exit carries keeps going through it. With the fallback DIRECT it precedes
    # MATCH,DIRECT, which would take that UDP; UDP that no other rule matches is then dropped
    # instead of going direct.
    #
    # A config in which every outbound carries UDP gets no such rule.
    udp_line = ""
    if udp_incapable:
        if reject_udp:
            udp_line = "NETWORK,udp,REJECT"
        else:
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
            udp_line = f"NETWORK,udp,{target}" if target else "NETWORK,udp,REJECT"
    if reject_udp and final == "PROXY":
        rule_lines += [f"MATCH,{final}", udp_line]
    else:
        rule_lines += ([udp_line] if udp_line else []) + [f"MATCH,{final}"]
    cfg["rules"] = rule_lines

    origin = {"proxies": [n.get("id") for n in nodes],
              "rules": [rule_origin.get(i) for i in range(len(rule_lines))],
              "presets": [preset_origin.get(i) for i in range(len(rule_lines))]}
    return cfg, origin


def fallback_refusal(cfg: dict, skipped: list, rules: list) -> str:
    """Why a config from which the items in `skipped` were left out must not be applied, or ""
    when it may. `cfg` is the config without them; `skipped` holds what apply.validated_render
    left out ({"kind": "node", "id"} or {"kind": "rule" or "preset", "policy", "node"}, each with
    "name" and "reason"); `rules` are the user rules.

    Leaving an item out must never send traffic more directly than intended. The traffic of a
    left-out rule, and of a rule that names a left-out node, falls to the fallback policy; with
    the fallback DIRECT that is direct, unless the rule itself said DIRECT. Without any node left,
    the config sends everything direct unless the kill switch blocks it."""
    fallback = next((line.split(",", 1)[1] for line in reversed(cfg.get("rules") or [])
                     if line.startswith("MATCH,") and line != f"MATCH,{KILL_SWITCH_GROUP}"), "")
    if fallback != "DIRECT":
        return ""
    nodes = [s for s in skipped if s.get("kind") == "node"]
    if nodes and not cfg.get("proxies"):
        names = ", ".join(f"'{s['name']}' ({s['reason']})" for s in nodes)
        return (f"mihomo rejects the node(s) {names}, and without a node all traffic would go "
                "direct. Fix or replace the node, or switch the kill switch on so that traffic is "
                "blocked instead")
    for s in skipped:
        if s.get("kind") in ("rule", "preset") and (s.get("node") or s.get("policy") != "DIRECT"):
            return (f"mihomo rejects the {s['kind']} '{s['name']}' ({s['reason']}), and leaving it "
                    "out would send its traffic direct, which is the fallback policy. Fix or remove "
                    "it, or set the fallback policy to PROXY")
        if s.get("kind") == "node":
            for r in rules or []:
                if isinstance(r, dict) and str(r.get("node") or "") == s.get("id"):
                    return (f"mihomo rejects the node '{s['name']}' ({s['reason']}), and leaving it "
                            f"out would send the traffic of the rule '{r.get('value')}' direct, which "
                            "is the fallback policy. Fix the node or change the rule, or set the "
                            "fallback policy to PROXY")
    return ""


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
