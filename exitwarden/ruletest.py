"""The rule tester: which line of the rules of the rendered config a connection to a domain name or
an IP address matches first, and the policy that gives, evaluated the way mihomo evaluates them.

DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-WILDCARD, IP-CIDR, IP-CIDR6, NETWORK, DST-PORT, the
logic rules AND, OR and NOT, and MATCH are evaluated. A rule that needs what the tester does not
have is reported as not evaluated, and evaluation goes on with the next line: GEOIP and GEOSITE
need geodata, PROCESS-NAME the program that connects, and an IP rule the address of a name, which
mihomo looks up when it meets an IP rule without no-resolve.

As in mihomo (tunnel.match): a connection to a name has no address unless the config's hosts give
it one, so an IP rule with no-resolve does not match it; a rule whose target resolves to PASS is
passed over, which is what the kill switch's gate does while it is open; a UDP connection passes
over a rule whose target cannot carry UDP; and a connection that no rule matches goes DIRECT.
"""

from __future__ import annotations

import ipaddress
import re

from . import config_gen, proxies

DEFAULT_PORT = 443
_LOGIC = ("AND", "OR", "NOT")
_GEODATA = ("GEOIP", "GEOSITE", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN")
_PROGRAM = ("PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
            "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD", "UID")
_HOST_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*")


class _Connection:
    """What a rule is matched against: a host name ("" for an address), the destination address
    when it is known, the network and the destination port."""

    def __init__(self, host: str, address, network: str, port: int):
        self.host, self.address, self.network, self.port = host, address, network, port
        self.looked_up = False         # mihomo has looked the name up, so its address is not known


def target(value: str) -> tuple:
    """(host name, address) of what the tester is given: a domain name, which mihomo matches in
    lower case, or an IPv4 or IPv6 address (in brackets or not; a zone is dropped, as mihomo drops
    it). Raises ValueError otherwise."""
    text = str(value or "").strip()
    if not text:
        raise ValueError("Give a domain name or an IP address")
    bare = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        address = ipaddress.ip_address(bare.split("%", 1)[0])
    except ValueError:
        name = text.lower().rstrip(".")
        if len(name) > 253 or not _HOST_RE.fullmatch(name):
            raise ValueError(f"{text} is neither a domain name nor an IP address") from None
        return name, None
    return "", getattr(address, "ipv4_mapped", None) or address


def _wildcard(pattern: str, s: str) -> bool:
    """mihomo's wildcard match: '*' matches any run of characters, dots included, and '?' exactly
    one character."""
    if pattern == "":
        return s == ""
    if pattern == "*" or s == pattern:
        return True
    p = i = last = 0
    star = -1
    while True:
        if i >= len(s):
            while p < len(pattern) and pattern[p] == "*":
                p += 1
            return p == len(pattern)
        if p < len(pattern) and pattern[p] == "*":
            star, last = p, i
            p += 1
            continue
        if p < len(pattern) and pattern[p] in ("?", s[i]):
            p += 1
            i += 1
            continue
        if star == -1:
            return False
        p, last = star + 1, last + 1
        i = last


def _ports(payload: str, port: int) -> bool:
    """Whether `port` is among the ports of a DST-PORT payload: ports and ranges separated by '/'
    (or ','), such as 80/443/8000-8100. Raises ValueError for a payload mihomo refuses."""
    ranges = [part.strip() for part in payload.replace(",", "/").split("/") if part.strip()]
    if not ranges:
        raise ValueError("no port")
    for part in ranges:
        bounds = [int(b.strip("[ ]")) for b in part.split("-")]
        if len(bounds) > 2:
            raise ValueError(part)
        if min(bounds) <= port <= max(bounds):
            return True
    return False


def _sub_rules(payload: str) -> list:
    """The rules of a logic rule's payload "((DOMAIN,a),(NETWORK,UDP))", found by their
    parentheses the way mihomo finds them: the outermost pairs inside the payload's own."""
    if not (payload.startswith("(") and payload.endswith(")")):
        raise ValueError("the payload must be in parentheses")
    stack, spans = [], []
    for i, c in enumerate(payload):
        if c == "(":
            stack.append(i)
        elif c == ")":
            if not stack:
                raise ValueError("a '(' is missing")
            spans.append((stack.pop(), i))
    if stack:
        raise ValueError("a ')' is missing")
    chosen = []
    for start, end in sorted(spans):
        if (start, end) == (0, len(payload) - 1) or any(s < start and e > end for s, e in chosen):
            continue
        chosen.append((start, end))
    return [payload[start + 1:end] for start, end in chosen]


def _split(line: str, with_target: bool = True) -> tuple:
    """(type, payload, target, params) of a rule line, cut at its commas as mihomo cuts it. A logic
    rule keeps the commas of its payload; inside one, a rule has no target."""
    items = [item.strip() for item in line.split(",")]
    kind = items[0].upper()
    if kind == "MATCH":
        return kind, "", items[1] if len(items) > 1 else "", []
    if kind in _LOGIC + ("SUB-RULE", "DOMAIN-REGEX"):
        if with_target:
            return kind, ",".join(items[1:-1]), items[-1], []
        return kind, ",".join(items[1:]), "", []
    payload = items[1] if len(items) > 1 else ""
    if with_target:
        return kind, payload, items[2] if len(items) > 2 else "", items[3:]
    return kind, payload, "", items[2:]


def _match(kind: str, payload: str, params: list, conn: _Connection) -> tuple:
    """(True, False or None, why) for one rule: None when it cannot be evaluated, with the reason."""
    if kind == "MATCH":
        return True, ""
    if kind == "DOMAIN":
        return conn.host == payload.lower(), ""
    if kind == "DOMAIN-SUFFIX":
        suffix = payload.lower()
        return conn.host == suffix or conn.host.endswith("." + suffix), ""
    if kind == "DOMAIN-KEYWORD":
        return payload.lower() in conn.host, ""
    if kind == "DOMAIN-WILDCARD":
        return _wildcard(payload.lower(), conn.host), ""
    if kind in ("IP-CIDR", "IP-CIDR6"):
        if "src" in params:
            return None, "it matches the source address, which the tester does not know"
        try:
            network = ipaddress.ip_network(payload, strict=False)
        except ValueError:
            return None, "its range cannot be read"
        if conn.address is None:
            if conn.looked_up:
                return None, "mihomo looked the name up at an earlier rule, and its address is not known here"
            if "no-resolve" in params:
                return False, ""
            conn.looked_up = True
            return None, "mihomo looks the name up for this rule, and its address is not known here"
        return conn.address.version == network.version and conn.address in network, ""
    if kind == "NETWORK":
        return conn.network == payload.lower(), ""
    if kind == "DST-PORT":
        try:
            return _ports(payload, conn.port), ""
        except ValueError:
            return None, "its ports cannot be read"
    if kind in _GEODATA:
        if (kind == "GEOIP" and conn.address is None and not ({"no-resolve", "src"} & set(params))):
            conn.looked_up = True
        return None, "needs geodata, not evaluated"
    if kind in _PROGRAM:
        return None, "depends on the program that connects, not evaluated"
    if kind in _LOGIC:
        return _logic(kind, payload, conn)
    return None, f"the rule type {kind} is not evaluated"


def _logic(kind: str, payload: str, conn: _Connection) -> tuple:
    """AND, OR and NOT over their rules, in order, stopping where mihomo stops: AND at the first
    rule that does not match, OR at the first that does. A rule that cannot be evaluated leaves
    the result open unless another one decides it."""
    try:
        parts = [_split(part, with_target=False) for part in _sub_rules(payload)]
    except ValueError as e:
        return None, f"its rules cannot be read ({e})"
    if kind == "NOT" and len(parts) != 1:
        return None, "NOT needs exactly one rule"
    open_reason = ""
    for sub_kind, sub_payload, _target, sub_params in parts:
        matched, why = _match(sub_kind, sub_payload, sub_params, conn)
        if matched is None:
            open_reason = open_reason or f"{sub_kind}: {why}"
            continue
        if kind == "NOT":
            return not matched, ""
        if matched == (kind == "OR"):
            return matched, ""
    if open_reason:
        return None, open_reason
    return kind == "AND", ""


class _Config:
    """What the tester needs of the rendered config: its rules, proxies, groups and hosts."""

    def __init__(self, cfg: dict):
        self.rules = list(cfg.get("rules") or [])
        self.proxies = {p["name"]: p for p in cfg.get("proxies") or []}
        self.groups = {g["name"]: g for g in cfg.get("proxy-groups") or []}
        self.hosts = {str(k).lower(): v for k, v in (cfg.get("hosts") or {}).items()}

    def address_of(self, host: str):
        """The address the config's hosts give the name, or None."""
        value = self.hosts.get(host)
        value = value[0] if isinstance(value, list) and value else value
        try:
            return ipaddress.ip_address(str(value))
        except ValueError:
            return None

    def selected(self, name: str) -> str:
        """The proxy a select group uses: the first of its members, where the rendered config puts
        the exit the state names."""
        group = self.groups.get(name)
        return group["proxies"][0] if group and group.get("type") == "select" and group.get("proxies") else ""

    def carries_udp(self, name: str, depth: int = 0):
        """Whether the target `name` relays UDP: True, False, or None when it depends on which node a
        url-test group picks."""
        if name in ("DIRECT", "REJECT", "REJECT-DROP") or depth > 5:
            return True
        if name in self.proxies:
            return not proxies.proxy_udp_incapable(self.proxies[name])
        group = self.groups.get(name)
        if not group:
            return None
        if group.get("type") == "select":
            return self.carries_udp(self.selected(name), depth + 1)
        found = {self.carries_udp(member, depth + 1) for member in group.get("proxies") or []}
        return found.pop() if len(found) == 1 else None


def evaluate(cfg: dict, value: str, udp: bool = False, port: int = DEFAULT_PORT) -> dict:
    """Evaluate the rules of the config dict `cfg` for a connection to `value` over UDP or TCP to
    `port`. Returns {"value", "kind", "network", "port", "steps", "match", "summary"}: a step for
    every line up to the one that matches, each {"line", "result", "note"} with the result match,
    no match, passed or not evaluated; "match" is {"line", "policy", "exit"} or None."""
    host, address = target(value)
    config = _Config(cfg)
    if host and address is None:
        address = config.address_of(host)
    conn = _Connection(host, address, "udp" if udp else "tcp", port)
    steps, found, open_before = [], None, False
    for line in config.rules:
        kind, payload, rule_target, params = _split(line)
        matched, why = _match(kind, payload, params, conn)
        if matched is None:
            steps.append({"line": line, "result": "not evaluated", "note": why})
            open_before = True
            continue
        if not matched:
            steps.append({"line": line, "result": "no match", "note": ""})
            continue
        passed = _passed(rule_target, config, conn)
        if passed:
            steps.append({"line": line, "result": "passed", "note": passed})
            continue
        note = ""
        if conn.network == "udp" and config.carries_udp(rule_target) is None:
            note = (f"whether {rule_target} carries UDP depends on the node it picks; when that node "
                    "cannot, mihomo goes on to the next rule")
        steps.append({"line": line, "result": "match", "note": note})
        found = {"line": line, "policy": rule_target, "exit": _exit(rule_target, config)}
        break
    return {"value": host or str(address), "kind": "domain" if host else "ip", "network": conn.network,
            "port": port, "steps": steps, "match": found, "summary": _summary(found, open_before)}


_BUILT_IN = ("DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL")


def _passed(rule_target: str, config: _Config, conn: _Connection) -> str:
    """Why mihomo passes over a rule that matches, or "" when it does not."""
    if rule_target not in _BUILT_IN and rule_target not in config.proxies and rule_target not in config.groups:
        return f"{rule_target} is not a proxy or group of the config, so mihomo goes on to the next rule"
    if rule_target == "PASS":
        return "the policy PASS sends the connection on to the next rule"
    if rule_target == config_gen.KILL_SWITCH_GROUP:
        return ("the kill switch's gate: while the exit node answers it is open (PASS) and mihomo goes on "
                "to the next rule; while the node does not answer, the connection is rejected here")
    if conn.network == "udp" and config.carries_udp(rule_target) is False:
        return f"{rule_target} cannot carry UDP, so mihomo goes on to the next rule"
    return ""


def _exit(rule_target: str, config: _Config) -> str:
    """The proxy a PROXY rule ends at: the selected node, or AUTO; "" for any other target."""
    return config.selected(rule_target) if rule_target == "PROXY" else ""


def _summary(found, open_before: bool) -> str:
    if found is None:
        text = "No rule matches, so mihomo sends the connection DIRECT"
    else:
        text = f"{found['line']} matches first: the policy is {found['policy']}"
        if found["exit"]:
            text += f", which uses {found['exit']}"
    if open_before:
        text += ". A rule before it was not evaluated, and it may match first"
    return text


def test(store, value: str, udp: bool = False, port: int = DEFAULT_PORT) -> dict:
    """Evaluate the rules of the config the state renders (see evaluate)."""
    cfg = config_gen.build_config(store.nodes_active_first(), store.data["rules"], store.data["settings"],
                                  auto_first=store.auto_first())
    return evaluate(cfg, value, udp=udp, port=port)
