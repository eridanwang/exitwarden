"""Routing rules: a rule's value and type as a mihomo rule line, the address ranges that always go
direct, the Cloudflare Tunnel edge, and the rule presets.

  * Routing rules may use wildcards. A rule's type is detected from its value (suffix, keyword,
    wildcard, IP-CIDR) or given explicitly (also exact domain, GEOIP, GEOSITE, process name).
  * The rules that send private address ranges direct come first in the config, so that SSH and
    LAN access are never cut off by the proxy.
"""

from __future__ import annotations

import ipaddress
import re


# Ranges that always go direct, which keeps SSH working. Their rules precede every user rule.
SAFE_DIRECT_CIDRS = [
    "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
]

# Edge ranges of Cloudflare Tunnel (cloudflared), sent direct when `cloudflared_coexist` is on.
# cloudflared discovers its edge with its own DNS resolver, which bypasses /etc/hosts; under
# fake-ip hijacking it gets a fake IP and the tunnel enters the proxy, where the TLS handshake to
# port 7844 is so unreliable (EOF, timeouts) that the tunnel keeps reconnecting. cfg["hosts"]
# gives it the real edge IPs, and these ranges send the traffic to those IPs direct.
EDGE_DIRECT_CIDRS = ["198.41.192.0/24", "198.41.200.0/24"]
EDGE_PORT = 7844                 # cloudflared connects to the edge on this port, over TCP and UDP

# argotunnel edge discovery names -> real edge IPs (anycast and stable; the two regions back each
# other up).
EDGE_HOSTS = {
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


# ---------------------------------------------------------------- rule classification
def is_ip_or_cidr(value: str):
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
        if is_ip_or_cidr(stripped) is not None:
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
            net = is_ip_or_cidr(value)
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
    net = is_ip_or_cidr(value)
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
