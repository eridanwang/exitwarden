"""Nodes as entries of mihomo's proxies list: one builder per protocol, the transports, whether an
outbound can carry UDP, and the names mihomo knows the nodes by.
"""

from __future__ import annotations

import re

from . import values

# The transports that carry each protocol in mihomo, by mihomo's network names: h2 is HTTP/2, http
# is TCP with an HTTP header, and httpupgrade is rendered as a mode of ws. mihomo takes a network
# it does not have for the protocol for plain TCP, so the parser and the panel accept these only.
TRANSPORTS = {
    "vless": ("tcp", "ws", "httpupgrade", "grpc", "h2", "http", "xhttp"),
    "vmess": ("tcp", "ws", "httpupgrade", "grpc", "h2", "http"),
    "trojan": ("tcp", "ws", "httpupgrade", "grpc"),
}
# The modes of xhttp; with auto, mihomo chooses one by whether REALITY is used.
XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")


def _port(node: dict) -> int:
    """The node's port as an int in 1..65535. A missing or invalid port becomes 443, so that a bad
    port does not break render."""
    p = values.safe_int(node.get("port"), 443)
    return p if 1 <= p <= 65535 else 443


def _udp(node: dict, settings: dict) -> bool:
    """Whether the outbound relays UDP. With `disable_proxy_udp` on it never does (TCP only, so
    browsers do not use QUIC); otherwise the node's own `udp` field decides, True by default.
    hysteria2 and tuic are UDP protocols and do not call this."""
    if settings.get("disable_proxy_udp"):
        return False
    return bool(node.get("udp", True))


def _hosts(node: dict) -> list:
    """The hosts in a node's ws_host, which h2 and the HTTP header of http take as a list."""
    return [h.strip() for h in str(node.get("ws_host") or "").split(",") if h.strip()]


def _apply_transport(p: dict, node: dict):
    """Writes the transport of the node into the mihomo proxy, when it is one the protocol has in
    mihomo (TRANSPORTS); ws_path and ws_host are the path and host of every transport that has
    them. mihomo has no network called httpupgrade: HTTPUpgrade is its WebSocket transport with
    `v2ray-http-upgrade` set in ws-opts. Any other network is not written: mihomo would take it
    for plain TCP anyway."""
    net = node.get("network")
    if net not in TRANSPORTS.get(p["type"], ()):
        return
    path = node.get("ws_path") or "/"
    if net in ("ws", "httpupgrade"):
        p["network"] = "ws"
        ws = {"path": path}
        if node.get("ws_host"):
            ws["headers"] = {"Host": node["ws_host"]}
        if net == "httpupgrade":
            ws["v2ray-http-upgrade"] = True
        p["ws-opts"] = ws
    elif net == "grpc":
        p["network"] = net
        if node.get("grpc_service_name"):
            p["grpc-opts"] = {"grpc-service-name": node["grpc_service_name"]}
    elif net == "h2":
        p["network"] = net
        p["h2-opts"] = {"path": path}
        if _hosts(node):
            p["h2-opts"]["host"] = _hosts(node)
    elif net == "http":
        p["network"] = net
        p["http-opts"] = {"method": "GET", "path": [path]}
        if _hosts(node):
            p["http-opts"]["headers"] = {"Host": _hosts(node)}
    elif net == "xhttp":
        p["network"] = net
        xhttp = {"path": path}
        if node.get("ws_host"):
            xhttp["host"] = node["ws_host"]
        if node.get("xhttp_mode"):
            xhttp["mode"] = node["xhttp_mode"]
        p["xhttp-opts"] = xhttp


def _proxy_hysteria2(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "hysteria2",
        "server": node["server"], "port": _port(node),
        "password": str(node.get("password", "")),
        "sni": node.get("sni") or node["server"],
        "skip-cert-verify": bool(node.get("skip_cert_verify", False)),
        "alpn": node.get("alpn") or ["h3"],
        "up": values.bandwidth(node.get("up") or settings.get("default_up"), "20 Mbps"),
        "down": values.bandwidth(node.get("down") or settings.get("default_down"), "100 Mbps"),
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
    return p


def _proxy_vmess(node: dict, settings: dict) -> dict:
    p = {
        "name": node["name"], "type": "vmess",
        "server": node["server"], "port": _port(node),
        "uuid": str(node.get("uuid", "")), "alterId": values.safe_int(node.get("alter_id"), 0),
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
    next rule. Unless a NETWORK,udp rule further down takes it (see build_config), the UDP ends up
    unmatched, and mihomo sends unmatched UDP DIRECT: it leaves through the physical interface
    with the host's real public IP (WebRTC, QUIC and every other UDP flow leak). This is how a
    chained residential exit leaks the real IP (mihomo issues #2426 and #1573).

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
# names would collide with the policy or group, and the config would fail validation. The group of
# the kill switch is one of them too; _reserved_names adds it.
_RESERVED_NAMES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE",
                   "GLOBAL", "PROXY", "AUTO"}


def _reserved_names() -> set:
    from . import config_gen                 # config_gen imports this module
    return _RESERVED_NAMES | {config_gen.KILL_SWITCH_GROUP}


def display_names(nodes: list[dict]) -> dict:
    """A map from node id to the name mihomo knows the node by, deduplicated and clear of reserved
    names.

    build_config passes the node names through dedup_names (a repeated name gets " #2", a
    reserved one gets "·"), so a proxy name in config.yaml can differ from the `name` in
    state.json. The panel must use the names from here when it switches or tests a node through
    the controller API, and pass the same nodes that were rendered (normally nodes_active_first);
    otherwise it addresses a name that does not exist and the call fails.
    """
    out: dict = {}
    for n in dedup_names([x for x in (nodes or []) if x.get("server")]):
        if n.get("id"):
            out[n["id"]] = n["name"]
    return out


def dedup_names(nodes: list[dict]) -> list[dict]:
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
    reserved = _reserved_names()
    for i in order:
        n = out[i]
        # str(): a hand-edited state or a form may store the name as an int or a list, and
        # .strip() would fail on those.
        base = re.sub(r"\s*,\s*", " ", str(n.get("name") or n.get("server") or "Node")).strip() or "Node"
        if base.upper() in reserved:
            base = base + "·"          # keeps it apart from PROXY, AUTO and built-ins like DIRECT
        name, k = base, 1
        while name in used:
            k += 1
            name = f"{base} #{k}"
        used.add(name)
        n["name"] = name
    return out
