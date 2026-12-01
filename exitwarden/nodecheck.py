"""Checks of a node that the panel adds or edits: the type of every field, the fields each protocol
needs, ports, UUIDs, keys, ciphers and transports, and the front node a chained exit names.

mihomo accepts more than passes here, and some of it cannot work: a transport the protocol does
not have is taken for plain TCP, a TUIC UUID that does not parse becomes the nil UUID, a port out of
range fails only when a connection is made. Such a node is refused with the reason instead of being
saved. The lists of ciphers are those that mihomo v1.19.27 accepts.

Each check raises ValueError with a message for the user.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import uuid

from .proxies import TRANSPORTS, XHTTP_MODES

TYPES = ("hysteria2", "vless", "vmess", "trojan", "ss", "tuic", "http", "socks5")
CHAINED_TYPES = ("http", "socks5")          # exits that are reached through a front node

SS_CIPHERS = (
    "none",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-ccm", "aes-192-ccm", "aes-256-ccm",
    "aes-128-gcm-siv", "aes-256-gcm-siv", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305", "rabbit128-poly1305", "aegis-128l", "aegis-256",
    "aez-384", "deoxys-ii-256-128", "lea-128-gcm", "lea-192-gcm", "lea-256-gcm",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20", "chacha20-ietf", "xchacha20",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "2022-blake3-chacha8-poly1305",
)
# The 2022 ciphers (SIP022) take base64 keys of a fixed size as the password, several of them
# separated by ':' for a server with several users.
SS_2022_KEY_BYTES = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
                     "2022-blake3-chacha20-poly1305": 32, "2022-blake3-chacha8-poly1305": 32}
VMESS_CIPHERS = ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb")
TUIC_CONGESTION = ("bbr", "cubic", "new_reno", "bbr_meta_v1", "bbr_meta_v2")
TUIC_UDP_RELAY = ("native", "quic")
HYSTERIA2_OBFS = ("salamander",)

_STRINGS = ("name", "type", "server", "password", "uuid", "cipher", "sni", "flow", "client_fingerprint",
            "reality_pbk", "reality_sid", "network", "ws_path", "ws_host", "grpc_service_name", "xhttp_mode",
            "obfs", "obfs_password", "up", "down", "ports", "fingerprint", "pin_sha256", "congestion",
            "udp_relay_mode", "plugin", "username", "dialer_proxy")
_BOOLEANS = ("tls", "skip_cert_verify", "fast_open", "udp")
# Every field a request may set, by the JSON type of its value. id and sub belong to the store.
FIELDS = {**{name: str for name in _STRINGS}, **{name: bool for name in _BOOLEANS},
          "port": int, "alter_id": int, "alpn": list, "plugin_opts": dict}
_STORE_FIELDS = ("id", "sub")

_HOST_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?")
_BANDWIDTH_RE = re.compile(r"\d+(?:\.\d+)?\s*(?:[kmgt]?bps)?", re.IGNORECASE)
_PORT_LIST_RE = re.compile(r"(\d+)(?:-(\d+))?")


def typed(fields: dict) -> dict:
    """The fields of a node as a request sends them, each checked for its JSON type. A field that
    is not a node field is refused; id and sub, which the store sets, are left out."""
    out = {}
    for key, value in fields.items():
        if key in _STORE_FIELDS:
            continue
        kind = FIELDS.get(key)
        if kind is None:
            raise ValueError(f"Unknown node field: {key}")
        if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError(f"{key} must be a whole number")
        if kind is not int and not isinstance(value, kind):
            raise ValueError(f"{key} must be " + {str: "a string", bool: "true or false", list: "a list",
                                                    dict: "an object"}[kind])
        if key == "alpn" and not all(isinstance(entry, str) for entry in value):
            raise ValueError("alpn must be a list of strings")
        if key == "plugin_opts" and not all(isinstance(k, str) and isinstance(v, (str, bool, int))
                                            for k, v in value.items()):
            raise ValueError("plugin_opts must map names to strings, numbers or true or false")
        out[key] = value
    return out


def new_node(fields: dict, nodes: list) -> dict:
    """A node for POST /api/nodes, checked against the nodes there are; returns what is stored."""
    node = typed(fields)
    if "type" not in node:
        raise ValueError("type is missing")
    check(node, nodes)
    return node


def edit(stored: dict, fields: dict, nodes: list) -> dict:
    """The fields of an edit for PUT /api/nodes/<id>, checked by the node they make out of `stored`;
    returns them."""
    patch = typed(fields)
    check({**stored, **patch}, nodes, stored.get("id"))
    return patch


def check(node: dict, nodes: list, own_id=None) -> None:
    """Check a complete node: its type, server and port, what its protocol needs, and its front
    node. `nodes` are the nodes of the state; `own_id` is the node's id when it is in them."""
    kind = node.get("type")
    if kind not in TYPES:
        raise ValueError(f"type must be one of {', '.join(TYPES)}")
    _server(node.get("server"))
    port = node.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be a whole number from 1 to 65535")
    if str(node.get("name") or "").strip() and len(str(node["name"])) > 200:
        raise ValueError("name must have at most 200 characters")
    for entry in node.get("alpn") or []:
        if not entry.strip() or re.search(r"[\s,]", entry):
            raise ValueError(f"alpn: {entry!r} is not a protocol name")
    if re.search(r"\s", str(node.get("sni") or "")):
        raise ValueError("sni must be a host name")
    _transport(node)
    {"hysteria2": _hysteria2, "vless": _vless, "vmess": _vmess, "trojan": _trojan, "ss": _ss, "tuic": _tuic,
     "http": _exit, "socks5": _exit}[kind](node)
    _front(node, nodes, own_id)


def _server(server) -> None:
    if not isinstance(server, str) or not server.strip():
        raise ValueError("server is missing")
    try:
        ipaddress.ip_address(server.strip())
        return
    except ValueError:
        pass
    if not _HOST_RE.fullmatch(server.strip()):
        raise ValueError(f"server: {server!r} is not a host name or an IP address")


def _required(node: dict, key: str) -> str:
    value = str(node.get(key) or "")
    if not value:
        raise ValueError(f"{key} is missing")
    return value


def _transport(node: dict) -> None:
    """The network and its fields: one the protocol has in mihomo, a path that starts with '/',
    host names, and an xhttp mode mihomo knows."""
    network = str(node.get("network") or "")
    allowed = TRANSPORTS.get(node["type"])
    if allowed is None:
        if network not in ("", "tcp"):
            raise ValueError(f"network: {node['type']} has no transport to choose")
        return
    if network and network not in allowed:
        raise ValueError(f"network must be one of {', '.join(allowed)} for {node['type']}")
    path = str(node.get("ws_path") or "")
    if path and not path.startswith("/"):
        raise ValueError("ws_path must start with /")
    for name in str(node.get("ws_host") or "").split(","):
        if name.strip() and re.search(r"\s", name.strip()):
            raise ValueError(f"ws_host: {name.strip()!r} is not a host name")
    mode = str(node.get("xhttp_mode") or "")
    if mode and mode not in XHTTP_MODES:
        raise ValueError(f"xhttp_mode must be one of {', '.join(XHTTP_MODES)}")


def _hysteria2(node: dict) -> None:
    _required(node, "password")
    obfs = str(node.get("obfs") or "")
    if obfs and obfs not in HYSTERIA2_OBFS:
        raise ValueError(f"obfs must be empty or {' or '.join(HYSTERIA2_OBFS)}")
    if obfs and not node.get("obfs_password"):
        raise ValueError("obfs_password is missing: obfuscation needs a password")
    for key in ("up", "down"):
        value = str(node.get(key) or "").strip()
        if value and not _BANDWIDTH_RE.fullmatch(value):
            raise ValueError(f"{key} must be a bandwidth such as 50 Mbps")
    ports = str(node.get("ports") or "").strip()
    for part in ports.split(",") if ports else []:
        match = _PORT_LIST_RE.fullmatch(part.strip())
        low = int(match.group(1)) if match else 0
        high = int(match.group(2) or low) if match else 0
        if not (1 <= low <= high <= 65535):
            raise ValueError("ports must be ports and port ranges such as 20000-30000,443")
    fingerprint = str(node.get("fingerprint") or "").replace(":", "")
    if fingerprint and not re.fullmatch(r"[0-9A-Fa-f]{64}", fingerprint):
        raise ValueError("fingerprint must be the SHA-256 of the certificate in 64 hex digits")


def _id(node: dict) -> str:
    """The uuid of VLESS and VMess: mihomo takes a UUID, and any other string for the UUID derived
    from it (as Xray does)."""
    value = _required(node, "uuid")
    if re.search(r"\s", value):
        raise ValueError("uuid must not contain spaces")
    return value


def _vless(node: dict) -> None:
    _id(node)
    flow = str(node.get("flow") or "")
    if flow and not flow.startswith("xtls-rprx-vision"):
        raise ValueError("flow must be empty or xtls-rprx-vision")
    public_key = str(node.get("reality_pbk") or "")
    if public_key:
        try:
            raw = base64.urlsafe_b64decode(public_key + "=" * (-len(public_key) % 4))
        except (binascii.Error, ValueError):
            raw = b""
        if not re.fullmatch(r"[A-Za-z0-9_-]+", public_key) or len(raw) != 32:
            raise ValueError("reality_pbk must be the REALITY public key: 32 bytes in base64url without padding")
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){0,8}", str(node.get("reality_sid") or "")):
        raise ValueError("reality_sid must be the REALITY short ID: up to 16 hex digits, an even number of them")


def _vmess(node: dict) -> None:
    _id(node)
    alter_id = node.get("alter_id", 0)
    if isinstance(alter_id, bool) or not isinstance(alter_id, int) or not 0 <= alter_id <= 65535:
        raise ValueError("alter_id must be a whole number from 0 to 65535")
    cipher = str(node.get("cipher") or "")
    if cipher and cipher.lower() not in VMESS_CIPHERS:
        raise ValueError(f"cipher must be one of {', '.join(VMESS_CIPHERS)}")


def _trojan(node: dict) -> None:
    _required(node, "password")


def _ss(node: dict) -> None:
    cipher = _required(node, "cipher")
    if cipher not in SS_CIPHERS:
        raise ValueError(f"cipher: {cipher} is not a Shadowsocks cipher that mihomo knows")
    password = _required(node, "password")
    size = SS_2022_KEY_BYTES.get(cipher)
    for key in password.split(":") if size else []:
        try:
            ok = len(base64.b64decode(key, validate=True)) == size
        except (binascii.Error, ValueError):
            ok = False
        if not ok:
            raise ValueError(f"password: {cipher} takes keys of {size} bytes in base64")


def _tuic(node: dict) -> None:
    try:
        uuid.UUID(_required(node, "uuid"))
    except ValueError:
        raise ValueError("uuid must be a UUID such as 11111111-2222-3333-4444-555555555555") from None
    _required(node, "password")
    congestion = str(node.get("congestion") or "")
    if congestion and congestion not in TUIC_CONGESTION:
        raise ValueError(f"congestion must be one of {', '.join(TUIC_CONGESTION)}")
    relay = str(node.get("udp_relay_mode") or "")
    if relay and relay not in TUIC_UDP_RELAY:
        raise ValueError(f"udp_relay_mode must be one of {', '.join(TUIC_UDP_RELAY)}")


def _exit(node: dict) -> None:
    if not node.get("dialer_proxy"):
        raise ValueError("A chained exit needs a front node (dialer_proxy)")


def _front(node: dict, nodes: list, own_id) -> None:
    """A node that names a front node is reached through it, so the front must exist and must not
    be chained itself; and a node that is the front of another cannot become chained, which rules
    out chains of two links and cycles."""
    front_id = str(node.get("dialer_proxy") or "")
    if not front_id:
        return
    if own_id is not None and front_id == own_id:
        raise ValueError("A node cannot be its own front node")
    front = next((n for n in nodes if n.get("id") == front_id), None)
    if front is None:
        raise ValueError(f"The front node {front_id} does not exist")
    if front.get("dialer_proxy") or front.get("type") in CHAINED_TYPES:
        raise ValueError(f"The front node {front.get('name') or front_id} is a chained exit itself; "
                         "choose a node that is not chained")
    if own_id is not None:
        behind = [n for n in nodes if n.get("dialer_proxy") == own_id and n.get("id") != own_id]
        if behind:
            raise ValueError(f"This node is the front node of {behind[0].get('name') or behind[0].get('id')}, "
                             "so it cannot be chained itself")
