"""Share links and subscriptions to node dictionaries, and nodes back to share links.

Supported schemes:
  * hysteria2:// , hy2://     Hysteria 2
  * vless://                  VLESS (TLS, REALITY, ws, grpc)
  * vmess://                  VMess (base64 of a JSON object)
  * trojan://                 Trojan
  * ss://                     Shadowsocks (SIP002, and the form that is base64 as a whole)
  * tuic://                   TUIC v5

Percent-encoding is decoded, several links can be given at once (one per line), and a
subscription that is base64 as a whole is detected and decoded. A Clash YAML subscription is
read with yaml_lite. The result is a node dictionary, which the proxies module maps to an entry
of mihomo's `proxies` list.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from urllib.parse import urlsplit, unquote, parse_qs


# Raised for a link, proxy entry or node that cannot be converted; the message is for the user.
class ParseError(ValueError):
    pass


_SCHEMES = ("hysteria2://", "hy2://", "vless://", "vmess://",
            "trojan://", "ss://", "tuic://")


# ---------------------------------------------------------------- helpers
def _truthy(v: str) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _int(v, default: int = 0) -> int:
    """Lenient conversion to int that accepts "443", "1.0", None and garbage, so that one bad
    value does not abort the parsing of a whole subscription. Values that float() takes but
    int() cannot convert ('inf', '1e999', nan), and integers too large for float(), give the
    default too, as in values.safe_int."""
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return int(f) if math.isfinite(f) else default


def _normalize_fingerprint(v: str) -> str:
    """Normalise a certificate fingerprint to mihomo's 64 lowercase hex digits; "" if it is not hex.

    The pinSHA256 of a share link is usually a public key pin (``sha256/<base64>``), not the hex
    SHA-256 of the certificate that mihomo's ``fingerprint`` takes, and mihomo fails to start
    when it is given one.
    """
    s = v.strip().replace(":", "").lower()
    if len(s) == 64 and all(c in "0123456789abcdef" for c in s):
        return s
    return ""


def _raw_query(query: str, *keys: str) -> str:
    """Take a parameter value from the raw query string and decode it with unquote. parse_qs
    uses unquote_plus, which would turn a '+' in a password into a space."""
    wanted = {k.lower() for k in keys}
    for pair in query.split("&"):
        k, _, val = pair.partition("=")
        if k.lower() in wanted and val != "":
            return unquote(val)
    return ""


def _first(qs: dict, *keys: str, default: str = "") -> str:
    """The first non-empty value in a parse_qs result for several candidate keys, ignoring case."""
    lowered = {k.lower(): v for k, v in qs.items()}
    for k in keys:
        vals = lowered.get(k.lower())
        if vals:
            for val in vals:
                if val != "":
                    return val
    return default


def _port_or_default(port_s: str, default: int = 443) -> int:
    """A port must be a number in 1..65535; anything else gives the default."""
    if port_s.isdigit():
        p = int(port_s)
        if 1 <= p <= 65535:
            return p
    return default


def _split_hostport(hostport: str) -> tuple[str, int]:
    """Split host:port; handles IPv6 literals ([::1]:443, a bare 2001:db8::1) and a missing port.
    Anything from the first "/" on is not part of the address (SIP002 puts "/" after the port)."""
    hostport = hostport.strip().split("/", 1)[0]
    if hostport.startswith("["):  # IPv6 in square brackets, with or without a port
        m = re.match(r"^\[(?P<host>[^\]]+)\](?::(?P<port>\d+))?$", hostport)
        if not m:
            raise ParseError(f"Cannot parse the address: {hostport}")
        return m.group("host"), _port_or_default(m.group("port") or "")
    # A bare IPv6 literal (no brackets, two or more colons) is the address; the port is the default.
    if hostport.count(":") >= 2:
        return hostport, 443
    if ":" in hostport:
        host, _, port_s = hostport.rpartition(":")
        return host, _port_or_default(port_s)
    return hostport, 443


_PORT_LIST_RE = re.compile(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*")


def _split_hostports(hostport: str) -> tuple[str, int, str]:
    """_split_hostport for a Hysteria 2 authority, whose port part may be a port-hopping list
    ("example.com:123,5000-6000"). Returns (host, first port of the list, the list or "")."""
    m = re.fullmatch(r"(\[[^\]]+\]|[^:\[\]]*):([0-9,\-]+)", hostport.strip().split("/", 1)[0])
    if m and not m.group(2).isdigit() and _PORT_LIST_RE.fullmatch(m.group(2)):
        first = re.match(r"\d+", m.group(2)).group()
        return m.group(1).strip("[]"), _port_or_default(first), m.group(2)
    host, port = _split_hostport(hostport)
    return host, port, ""


def _alpn(raw: str) -> list[str]:
    return [a.strip() for a in raw.split(",") if a.strip()]


def _b64decode(s: str) -> str:
    """Lenient base64 decoding: the url-safe alphabet and missing padding are accepted."""
    s = s.strip()
    for variant in (s, s.replace("-", "+").replace("_", "/")):
        try:
            return base64.b64decode(variant + "=" * (-len(variant) % 4)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
    raise ParseError("Base64 decoding failed")


def _userinfo_hostport(netloc: str) -> tuple[str, str]:
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        return userinfo, hostport
    return "", netloc


def _base_node(name: str, typ: str, host: str, port: int) -> dict:
    if not host:
        raise ParseError("The server address is missing")
    return {"name": name.strip() or host, "type": typ, "server": host, "port": port}


def _net_fields(node: dict, network: str, *,
                ws_path="", ws_host="", grpc_sn=""):
    """Fill in the transport fields of a node. ws, httpupgrade and grpc are the transports whose
    options the proxies module emits; tcp sets nothing, and any other transport is refused, so
    that no node carries a network without its options."""
    network = (network or "tcp").lower()
    if network in ("ws", "httpupgrade"):
        node["network"] = network
        node["ws_path"] = ws_path or "/"
        node["ws_host"] = ws_host
    elif network == "grpc":
        node["network"] = "grpc"
        node["grpc_service_name"] = grpc_sn
    elif network not in ("", "tcp"):
        # h2, http, quic, xhttp, kcp, mkcp and the like need *-opts of their own, which this
        # project does not emit, and connecting as plain TCP instead is certain to fail. The link
        # is refused so that the user learns of it; in a subscription only this entry is skipped.
        raise ParseError(f"The {network} transport is not supported, "
                         "only tcp/ws/grpc/httpupgrade are")


def _reject_tcp_header(network: str, header) -> None:
    """A TCP transport with an HTTP header disguise needs options this project does not emit;
    connecting as plain TCP would fail, so such a link is refused."""
    header = str(header or "").strip().lower()
    if (network or "tcp").lower() == "tcp" and header not in ("", "none"):
        raise ParseError(f"TCP with a '{header}' header disguise is not supported")


# ---------------------------------------------------------------- hysteria2
def _parse_hysteria2(link: str) -> dict:
    sr = urlsplit(link)
    userinfo, hostport = _userinfo_hostport(sr.netloc)
    host, port, hop_ports = _split_hostports(hostport)
    qs = parse_qs(sr.query, keep_blank_values=True)

    password = unquote(userinfo) if userinfo else _raw_query(sr.query, "auth", "password")
    if not password:
        raise ParseError("The password is missing")

    obfs = _first(qs, "obfs").strip().lower()
    pin_raw = _first(qs, "pinSHA256", "pinsha256").strip()
    fingerprint = _normalize_fingerprint(pin_raw)

    node = _base_node(unquote(sr.fragment), "hysteria2", host, port)
    node.update({
        "password": password,
        "sni": _first(qs, "sni", "peer") or host,
        "skip_cert_verify": _truthy(_first(qs, "insecure", "allowInsecure", default="0")),
        "alpn": _alpn(_first(qs, "alpn")) or ["h3"],
        "obfs": obfs,
        # Read through _raw_query, like the password: unquote_plus would turn a '+' in the
        # obfuscation password into a space.
        "obfs_password": _raw_query(sr.query, "obfs-password", "obfs_password", "obfsParam"),
        "up": _first(qs, "up", "upmbps").strip(),
        "down": _first(qs, "down", "downmbps").strip(),
        "ports": _first(qs, "mport", "ports").strip() or hop_ports,
        "fingerprint": fingerprint,
        "pin_sha256": "" if fingerprint else pin_raw,
        "fast_open": _truthy(_first(qs, "fastopen", default="0")),
    })
    return node


# ---------------------------------------------------------------- vless
def _parse_vless(link: str) -> dict:
    sr = urlsplit(link)
    userinfo, hostport = _userinfo_hostport(sr.netloc)
    uuid = unquote(userinfo)
    if not uuid:
        raise ParseError("The VLESS link has no UUID")
    host, port = _split_hostport(hostport)
    qs = parse_qs(sr.query, keep_blank_values=True)

    security = _first(qs, "security").lower()
    network = _first(qs, "type", default="tcp").lower() or "tcp"
    _reject_tcp_header(network, _first(qs, "headerType"))
    pbk = _first(qs, "pbk")
    is_reality = security == "reality" or bool(pbk)   # a public key alone means REALITY

    node = _base_node(unquote(sr.fragment), "vless", host, port)
    node.update({
        "uuid": uuid,
        "tls": security in ("tls", "reality", "xtls") or is_reality,
        "sni": _first(qs, "sni", "peer"),
        "flow": _first(qs, "flow"),
        "client_fingerprint": _first(qs, "fp"),
        "alpn": _alpn(_first(qs, "alpn")),
        "skip_cert_verify": _truthy(_first(qs, "allowInsecure", "insecure", default="0")),
    })
    if is_reality:
        node["reality_pbk"] = pbk
        node["reality_sid"] = _first(qs, "sid")
    _net_fields(node, network, ws_path=_first(qs, "path"),
                ws_host=_first(qs, "host"), grpc_sn=_first(qs, "serviceName"))
    return node


# ---------------------------------------------------------------- vmess
def _parse_vmess(link: str) -> dict:
    raw = link[len("vmess://"):]
    try:
        j = json.loads(_b64decode(raw))
    except (json.JSONDecodeError, ValueError):
        raise ParseError("The VMess link is not base64 of a JSON object")
    if not isinstance(j, dict):   # JSON but not an object: j.get() below would raise AttributeError
        raise ParseError("The VMess link is not base64 of a JSON object")
    host = j.get("add", "")
    port = _int(j.get("port"), 443)
    if not host:
        raise ParseError("The VMess link has no server address")
    network = str(j.get("net", "tcp")).lower()
    _reject_tcp_header(network, j.get("type"))
    alpn_raw = j.get("alpn")
    alpn_str = alpn_raw if isinstance(alpn_raw, str) else (
        ",".join(str(x) for x in alpn_raw) if isinstance(alpn_raw, (list, tuple)) else "")

    node = _base_node(str(j.get("ps", "")), "vmess", host, port)
    node.update({
        "uuid": str(j.get("id", "")),
        "alter_id": _int(j.get("aid"), 0),
        "cipher": j.get("scy") or "auto",
        "tls": str(j.get("tls", "")).lower() in ("tls", "true", "1"),
        "sni": j.get("sni") or "",
        "alpn": _alpn(alpn_str),
        "skip_cert_verify": _truthy(str(j.get("skip-cert-verify", j.get("verify_cert", "0")))),
    })
    if not node["uuid"]:
        raise ParseError("The VMess link has no UUID")
    _net_fields(node, network, ws_path=j.get("path", ""),
                ws_host=j.get("host", ""), grpc_sn=j.get("path", ""))
    return node


# ---------------------------------------------------------------- trojan
def _parse_trojan(link: str) -> dict:
    sr = urlsplit(link)
    userinfo, hostport = _userinfo_hostport(sr.netloc)
    password = unquote(userinfo) if userinfo else _raw_query(sr.query, "password")
    if not password:
        raise ParseError("The Trojan link has no password")
    host, port = _split_hostport(hostport)
    qs = parse_qs(sr.query, keep_blank_values=True)
    network = _first(qs, "type", default="tcp").lower()

    node = _base_node(unquote(sr.fragment), "trojan", host, port)
    node.update({
        "password": password,
        "sni": _first(qs, "sni", "peer") or host,
        "skip_cert_verify": _truthy(_first(qs, "allowInsecure", "insecure", default="0")),
        "alpn": _alpn(_first(qs, "alpn")),
        "client_fingerprint": _first(qs, "fp"),
    })
    _net_fields(node, network, ws_path=_first(qs, "path"),
                ws_host=_first(qs, "host"), grpc_sn=_first(qs, "serviceName"))
    return node


# ---------------------------------------------------------------- shadowsocks
def _ss_userinfo(userinfo: str) -> tuple[str, str]:
    """Split the method:password of a SIP002 link. The userinfo is base64 or plain text (the
    2022-blake3 ciphers usually come as a plain method and a base64 password, which contains
    ':' and '-' and is not strict base64 as a whole).

    Decoding is strict (validate=True), so plain text with ':' always fails to decode and is
    then read as plain text. A lenient decoder (errors='ignore') could make garbage that happens
    to contain ':' out of a plain method:pass, and wrong credentials would be used silently."""
    s = userinfo.strip()
    for variant in (s, s.replace("-", "+").replace("_", "/")):
        try:
            dec = base64.b64decode(variant + "=" * (-len(variant) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if ":" in dec:
            m, p = dec.split(":", 1)
            return m, p
    if ":" in userinfo:                   # plain method:password
        m, p = unquote(userinfo).split(":", 1)
        return m, p
    raise ParseError("Cannot parse the user info of the Shadowsocks link")


def _parse_ss(link: str) -> dict:
    body = link[len("ss://"):]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)

    if "@" in body:                       # SIP002: base64(method:pass)@host:port
        userinfo, hostport = body.rsplit("@", 1)
        method, password = _ss_userinfo(userinfo)
        host, port = _split_hostport(hostport)
    else:                                 # base64 as a whole: base64(method:pass@host:port)
        dec = _b64decode(body)
        if "@" not in dec or ":" not in dec:
            raise ParseError("The format of the Shadowsocks link is not recognised")
        cred, hostport = dec.rsplit("@", 1)
        method, password = cred.split(":", 1)
        host, port = _split_hostport(hostport)

    node = _base_node(name, "ss", host, port)
    node.update({"cipher": method, "password": password})

    if query:
        qs = parse_qs(query, keep_blank_values=True)
        plugin_raw = _first(qs, "plugin")
        if plugin_raw:
            parts = plugin_raw.split(";")
            pname = parts[0]
            opts = {}
            for kv in parts[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    opts[k] = v
                elif kv:
                    opts[kv] = True
            if pname in ("obfs-local", "simple-obfs"):
                node["plugin"] = "obfs"
                node["plugin_opts"] = {"mode": opts.get("obfs", "http"),
                                       "host": opts.get("obfs-host", "")}
            elif pname == "v2ray-plugin":
                node["plugin"] = "v2ray-plugin"
                node["plugin_opts"] = {"mode": opts.get("mode", "websocket"),
                                       "host": opts.get("host", ""),
                                       "path": opts.get("path", "/")}
                if opts.get("tls"):
                    node["plugin_opts"]["tls"] = True
            else:
                node["plugin"] = pname
    return node


# ---------------------------------------------------------------- tuic
def _parse_tuic(link: str) -> dict:
    sr = urlsplit(link)
    userinfo, hostport = _userinfo_hostport(sr.netloc)
    if ":" in userinfo:
        uuid, password = userinfo.split(":", 1)
    else:
        uuid, password = userinfo, ""
    uuid, password = unquote(uuid), unquote(password)
    if not uuid:
        raise ParseError("The TUIC link has no UUID")
    host, port = _split_hostport(hostport)
    qs = parse_qs(sr.query, keep_blank_values=True)

    node = _base_node(unquote(sr.fragment), "tuic", host, port)
    node.update({
        "uuid": uuid,
        "password": password,
        "sni": _first(qs, "sni", "peer") or host,
        "alpn": _alpn(_first(qs, "alpn")) or ["h3"],
        # Empty unless the link states them: the proxies module supplies the defaults (bbr,
        # native), and node_to_link writes only what was stated.
        "congestion": _first(qs, "congestion_control", "congestion"),
        "udp_relay_mode": _first(qs, "udp_relay_mode"),
        # node_to_link writes allowInsecure, so it is accepted here as well (_first ignores case)
        # and skip-cert-verify survives an export and re-import.
        "skip_cert_verify": _truthy(_first(qs, "allow_insecure", "allowInsecure", "insecure", default="0")),
    })
    return node


# ---------------------------------------------------------------- dispatch
_PARSERS = {
    "hysteria2": _parse_hysteria2, "hy2": _parse_hysteria2,
    "vless": _parse_vless, "vmess": _parse_vmess,
    "trojan": _parse_trojan, "ss": _parse_ss, "tuic": _parse_tuic,
}


def parse_link(link: str) -> dict:
    """Parse one share link; its scheme selects the protocol. Raises ParseError on failure."""
    link = link.strip()
    if not link:
        raise ParseError("The link is empty")
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    fn = _PARSERS.get(scheme)
    if not fn:
        raise ParseError("The link type is not supported, "
                         "only hysteria2/hy2/vless/vmess/trojan/ss/tuic are")
    return fn(link)


def _maybe_base64_decode(text: str) -> str | None:
    """If the text as a whole looks like a base64 subscription, return it decoded; else None."""
    compact = re.sub(r"\s+", "", text)
    if not compact or "://" in text:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return None
    for variant in (compact, compact.replace("-", "+").replace("_", "/")):
        padded = variant + "=" * (-len(variant) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if "://" in decoded or "proxies:" in decoded:   # base64 of a list of links or of Clash YAML
            return decoded
    return None


def parse_many(text: str) -> tuple[list[dict], list[str]]:
    """Parse a text that may hold several lines or be a base64 subscription.

    Returns (nodes, error messages). Whatever can be parsed is parsed: a line that cannot adds
    an error message and the remaining lines are still read.
    """
    if not text or not text.strip():
        return [], ["The input is empty"]

    decoded = _maybe_base64_decode(text)
    if decoded is not None:
        text = decoded

    # No line is a link with a known scheme and the text looks like a Clash/mihomo YAML
    # subscription: it is read as YAML.
    has_link = any("://" in ln and ln.strip().split("://", 1)[0].lower() in _PARSERS
                   for ln in text.splitlines())
    if not has_link and "proxies:" in text:
        return parse_clash_yaml(text)

    nodes: list[dict] = []
    errors: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if "://" not in line or line.split("://", 1)[0].lower() not in _PARSERS:
            errors.append(f"Skipped, not a supported link: {line[:40]}")
            continue
        try:
            nodes.append(parse_link(line))
        except ParseError as e:
            errors.append(f"Parse failed: {e} (link: {line[:40]})")
        except Exception as e:  # malformed input: one bad line must not abort the whole parse
            errors.append(f"Unexpected error while parsing: {e} (link: {line[:40]})")
    if not nodes and not errors:
        errors.append("No share link found")
    return nodes, errors


# ---------------------------------------------------------------- Clash YAML
# mihomo proxy field -> node field; fields that need more than a rename are handled in proxy_to_node
_MIHOMO_FIELD_MAP = {
    "password": "password", "uuid": "uuid", "cipher": "cipher",
    "alterId": "alter_id", "flow": "flow", "client-fingerprint": "client_fingerprint",
    "fingerprint": "fingerprint", "obfs": "obfs", "obfs-password": "obfs_password",
    "up": "up", "down": "down", "ports": "ports", "plugin": "plugin",
    "congestion-controller": "congestion", "udp-relay-mode": "udp_relay_mode",
}
_SUPPORTED_TYPES = {"hysteria2", "vless", "vmess", "trojan", "ss", "tuic"}


def proxy_to_node(p: dict) -> dict:
    """Turn one entry of mihomo's proxies list into a node dictionary. Raises ParseError for an
    entry that is not supported or is incomplete."""
    t = str(p.get("type", "")).lower()
    t = {"hy2": "hysteria2", "shadowsocks": "ss"}.get(t, t)
    if t not in _SUPPORTED_TYPES:
        raise ParseError(f"The proxy type {t or '(none)'} is not supported")
    server = str(p.get("server", "")).strip()
    if server.startswith("[") and server.endswith("]"):
        server = server[1:-1]            # [::1] -> ::1; node_to_link adds the brackets itself
    if not server:
        raise ParseError("The server address is missing")
    node = _base_node(str(p.get("name") or server), t, server, _int(p.get("port"), 443))

    for src, dst in _MIHOMO_FIELD_MAP.items():
        if p.get(src) not in (None, ""):
            node[dst] = p[src]
    if "skip-cert-verify" in p:
        node["skip_cert_verify"] = bool(p["skip-cert-verify"])
    if p.get("tls"):
        node["tls"] = True
    if p.get("fast-open"):
        node["fast_open"] = True
    if "sni" not in node:
        sni = p.get("sni") or p.get("servername")
        if sni:
            node["sni"] = sni
    alpn = p.get("alpn")
    if isinstance(alpn, list):
        node["alpn"] = [str(a) for a in alpn]
    elif isinstance(alpn, str):
        node["alpn"] = _alpn(alpn)
    ro = p.get("reality-opts")
    if isinstance(ro, dict):
        node["reality_pbk"] = ro.get("public-key", "")
        node["reality_sid"] = ro.get("short-id", "")
        node["tls"] = True
    net = str(p.get("network", "")).lower()
    # As for share links (_net_fields): a transport other than ws, grpc and httpupgrade needs
    # opts that this project does not emit, and connecting as plain TCP is certain to fail. Such
    # a proxy (h2, http, quic, xhttp, kcp, mkcp, ...) is refused and the import skips it.
    if net not in ("", "tcp", "ws", "grpc", "httpupgrade"):
        raise ParseError(f"The {net} transport is not supported, "
                         "only tcp/ws/grpc/httpupgrade are")
    if net in ("ws", "grpc", "httpupgrade"):
        node["network"] = net
        ws = p.get("ws-opts")
        if isinstance(ws, dict):
            if net == "ws" and ws.get("v2ray-http-upgrade"):
                node["network"] = "httpupgrade"     # mihomo writes HTTPUpgrade as a mode of ws
            node["ws_path"] = ws.get("path", "/")
            h = ws.get("headers")
            if isinstance(h, dict):
                node["ws_host"] = h.get("Host") or h.get("host") or ""
        g = p.get("grpc-opts")
        if isinstance(g, dict):
            node["grpc_service_name"] = g.get("grpc-service-name", "")
    po = p.get("plugin-opts")
    if isinstance(po, dict):
        node["plugin_opts"] = dict(po)
    if t in ("vless", "vmess", "tuic") and not node.get("uuid"):
        raise ParseError(f"The {t} proxy has no UUID")
    # The proxies module emits 'fingerprint' (the SHA-256 of the certificate, in hex) for
    # hysteria2 only; the other protocols use client-fingerprint. Kept on their nodes, the field
    # would suggest an effect it does not have, so only hysteria2 nodes carry it.
    if t != "hysteria2":
        node.pop("fingerprint", None)
    # An unquoted password, uuid or short-id that looks like a number is read from YAML as one.
    # str() gives back the text as written (yaml_lite._Int); quote() and concatenation need text.
    for f in ("password", "uuid", "obfs_password", "reality_sid", "sni", "cipher"):
        if f in node and not isinstance(node[f], str):
            node[f] = str(node[f])
    # alterId may be a string or garbage in the YAML. It is made an int here with _int, like the
    # port, so that the node carries a clean number.
    if "alter_id" in node:
        node["alter_id"] = _int(node["alter_id"], 0)
    return node


# Type normalisation for node dictionaries, which the store applies to every node it takes in or
# loads. Nodes come from share links, Clash YAML, the panel's form and edits; one type per field
# prevents a TypeError in .strip(), quote(), concatenation or serialisation further on (a form
# can send name=2024, alpn="h3,h2" or a uuid made of digits).
_STR_FIELDS = ("name", "server", "password", "uuid", "obfs_password", "reality_sid",
               "reality_pbk", "sni", "cipher", "flow", "client_fingerprint", "obfs",
               "ws_path", "ws_host", "grpc_service_name", "fingerprint", "pin_sha256",
               "up", "down", "ports", "type", "congestion", "udp_relay_mode", "plugin",
               "username", "dialer_proxy")


def normalize_node(node: dict) -> dict:
    """Bring a node dictionary from any source to the field types the rest of the code expects.
    The argument is left unchanged; the result is a copy."""
    node = dict(node)
    for f in _STR_FIELDS:
        if f in node and node[f] is not None and not isinstance(node[f], str):
            node[f] = str(node[f])
        if isinstance(node.get(f), str):
            # A lone surrogate (from a "\ud83d"-style JSON escape) cannot be written as UTF-8.
            node[f] = node[f].encode("utf-8", "replace").decode("utf-8")
    if "port" in node:
        node["port"] = _int(node.get("port"), 443)
    if "alter_id" in node:
        node["alter_id"] = _int(node["alter_id"], 0)
    a = node.get("alpn")
    if isinstance(a, str):
        node["alpn"] = _alpn(a)
    elif a is not None and not isinstance(a, list):
        node["alpn"] = []
    # A form or JSON may deliver these as "false" or 0. They are made real booleans:
    # bool("false") is True, and the proxies module would then get the UDP decision wrong.
    for bf in ("udp", "fast_open"):
        if bf in node and not isinstance(node[bf], bool):
            node[bf] = _truthy(node[bf])
    return node


def parse_clash_yaml(text: str) -> tuple[list[dict], list[str]]:
    """Parse the proxies of a Clash/mihomo YAML subscription. Returns (nodes, error messages)."""
    from . import yaml_lite
    try:
        doc = yaml_lite.load(text)
    except yaml_lite.YamlError as e:
        return [], [f"The YAML could not be parsed: {e}"]
    if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
        return [], ["No proxies list found (not a Clash subscription?)"]
    nodes, errors = [], []
    for p in doc["proxies"]:
        if not isinstance(p, dict):
            continue
        try:
            nodes.append(proxy_to_node(p))
        except ParseError as e:
            errors.append(f"Skipped: {e} (proxy: {p.get('name', '?')})")
        except Exception as e:
            errors.append(f"Skipped after an unexpected error: {e} (proxy: {p.get('name', '?')})")
    if not nodes and not errors:
        errors.append("No proxy found in the proxies list")
    return nodes, errors


# ---------------------------------------------------------------- export
def node_to_link(node: dict) -> str:
    """Build the share link of a node dictionary (for export and copying)."""
    from urllib.parse import quote, urlencode

    t = node.get("type", "hysteria2")
    # http and socks5 nodes are chained exits and have no standard share link format. Raising
    # leaves them out of an export (/api/export skips a node whose link cannot be built) instead
    # of producing a made-up link; such nodes are entered and edited with the panel's form.
    if t in ("http", "socks5"):
        raise ParseError(f"Nodes of type {t} have no share link format; "
                         "enter them with the form in the panel")
    host = str(node.get("server", ""))
    if not host:
        raise ParseError("The server address is missing")
    hostb = f"[{host}]" if ":" in host else host
    port = node.get("port", 443)
    name = node.get("name", "")
    frag = ("#" + quote(str(name), safe="")) if name else ""

    if t == "vmess":
        net = node.get("network", "tcp")
        # Only the fields of the node's transport are written, so ws and grpc values do not mix.
        ws_host = node.get("ws_host", "") if net in ("ws", "httpupgrade") else ""
        path = (node.get("ws_path", "") if net in ("ws", "httpupgrade")
                else node.get("grpc_service_name", "") if net == "grpc" else "")
        j = {
            "v": "2", "ps": name, "add": host, "port": str(port),
            "id": str(node.get("uuid", "")), "aid": str(node.get("alter_id", 0)),
            "scy": node.get("cipher", "auto"), "net": net,
            "type": "none", "host": ws_host, "path": path,
            "tls": "tls" if node.get("tls") else "", "sni": node.get("sni", ""),
        }
        if node.get("alpn"):                       # alpn survives an export and re-import
            j["alpn"] = ",".join(str(a) for a in node["alpn"])
        if node.get("skip_cert_verify"):           # and so does skipping certificate verification
            j["skip-cert-verify"] = True
        return "vmess://" + base64.b64encode(
            json.dumps(j, ensure_ascii=False).encode()).decode()

    if t in ("vless", "trojan", "tuic"):
        params: dict[str, str] = {}
        net = node.get("network", "tcp")
        if t == "vless":
            cred = quote(str(node.get("uuid", "")), safe="")
            params["encryption"] = "none"
            params["security"] = "reality" if node.get("reality_pbk") else ("tls" if node.get("tls") else "none")
            params["type"] = net
            # flow is valid over plain TCP only (REALITY included), so ws and grpc links omit it.
            if node.get("flow") and net in ("tcp", ""):
                params["flow"] = node["flow"]
            if node.get("reality_pbk"):
                params["pbk"] = node["reality_pbk"]
                if node.get("reality_sid"):
                    params["sid"] = node["reality_sid"]
        elif t == "trojan":
            cred = quote(str(node.get("password", "")), safe="")
            if net != "tcp":
                params["type"] = net
        else:  # tuic
            cred = (quote(str(node.get("uuid", "")), safe="") + ":"
                    + quote(str(node.get("password", "")), safe=""))
            if node.get("congestion"):
                params["congestion_control"] = node["congestion"]
            if node.get("udp_relay_mode"):
                params["udp_relay_mode"] = node["udp_relay_mode"]
        if node.get("sni"):
            params["sni"] = node["sni"]
        if node.get("alpn"):
            params["alpn"] = ",".join(node["alpn"])
        if node.get("client_fingerprint"):
            params["fp"] = node["client_fingerprint"]
        if node.get("skip_cert_verify"):
            params["allowInsecure"] = "1"
        if net in ("ws", "httpupgrade"):       # httpupgrade uses the path and host of ws
            if node.get("ws_path"):
                params["path"] = node["ws_path"]
            if node.get("ws_host"):
                params["host"] = node["ws_host"]
        if net == "grpc" and node.get("grpc_service_name"):
            params["serviceName"] = node["grpc_service_name"]
        q = ("?" + urlencode(params)) if params else ""
        return f"{t}://{cred}@{hostb}:{port}{q}{frag}"

    if t == "ss":
        userinfo = base64.b64encode(
            f"{node.get('cipher','')}:{node.get('password','')}".encode()).decode().rstrip("=")
        q = ""
        if node.get("plugin"):                       # written back as the SIP002 plugin parameter
            opts = node.get("plugin_opts") or {}
            if node["plugin"] == "obfs":
                ps = f"obfs-local;obfs={opts.get('mode', 'http')}"
                if opts.get("host"):
                    ps += f";obfs-host={opts['host']}"
            elif node["plugin"] == "v2ray-plugin":
                ps = f"v2ray-plugin;mode={opts.get('mode', 'websocket')}"
                if opts.get("tls"):
                    ps += ";tls"
                if opts.get("host"):
                    ps += f";host={opts['host']}"
                if opts.get("path"):
                    ps += f";path={opts['path']}"
            else:
                ps = node["plugin"]
            q = "?" + urlencode({"plugin": ps})
        return f"ss://{userinfo}@{hostb}:{port}{q}{frag}"

    # hysteria2
    params = {}
    if node.get("sni") and node["sni"] != host:
        params["sni"] = node["sni"]
    if node.get("skip_cert_verify"):
        params["insecure"] = "1"
    if node.get("obfs"):
        params["obfs"] = node["obfs"]
        if node.get("obfs_password"):
            params["obfs-password"] = node["obfs_password"]
    if node.get("alpn") and node["alpn"] != ["h3"]:
        params["alpn"] = ",".join(node["alpn"])
    if node.get("ports"):
        params["mport"] = node["ports"]
    if node.get("up"):
        params["up"] = node["up"]
    if node.get("down"):
        params["down"] = node["down"]
    if node.get("pin_sha256"):
        params["pinSHA256"] = node["pin_sha256"]
    elif node.get("fingerprint"):
        params["pinSHA256"] = node["fingerprint"]
    if node.get("fast_open"):
        params["fastopen"] = "1"
    auth = quote(str(node.get("password", "")), safe="")
    q = ("?" + urlencode(params)) if params else ""
    return f"hysteria2://{auth}@{hostb}:{port}/{q}{frag}"
