"""Outbound HTTP that cannot be pointed at the local network: the host is resolved once, private
and reserved addresses are refused, and the connection is pinned to the public ones that passed.

Requests to an address that a user or another server names are made through it: a subscription,
the webhook, the mihomo download and its redirects.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse

from . import __version__, controller

USER_AGENT = "exitwarden/" + __version__

# Carrier-grade NAT (CGNAT, RFC 6598). Flags such as is_private do not cover this range, so it is
# refused explicitly.
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _validate_ip(ipstr: str) -> str:
    """Check that a resolved address is not private, local, reserved or CGNAT, and return it; an
    IPv4-mapped IPv6 address is judged and returned as the IPv4 address in it."""
    ip = ipaddress.ip_address(ipstr)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified or ip in _CGNAT):
        raise ValueError("The host must not point to a private, local or reserved address")
    return str(ip)


def host_header(host: str, port: int, scheme: str) -> str:
    """Value of the Host header: it carries the port unless that is the scheme's default, and an
    IPv6 literal goes in brackets."""
    name = f"[{host}]" if ":" in host else host
    return name if port == (443 if scheme == "https" else 80) else f"{name}:{port}"


def _load_settings(settings: dict | None) -> dict:
    if settings is not None:
        return settings
    from .store import Store
    return Store().data["settings"]


def _is_fake_ip(addr: str, settings: dict) -> bool:
    """Whether `addr` is a placeholder mihomo hands out in fake-ip mode: inside the configured
    range, or inside 198.18.0.0/15, the benchmark range that holds the default one."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    nets = [ipaddress.ip_network("198.18.0.0/15")]
    try:
        nets.append(ipaddress.ip_network(str(settings.get("fake_ip_range") or ""), strict=False))
    except ValueError:
        pass
    return any(ip.version == n.version and ip in n for n in nets)


def _real_addresses(host: str, settings: dict) -> list:
    """The real A records of `host` (and AAAA ones when IPv6 is on) as (family, address) pairs,
    asked from mihomo's resolver through its controller. Raises ValueError if mihomo cannot be
    asked; a name without records gives an empty list."""
    wanted = [("A", 1, socket.AF_INET)]
    if settings.get("ipv6"):
        wanted.append(("AAAA", 28, socket.AF_INET6))
    found, errors = [], []
    for qtype, code, family in wanted:
        try:
            reply = controller.request(
                "GET", f"/dns/query?name={urllib.parse.quote(host, safe='')}&type={qtype}", settings, timeout=8)
        except Exception as e:
            errors.append(str(e))
            continue
        for answer in (reply.get("Answer") or []) if isinstance(reply, dict) else []:
            if isinstance(answer, dict) and answer.get("type") == code and answer.get("data"):
                found.append((family, str(answer["data"]).strip()))
    if not found and len(errors) == len(wanted):
        raise ValueError(f"Cannot look up the real address of {host} through mihomo: {errors[0]}")
    return found


def resolve_public(host: str, settings: dict | None = None) -> list[str]:
    """Resolve `host` and return the public addresses to pin a connection to: IPv4 first, without
    duplicates, in the order they were returned.
    Private and reserved addresses are filtered out and never connected to, which is the defence
    against DNS rebinding. The host is refused only when no public address is left. A dual-stack
    host with a public A record and a placeholder or ULA AAAA record (as some CDNs return) is
    therefore not refused over that one address, and the connection can fall back to another
    public address when the first one cannot be reached."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        raise ValueError("The host name cannot be resolved")
    addrs = [(fam, sa[0]) for fam, _, _, _, sa in infos]
    settings = _load_settings(settings)
    if any(_is_fake_ip(addr, settings) for _, addr in addrs):
        # The system resolver is mihomo in fake-ip mode, so these are placeholders, not the host's
        # addresses. The real records are validated and pinned instead; the pinned connection
        # still enters the tunnel and is routed by mihomo, by address.
        addrs = _real_addresses(host, settings)
    v4, v6 = [], []
    rejected = 0
    for fam, addr in addrs:
        try:
            ok = _validate_ip(addr)           # a private or reserved address raises and is skipped
        except ValueError:
            rejected += 1
            continue
        (v4 if fam == socket.AF_INET else v6).append(ok)
    ips = list(dict.fromkeys(v4 + v6))
    if not ips:
        # No public address at all: either every address is private or reserved (rebinding, or a
        # target inside the network; refused), or the name resolved to nothing.
        raise ValueError("The host must not point to a private, local or reserved address"
                         if rejected else "The host name did not resolve to any address")
    return ips


def _create_pinned_sock(ips, port, timeout):
    """Try the validated addresses in order and return the first socket that connects; when none
    does, raise the last error."""
    last = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as e:
            last = e
    raise last or OSError("No address to connect to")


class PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to the validated addresses it was given (a list, tried in order) and never
    resolves the host again, which shuts out DNS rebinding between the check and the connect."""

    def __init__(self, host, ips, **kw):
        super().__init__(host, **kw)
        self._ips = ips if isinstance(ips, list) else [ips]

    def connect(self):
        self.sock = _create_pinned_sock(self._ips, self.port, self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ips, **kw):
        super().__init__(host, **kw)
        self._ips = ips if isinstance(ips, list) else [ips]

    def connect(self):
        sock = _create_pinned_sock(self._ips, self.port, self.timeout)
        # SNI and certificate verification use the real host name, while the connection goes to
        # the pinned, validated address.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _decode_body(data: bytes) -> str:
    """Decode a subscription response: UTF-8 first, then GB18030 (it covers GBK and GB2312,
    which providers in China often use), and last UTF-8 with replacement characters. Replacing
    keeps damage visible (U+FFFD in the text), where 'ignore' would drop bytes silently and turn
    an encoding problem into a truncated base64 block or a mangled node name."""
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def fetch_text(url: str, timeout: int = 30, max_bytes: int = 8 * 1024 * 1024,
               _max_redirects: int = 5, headers: dict | None = None) -> str:
    """Fetch the content of a subscription. This is a server-side request made by a root process,
    so it is guarded against SSRF:

    at every hop the host is resolved and checked, and the connection is pinned to the public
    addresses that passed, so nothing can be resolved differently between the check and the
    connect (DNS rebinding). Redirects are followed up to a limit and each target is checked
    again. A body over the size limit is an error; it is not cut off silently.
    `headers`, when given, receives the headers of the final answer, with names in lower case.
    """
    for _ in range(_max_redirects + 1):
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("The subscription URL must start with http(s)://")
        host = parts.hostname or ""
        if not host:
            raise ValueError("The subscription URL has no host name")
        port = parts.port or (443 if scheme == "https" else 80)
        ips = resolve_public(host)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if scheme == "https":
            conn = PinnedHTTPSConnection(host, ips, port=port, timeout=timeout,
                                         context=ssl.create_default_context())
        else:
            conn = PinnedHTTPConnection(host, ips, port=port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                               "Host": host_header(host, port, scheme)})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError("The subscription redirect has no Location header")
                url = urllib.parse.urljoin(url, loc)
                continue                       # the next hop is resolved, checked and pinned again
            if resp.status != 200:
                raise ValueError(f"The subscription returned HTTP {resp.status}")
            if headers is not None:
                headers.update((name.lower(), value) for name, value in resp.getheaders())
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("The subscription content exceeds the size limit")
            return _decode_body(data)
        finally:
            conn.close()
    raise ValueError("The subscription URL redirects too many times")


def download_to_file(url: str, dest: str, timeout: int = 600, _max_redirects: int = 5) -> None:
    """Download `url` to the file `dest` with the SSRF protection of fetch_text: at every hop the
    host is resolved and checked and the connection is pinned to the public addresses that passed
    (no second lookup, so no DNS rebinding), redirects are followed up to a limit and checked the
    same way, and a body over the size limit is an error.

    urllib's urlopen would resolve the mirror's host a second time and follow redirects to any
    host unchecked. The check in mihomo.apply_mirror would then not stop a mirror from reaching
    internal services or a metadata endpoint, or from delivering a binary of its choice, which
    runs as root.
    """
    # mihomo imports this module, so it is imported here and not at the top.
    from . import mihomo
    # A larger body is aborted: an oversized file or a compression bomb.
    max_bytes = 2 * mihomo._MAX_BIN_BYTES
    for _ in range(_max_redirects + 1):
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("The download URL must start with http(s)://")
        host = parts.hostname or ""
        if not host:
            raise ValueError("The download URL has no host name")
        port = parts.port or (443 if scheme == "https" else 80)
        ips = resolve_public(host)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if scheme == "https":
            conn = PinnedHTTPSConnection(host, ips, port=port, timeout=timeout,
                                         context=ssl.create_default_context())
        else:
            conn = PinnedHTTPConnection(host, ips, port=port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                               "Host": host_header(host, port, scheme)})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError("The download redirect has no Location header")
                url = urllib.parse.urljoin(url, loc)
                continue                  # the next hop is resolved, checked and pinned again
            if resp.status != 200:
                raise ValueError(f"The download returned HTTP {resp.status}")
            total = 0
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("The download exceeds the size limit and was aborted")
                    f.write(chunk)
            return
        finally:
            conn.close()
    raise ValueError("The download URL redirects too many times")
