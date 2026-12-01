#!/usr/bin/env python3
"""Client-side probes for the lab. Each call makes one attempt and prints one JSON object.

    probe.py http URL [--dns SERVER] [--family 4|6] [--timeout S]
    probe.py udp HOST PORT [--timeout S]
    probe.py tcp HOST PORT [--connect-only] [--timeout S]
    probe.py dns SERVER NAME [--type A|AAAA] [--tcp] [--port N] [--timeout S]
    probe.py doh URL NAME [--type A|AAAA] [--post] [--timeout S]
    probe.py panel BASE METHOD PATH [JSON] [--password P | --token T]
    probe.py gate [--state FILE] [--timeout S]
    probe.py watch --out FILE --stop FILE [--interval S] [--http URL]... [--udp HOST:PORT]...
    probe.py stream URL --out FILE [--timeout S]

A successful result has "ok": true; for the lab's own services it carries "peer", the address the
service saw the request come from. A failed one has "ok": false, "stage" (dns, connect, tls,
exchange) and "error": refused, timeout, unreachable, prohibited, reset, tls (a TLS handshake that
failed, such as a certificate that is not trusted), or the name of the exception.
`http` resolves the name with the system resolver, or with --dns by asking that server directly;
an https:// URL is fetched over TLS, with the certificate verified against the machine's trusted
certificates. `doh` asks a DNS-over-HTTPS server (RFC 8484) with a GET, or with --post a POST, and
verifies its certificate the same way.
`panel` logs in with the password, or uses the token of an earlier login; its result carries the
token. With an https:// BASE it does not verify the certificate, which is self-signed, and reports
its SHA-256 fingerprint as "certificate" instead.
`gate` asks mihomo's controller for the selection of the kill switch's KILL-SWITCH group, with the
controller's address and secret from exitwarden's state file, and reports it as "gate": open,
blocked or unknown.
`watch` repeats its probes until the stop file appears and appends every result to the out file.
`stream` downloads a body that arrives slowly and appends a line with the bytes so far to the out
file whenever some arrive, then a last line that says whether the whole body arrived ("done").
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import sys
import time
import urllib.parse

_ERRORS = {errno.ECONNREFUSED: "refused", errno.ETIMEDOUT: "timeout", errno.EHOSTUNREACH: "unreachable",
           errno.ENETUNREACH: "unreachable", errno.EPERM: "prohibited", errno.EACCES: "prohibited",
           errno.ECONNRESET: "reset", errno.EPIPE: "reset"}


def failure(stage: str, exc: BaseException) -> dict:
    if isinstance(exc, socket.timeout):
        kind = "timeout"
    elif isinstance(exc, socket.gaierror):
        kind = "resolver"
    elif isinstance(exc, ssl.SSLError):
        kind = "tls"
    elif isinstance(exc, OSError) and exc.errno in _ERRORS:
        kind = _ERRORS[exc.errno]
    else:
        kind = type(exc).__name__
    return {"ok": False, "stage": stage, "error": kind, "detail": str(exc)[:200]}


def dns_message(name: str, qtype: str = "A", ident: int = 0) -> bytes:
    """A DNS query for `name` with recursion desired."""
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    query += b"".join(bytes([len(part)]) + part.encode() for part in name.rstrip(".").split(".")) + b"\0"
    return query + struct.pack("!HH", {"A": 1, "AAAA": 28}[qtype], 1)


def dns_addresses(reply: bytes) -> list:
    """The addresses in the answer section of a DNS reply. Raises OSError for an error code."""
    _id, flags, _qd, answers = struct.unpack("!HHHH", reply[:8])
    if flags & 0x000F:
        raise OSError(f"the server answered with error code {flags & 0x000F}")
    at = 12
    while reply[at]:
        at += 1 + reply[at]
    at += 5
    found = []
    for _ in range(answers):
        at += 2 if reply[at] & 0xC0 else reply.index(b"\0", at) - at + 1
        kind, _cls, _ttl, size = struct.unpack("!HHIH", reply[at:at + 10])
        at += 10
        if kind == 1 and size == 4:
            found.append(socket.inet_ntop(socket.AF_INET, reply[at:at + 4]))
        elif kind == 28 and size == 16:
            found.append(socket.inet_ntop(socket.AF_INET6, reply[at:at + 16]))
        at += size
    return found


def dns_query(server: str, name: str, qtype: str = "A", tcp: bool = False, timeout: float = 3.0,
              port: int = 53) -> list:
    """Ask one server and return the addresses in its answer. Raises OSError on any failure."""
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    query = dns_message(name, qtype, os.getpid() & 0xFFFF)
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, port))
        if tcp:
            s.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", s.recv(2))[0]
            reply = b""
            while len(reply) < size:
                reply += s.recv(size - len(reply))
        else:
            s.send(query)
            reply = s.recv(4096)
    return dns_addresses(reply)


def do_doh(url: str, name: str, qtype: str = "A", post: bool = False, timeout: float = 4.0) -> dict:
    parts = urllib.parse.urlsplit(url)
    query = dns_message(name, qtype)
    headers = {"Accept": "application/dns-message"}
    target = parts.path or "/"
    if post:
        headers["Content-Type"] = "application/dns-message"
    else:
        target += "?dns=" + base64.urlsafe_b64encode(query).decode().rstrip("=")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                       context=ssl.create_default_context())
    try:
        conn.request("POST" if post else "GET", target, query if post else None, headers)
        response = conn.getresponse()
        reply = response.read()
        if response.status != 200:
            return {"ok": False, "stage": "exchange", "error": f"HTTP {response.status}",
                    "detail": reply[:200].decode("utf-8", "replace")}
        return {"ok": True, "status": response.status, "type": response.getheader("Content-Type"),
                "answers": dns_addresses(reply)}
    except (OSError, http.client.HTTPException, struct.error, IndexError) as e:
        return failure("exchange", e)
    finally:
        conn.close()


def do_http(url: str, dns=None, family: int = 4, timeout: float = 4.0) -> dict:
    parts = urllib.parse.urlsplit(url)
    secure = parts.scheme == "https"
    host, port = parts.hostname, parts.port or (443 if secure else 80)
    want = socket.AF_INET6 if family == 6 else socket.AF_INET
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        address = host
    except OSError:
        try:
            if dns:
                found = dns_query(dns, host, "AAAA" if family == 6 else "A", timeout=timeout)
                if not found:
                    return {"ok": False, "stage": "dns", "error": "no address", "detail": host}
                address = found[0]
            else:
                address = socket.getaddrinfo(host, port, want, socket.SOCK_STREAM)[0][4][0]
        except OSError as e:
            return failure("dns", e)
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
    except OSError as e:
        return dict(failure("connect", e), address=address)
    if secure:
        try:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        except OSError as e:
            sock.close()
            return dict(failure("tls", e), address=address)
    try:
        conn = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(host, port, timeout=timeout)
        conn.sock = sock
        conn.request("GET", (parts.path or "/") + ("?" + parts.query if parts.query else ""),
                     headers={"User-Agent": "exitwarden-lab-probe"})
        response = conn.getresponse()
        text = response.read(65536).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as e:
        return dict(failure("exchange", e), address=address)
    finally:
        sock.close()
    result = {"ok": True, "status": response.status, "address": address}
    try:
        body = json.loads(text)
        result["body"] = body
        if isinstance(body, dict) and "peer" in body:
            result["peer"] = body["peer"]
    except ValueError:
        result["body"] = text[:2000]
    return result


def do_udp(host: str, port: int, timeout: float = 3.0) -> dict:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.send(b"probe")
            return {"ok": True, **json.loads(s.recv(4096))}
    except (OSError, ValueError) as e:
        return failure("exchange", e)


def do_tcp(host: str, port: int, timeout: float = 3.0, connect_only: bool = False) -> dict:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        return failure("connect", e)
    with sock:
        if connect_only:
            return {"ok": True}
        try:
            data = sock.recv(4096)
            return {"ok": True, **(json.loads(data) if data.strip().startswith(b"{") else {})}
        except (OSError, ValueError) as e:
            return failure("exchange", e)


def do_panel(base: str, method: str, path: str, body=None, password=None, timeout: float = 30.0,
             token=None) -> dict:
    """One request to the management panel, logging in first when a password is given, or with the
    token of an earlier login."""
    parts = urllib.parse.urlsplit(base)
    headers = {"X-Requested-With": "exitwarden", "Content-Type": "application/json"}
    seen = {}

    def call(verb, target, payload):
        if parts.scheme == "https":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
        conn.request(verb, target, json.dumps(payload) if payload is not None else None, headers)
        if parts.scheme == "https":
            digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().upper()
            seen["certificate"] = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
        response = conn.getresponse()
        text = response.read().decode("utf-8", "replace")
        conn.close()
        try:
            return response.status, json.loads(text)
        except ValueError:
            return response.status, text[:2000]

    try:
        if token is None and password is not None:
            status, answer = call("POST", "/api/login", {"password": password})
            if status != 200 or not isinstance(answer, dict) or not answer.get("token"):
                return {"ok": False, "stage": "login", "status": status, "body": answer}
            token = answer["token"]
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        status, answer = call(method.upper(), path, body)
    except (OSError, http.client.HTTPException) as e:
        return failure("connect", e)
    return {"ok": 200 <= status < 300, "status": status, "body": answer, **seen,
            **({"token": token} if token is not None else {})}


def do_gate(state: str, timeout: float = 5.0) -> dict:
    try:
        with open(state, encoding="utf-8") as f:
            settings = json.load(f)["settings"]
        parts = urllib.parse.urlsplit("//" + (settings.get("external_controller") or "127.0.0.1:9090"))
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
        conn.request("GET", "/proxies/KILL-SWITCH", headers={"Authorization": "Bearer " + settings.get("secret", "")})
        response = conn.getresponse()
        body = json.loads(response.read() or b"{}") if response.status == 200 else {}
        conn.close()
    except (OSError, ValueError, KeyError, http.client.HTTPException) as e:
        return failure("exchange", e)
    return {"ok": True, "gate": {"PASS": "open", "REJECT": "blocked"}.get(body.get("now"), "unknown")}


def do_watch(out: str, stop: str, interval: float, urls: list, udps: list) -> None:
    with open(out, "a", encoding="utf-8") as f:
        while not os.path.exists(stop):
            started = time.time()
            for url in urls:
                f.write(json.dumps({"t": round(time.time(), 3), "target": url, **do_http(url, timeout=1.5)}) + "\n")
            for item in udps:
                host, port = item.rsplit(":", 1)
                f.write(json.dumps({"t": round(time.time(), 3), "target": "udp " + item,
                                    **do_udp(host.strip("[]"), int(port), timeout=1.0)}) + "\n")
            f.flush()
            time.sleep(max(0.0, interval - (time.time() - started)))


def do_stream(url: str, out: str, timeout: float = 10.0) -> None:
    parts = urllib.parse.urlsplit(url)
    started, total, expected, error = time.time(), 0, None, ""
    with open(out, "a", encoding="utf-8") as f:
        try:
            address = socket.getaddrinfo(parts.hostname, parts.port or 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
            conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
            conn.sock = socket.create_connection((address, parts.port or 80), timeout=timeout)
            conn.request("GET", parts.path + ("?" + parts.query if parts.query else ""))
            response = conn.getresponse()
            expected = int(response.getheader("Content-Length") or 0)
            while True:
                data = response.read1(65536)
                if not data:
                    break
                total += len(data)
                f.write(json.dumps({"t": round(time.time(), 3), "bytes": total}) + "\n")
                f.flush()
            conn.close()
        except (OSError, http.client.HTTPException, ValueError) as e:
            error = failure("exchange", e)["error"]
        f.write(json.dumps({"t": round(time.time(), 3), "started": round(started, 3), "bytes": total,
                            "expected": expected, "done": bool(expected) and total == expected,
                            "error": error}) + "\n")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="command", required=True)
    h = sub.add_parser("http")
    h.add_argument("url")
    h.add_argument("--dns")
    h.add_argument("--family", type=int, default=4)
    h.add_argument("--timeout", type=float, default=4.0)
    for name in ("udp", "tcp"):
        s = sub.add_parser(name)
        s.add_argument("host")
        s.add_argument("port", type=int)
        s.add_argument("--timeout", type=float, default=3.0)
        if name == "tcp":
            s.add_argument("--connect-only", action="store_true")
    d = sub.add_parser("dns")
    d.add_argument("server")
    d.add_argument("name")
    d.add_argument("--type", default="A")
    d.add_argument("--tcp", action="store_true")
    d.add_argument("--port", type=int, default=53)
    d.add_argument("--timeout", type=float, default=3.0)
    o = sub.add_parser("doh")
    o.add_argument("url")
    o.add_argument("name")
    o.add_argument("--type", default="A")
    o.add_argument("--post", action="store_true")
    o.add_argument("--timeout", type=float, default=4.0)
    n = sub.add_parser("panel")
    n.add_argument("base")
    n.add_argument("method")
    n.add_argument("path")
    n.add_argument("body", nargs="?")
    n.add_argument("--password")
    n.add_argument("--token")
    n.add_argument("--timeout", type=float, default=30.0)
    g = sub.add_parser("gate")
    g.add_argument("--state", default="/etc/exitwarden/state.json")
    g.add_argument("--timeout", type=float, default=5.0)
    w = sub.add_parser("watch")
    w.add_argument("--out", required=True)
    w.add_argument("--stop", required=True)
    w.add_argument("--interval", type=float, default=0.25)
    w.add_argument("--http", action="append", default=[])
    w.add_argument("--udp", action="append", default=[])
    st = sub.add_parser("stream")
    st.add_argument("url")
    st.add_argument("--out", required=True)
    st.add_argument("--timeout", type=float, default=10.0)
    a = p.parse_args()
    if a.command == "http":
        result = do_http(a.url, a.dns, a.family, a.timeout)
    elif a.command == "udp":
        result = do_udp(a.host, a.port, a.timeout)
    elif a.command == "tcp":
        result = do_tcp(a.host, a.port, a.timeout, a.connect_only)
    elif a.command == "dns":
        try:
            result = {"ok": True, "answers": dns_query(a.server, a.name, a.type, a.tcp, a.timeout, a.port)}
        except (OSError, struct.error, IndexError) as e:
            result = failure("exchange", e)
    elif a.command == "doh":
        result = do_doh(a.url, a.name, a.type, a.post, a.timeout)
    elif a.command == "gate":
        result = do_gate(a.state, a.timeout)
    elif a.command == "panel":
        result = do_panel(a.base, a.method, a.path, json.loads(a.body) if a.body else None, a.password, a.timeout,
                          a.token)
    elif a.command == "stream":
        do_stream(a.url, a.out, a.timeout)
        return
    else:
        do_watch(a.out, a.stop, a.interval, a.http, a.udp)
        return
    json.dump(result, sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
