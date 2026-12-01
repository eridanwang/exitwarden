#!/usr/bin/env python3
"""The lab's internet: small servers that answer and write down who asked.

Every request that reaches one of them is appended to a log as one JSON line with the service,
the address the request came from (`peer`) and the address it was sent to (`local`). Scenarios
read that log to tell traffic that arrived through a proxy node from traffic that arrived straight
from the home network.

    services.py --log FILE --ready FILE [--www DIR] [--table FILE]
                [--http ADDRESS]... [--tls ADDRESS]... [--dns ADDRESS]...
                [--udp ADDRESS:PORT:NAME]... [--tcp ADDRESS:PORT:NAME]... [--stun ADDRESS:PORT]...

--http  answers on port 80: 204 for /generate_204, the peer's address as plain text for /ip, the
        file of that name from --www when there is one (with the headers of a JSON object in
        FILE.headers next to it, when there is one), a stream for /stream?chunks=N&size=B&interval=S
        (N chunks of B bytes, one every S seconds, with the total as Content-Length), otherwise a
        JSON object that repeats the request and names the peer.
--tls   accepts on port 443, notes the server name of the TLS greeting and closes.
--dns   answers on port 53, UDP and TCP, from the table (see Table).
--udp   answers each datagram with a JSON object that names the peer.
--tcp   sends such an object to whoever connects and closes.
--stun  answers a STUN binding request (RFC 5389) with the peer's address in XOR-MAPPED-ADDRESS.

An IPv6 address is written in brackets where a port follows.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

QTYPES = {1: "A", 28: "AAAA", 65: "HTTPS", 33: "SRV", 16: "TXT", 5: "CNAME", 2: "NS", 6: "SOA", 12: "PTR"}


class Log:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()

    def hit(self, service: str, peer: str, local: str, **more) -> None:
        line = json.dumps({"t": round(time.time(), 3), "service": service, "peer": peer, "local": local, **more})
        with self.lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")


class Table:
    """Names and their addresses, read again whenever the file changes:
    {"default": {"A": [...], "AAAA": [...]}, "names": {"site.test": {"A": [...], "AAAA": [...]}}}.
    A name matches its own entry or the entry of a parent domain; otherwise the default applies."""

    def __init__(self, path):
        self.path, self.stamp, self.data = path, None, {"default": {}, "names": {}}

    def lookup(self, name: str, qtype: str) -> list:
        if self.path:
            try:
                stamp = os.stat(self.path).st_mtime_ns
                if stamp != self.stamp:
                    with open(self.path, encoding="utf-8") as f:
                        self.data, self.stamp = json.load(f), stamp
            except (OSError, ValueError):
                pass
        labels = name.lower().rstrip(".").split(".")
        for i in range(len(labels)):
            entry = self.data.get("names", {}).get(".".join(labels[i:]))
            if entry is not None:
                return list(entry.get(qtype, []))
        return list(self.data.get("default", {}).get(qtype, []))


def split_address(text: str):
    """"11.0.2.50" or "[2001:db8::1]" to (family, host)."""
    host = text.strip("[]")
    return (socket.AF_INET6 if ":" in host else socket.AF_INET), host


def bound(kind, family, host: str, port: int):
    s = socket.socket(family, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((host, port))
    return s


# ------------------------------------------------------------------ HTTP
def http_server(family, host: str, log: Log, www):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            peer, local = self.client_address[0], self.connection.getsockname()[0]
            log.hit("http", peer, local, method=self.command, host=self.headers.get("Host", ""),
                    path=self.path, **({"body": body[:2000]} if body else {}))
            path = self.path.split("?", 1)[0]
            if path == "/generate_204":
                self.send_response(204)
                self.end_headers()
                return
            if path == "/stream":
                self.stream(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query))
                return
            payload, kind, extra = None, "application/json", {}
            if path == "/ip":
                payload, kind = (peer + "\n").encode(), "text/plain; charset=utf-8"
            name = os.path.normpath("/" + path).lstrip("/")
            if payload is None and www and name and os.path.isfile(os.path.join(www, name)):
                with open(os.path.join(www, name), "rb") as f:
                    payload, kind = f.read(), "text/plain; charset=utf-8"
                if os.path.isfile(os.path.join(www, name + ".headers")):
                    with open(os.path.join(www, name + ".headers"), encoding="utf-8") as f:
                        extra = json.load(f)
            if payload is None:
                payload = json.dumps({"peer": peer, "local": local, "host": self.headers.get("Host", ""),
                                      "path": self.path, "method": self.command}).encode()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(payload)))
            for header, value in extra.items():
                self.send_header(header, str(value))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def stream(self, query):
            """A body that arrives slowly, for a transfer that lasts while something else happens."""
            chunks, size = int(query.get("chunks", ["100"])[0]), int(query.get("size", ["1000"])[0])
            interval = float(query.get("interval", ["0.1"])[0])
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(chunks * size))
            self.end_headers()
            try:
                for _ in range(chunks):
                    self.wfile.write(b"x" * size)
                    self.wfile.flush()
                    time.sleep(interval)
            except OSError:
                pass

        do_GET = do_POST = do_HEAD = do_PUT = answer

    class Server(ThreadingHTTPServer):
        address_family = family
        daemon_threads = True

        def server_bind(self):
            if family == socket.AF_INET6:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            super().server_bind()

    return Server((host, 80), Handler)


# ------------------------------------------------------------------ TLS greeting, plain TCP, UDP
def server_name(greeting: bytes) -> str:
    """The server name in a TLS ClientHello, or "" when it cannot be found."""
    try:
        if greeting[0] != 0x16:
            return ""
        at = 5 + 4 + 2 + 32                                 # record header, handshake header, version, random
        at += 1 + greeting[at]                              # session id
        at += 2 + struct.unpack("!H", greeting[at:at + 2])[0]   # cipher suites
        at += 1 + greeting[at]                              # compression methods
        end = at + 2 + struct.unpack("!H", greeting[at:at + 2])[0]
        at += 2
        while at + 4 <= end:
            kind, size = struct.unpack("!HH", greeting[at:at + 4])
            if kind == 0:
                return greeting[at + 9:at + 9 + struct.unpack("!H", greeting[at + 7:at + 9])[0]].decode("ascii", "replace")
            at += 4 + size
    except (IndexError, struct.error):
        pass
    return ""


def tcp_loop(sock, service: str, log: Log, greet: bool):
    sock.listen(64)
    while True:
        conn, peer = sock.accept()
        with conn:
            local = conn.getsockname()[0]
            if greet:
                log.hit(service, peer[0], local, port=conn.getsockname()[1])
                try:
                    conn.sendall(json.dumps({"peer": peer[0], "local": local}).encode() + b"\n")
                except OSError:
                    pass
            else:
                conn.settimeout(2)
                try:
                    hello = conn.recv(4096)
                except OSError:
                    hello = b""
                log.hit(service, peer[0], local, name=server_name(hello))


def udp_loop(sock, service: str, log: Log):
    local, port = sock.getsockname()[0], sock.getsockname()[1]
    while True:
        data, peer = sock.recvfrom(4096)
        log.hit(service, peer[0], local, port=port)
        try:
            sock.sendto(json.dumps({"peer": peer[0], "local": local}).encode(), peer)
        except OSError:
            pass


STUN_COOKIE = 0x2112A442


def stun_loop(sock, log: Log):
    """Answer each binding request with the peer's address and port in XOR-MAPPED-ADDRESS."""
    local, port = sock.getsockname()[0], sock.getsockname()[1]
    while True:
        data, peer = sock.recvfrom(2048)
        if len(data) < 20 or struct.unpack("!HHI", data[:8]) != (0x0001, 0, STUN_COOKIE):
            continue
        log.hit("stun", peer[0], local, port=port)
        transaction = data[8:20]
        v6 = ":" in peer[0]
        raw = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, peer[0])
        mask = struct.pack("!I", STUN_COOKIE) + transaction
        value = struct.pack("!BBH", 0, 2 if v6 else 1, peer[1] ^ (STUN_COOKIE >> 16)) + bytes(
            b ^ m for b, m in zip(raw, mask))
        body = struct.pack("!HH", 0x0020, len(value)) + value
        try:
            sock.sendto(struct.pack("!HHI", 0x0101, len(body), STUN_COOKIE) + transaction + body, peer)
        except OSError:
            pass


# ------------------------------------------------------------------ DNS
def dns_answer(query: bytes, peer: str, local: str, table: Table, log: Log):
    if len(query) < 17:
        return None
    ident, _flags, questions = struct.unpack("!HHH", query[:6])
    if questions < 1:
        return None
    at, labels = 12, []
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode("ascii", "replace"))
        at += 1 + query[at]
    qtype, _qclass = struct.unpack("!HH", query[at + 1:at + 5])
    question = query[12:at + 5]
    name, kind = ".".join(labels), QTYPES.get(qtype, str(qtype))
    log.hit("dns", peer, local, name=name, type=kind)
    records = b""
    count = 0
    if kind in ("A", "AAAA"):
        family = socket.AF_INET if kind == "A" else socket.AF_INET6
        for address in table.lookup(name, kind):
            data = socket.inet_pton(family, address)
            records += struct.pack("!HHHIH", 0xC00C, qtype, 1, 30, len(data)) + data
            count += 1
    return struct.pack("!HHHHHH", ident, 0x8180, 1, count, 0, 0) + question + records


def dns_udp_loop(sock, table: Table, log: Log):
    local = sock.getsockname()[0]
    while True:
        query, peer = sock.recvfrom(4096)
        try:
            reply = dns_answer(query, peer[0], local, table, log)
        except (IndexError, struct.error):
            reply = None
        if reply:
            sock.sendto(reply, peer)


def dns_tcp_loop(sock, table: Table, log: Log):
    sock.listen(64)
    while True:
        conn, peer = sock.accept()
        with conn:
            conn.settimeout(3)
            try:
                head = conn.recv(2)
                query = conn.recv(struct.unpack("!H", head)[0]) if len(head) == 2 else b""
                reply = dns_answer(query, peer[0], conn.getsockname()[0], table, log)
                if reply:
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
            except (OSError, IndexError, struct.error):
                pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--log", required=True)
    p.add_argument("--ready", required=True)
    p.add_argument("--www")
    p.add_argument("--table")
    for flag in ("--http", "--tls", "--dns", "--udp", "--tcp", "--stun"):
        p.add_argument(flag, action="append", default=[])
    a = p.parse_args()
    log, table, jobs = Log(a.log), Table(a.table), []

    def start(target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        thread.start()
        jobs.append(thread)

    for address in a.http:
        start(http_server(*split_address(address), log, a.www).serve_forever)
    for address in a.tls:
        family, host = split_address(address)
        start(tcp_loop, bound(socket.SOCK_STREAM, family, host, 443), "tls", log, False)
    for address in a.dns:
        family, host = split_address(address)
        start(dns_udp_loop, bound(socket.SOCK_DGRAM, family, host, 53), table, log)
        start(dns_tcp_loop, bound(socket.SOCK_STREAM, family, host, 53), table, log)
    for kind, loop, items in ((socket.SOCK_DGRAM, udp_loop, a.udp), (socket.SOCK_STREAM, None, a.tcp)):
        for item in items:
            address, port, name = item.rsplit(":", 2)
            family, host = split_address(address)
            sock = bound(kind, family, host, int(port))
            if loop:
                start(loop, sock, name, log)
            else:
                start(tcp_loop, sock, name, log, True)
    for item in a.stun:
        address, port = item.rsplit(":", 1)
        family, host = split_address(address)
        start(stun_loop, bound(socket.SOCK_DGRAM, family, host, int(port)), log)
    with open(a.ready, "w") as f:
        f.write("ready\n")
    for thread in jobs:
        thread.join()


if __name__ == "__main__":
    main()
