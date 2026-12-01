#!/usr/bin/env python3
"""The lab's internet: small servers that answer and write down who asked.

Every request that reaches one of them is appended to a log as one JSON line with the service,
the address the request came from (`peer`) and the address it was sent to (`local`). Scenarios
read that log to tell traffic that arrived through a proxy node from traffic that arrived straight
from the home network.

    services.py --log FILE --ready FILE [--www DIR] [--table FILE] [--cert FILE --key FILE]
                [--release ARCHIVE]... [--tampered FILE]
                [--http ADDRESS]... [--https ADDRESS]... [--dns ADDRESS]...
                [--udp ADDRESS:PORT:NAME]... [--tcp ADDRESS:PORT:NAME]... [--stun ADDRESS:PORT]...

--http   answers HTTP on port 80, and --https HTTPS on port 443 with the certificate --cert and
         its key --key; the log names the service "http" or "https". A request goes to the site
         that its Host header names (SITES), or else to the generic site: 204 for /generate_204,
         the peer's address as plain text for /ip, the file of that name from --www when there is
         one (with the headers of a JSON object in FILE.headers next to it, when there is one), a
         stream for /stream?chunks=N&size=B&interval=S (N chunks of B bytes, one every S seconds,
         with the total as Content-Length), otherwise a JSON object that repeats the request and
         names the peer. At every address /dns-query answers DNS over HTTPS (RFC 8484, GET and
         POST) from the table, and the log has the query as a "dns" one with "transport": "https".
         A TLS handshake that fails is logged with the reason as "error".
--dns    answers on port 53, UDP and TCP, from the table (see Table).
--udp    answers each datagram with a JSON object that names the peer.
--tcp    sends such an object to whoever connects and closes.
--stun   answers a STUN binding request (RFC 5389) with the peer's address in XOR-MAPPED-ADDRESS.

The sites by name: api.ipify.org answers the peer's address, as plain text or, with
?format=json, as {"ip": ...}; github.com, api.github.com, the object host and mirror.test serve
the mihomo releases of the --release archives as Releases describes.

An IPv6 address is written in brackets where a port follows.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

QTYPES = {1: "A", 28: "AAAA", 65: "HTTPS", 33: "SRV", 16: "TXT", 5: "CNAME", 2: "NS", 6: "SOA", 12: "PTR"}
OBJECT_HOST = "release-assets.githubusercontent.com"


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


class Releases:
    """mihomo's releases as GitHub serves them, from the archives the lab has, each named like the
    release asset it is (mihomo-linux-ARCH-TAG.gz):

      https://api.github.com/repos/MetaCubeX/mihomo/releases/latest, and .../releases/tags/TAG:
          the release as GitHub's API describes it, with the SHA-256 "digest" of each asset;
      https://github.com/MetaCubeX/mihomo/releases/download/TAG/ASSET:
          a redirect to the asset on the object host, with a signed query like GitHub's;
      https://mirror.test/https://github.com/MetaCubeX/mihomo/releases/download/TAG/ASSET:
          the asset itself, as a download mirror serves the URL behind its prefix.

    The latest release is the one with the highest version. While the file `tampered` exists, every
    asset is delivered as another file: a valid gzip of a script that calls itself mihomo of the
    asset's version, which only a checksum tells apart from the release."""

    REPOSITORY = "MetaCubeX/mihomo"
    REPOSITORY_ID = 400418520

    def __init__(self, archives: list, tampered: str | None):
        self.tampered = tampered
        self.assets = []
        for number, path in enumerate(archives, 1):
            match = re.fullmatch(r"mihomo-linux-.+-(v\d+(?:\.\d+)+)\.gz", os.path.basename(path))
            if not match:
                continue
            digest = hashlib.sha256()
            with open(path, "rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    digest.update(block)
            self.assets.append({"id": 270000000 + number, "name": os.path.basename(path), "tag": match.group(1),
                                "path": path, "size": os.path.getsize(path), "digest": "sha256:" + digest.hexdigest()})

    def find(self, tag: str, name: str):
        return next((a for a in self.assets if a["tag"] == tag and a["name"] == name), None)

    def by_id(self, number: int):
        return next((a for a in self.assets if a["id"] == number), None)

    def release(self, tag: str):
        """The release with this tag, or the latest one for "latest", as the API describes it;
        None when there is none."""
        tags = sorted({a["tag"] for a in self.assets}, key=lambda t: [int(p) for p in t[1:].split(".")])
        if tag == "latest":
            tag = tags[-1] if tags else ""
        if tag not in tags:
            return None
        api = f"https://api.github.com/repos/{self.REPOSITORY}"
        number = 230000000 + tags.index(tag)
        return {"url": f"{api}/releases/{number}", "id": number, "tag_name": tag, "name": tag,
                "html_url": f"https://github.com/{self.REPOSITORY}/releases/tag/{tag}",
                "draft": False, "prerelease": False,
                "assets": [{"url": f"{api}/releases/assets/{a['id']}", "id": a["id"], "name": a["name"], "label": "",
                            "content_type": "application/gzip", "state": "uploaded", "size": a["size"],
                            "digest": a["digest"], "download_count": 0,
                            "browser_download_url": f"https://github.com/{self.REPOSITORY}/releases/download/"
                                                    f"{tag}/{a['name']}"}
                           for a in self.assets if a["tag"] == tag]}

    def object_url(self, asset: dict) -> str:
        query = urllib.parse.urlencode({
            "sp": "r", "sv": "2018-11-09", "sr": "b", "spr": "https",
            "se": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300)),
            "rscd": f"attachment; filename={asset['name']}", "rsct": "application/octet-stream", "sig": "lab"})
        return f"https://{OBJECT_HOST}/github-production-release-asset/{self.REPOSITORY_ID}/{asset['id']}?{query}"

    def content(self, asset: dict) -> bytes:
        if self.tampered and os.path.exists(self.tampered):
            return gzip.compress(f"#!/bin/sh\necho 'Mihomo Meta {asset['tag']} linux'\n".encode())
        with open(asset["path"], "rb") as f:
            return f.read()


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


# ------------------------------------------------------------------ the sites by name
def ipify(request, path: str, query: str) -> None:
    peer = request.client_address[0]
    if path != "/":
        request.send(404, b"Not Found", "text/plain; charset=utf-8")
    elif urllib.parse.parse_qs(query).get("format") == ["json"]:
        request.send(200, json.dumps({"ip": peer}).encode())
    else:
        request.send(200, peer.encode(), "text/plain; charset=utf-8")


def github(request, path: str, query: str) -> None:
    match = re.fullmatch(r"/MetaCubeX/mihomo/releases/download/([^/]+)/([^/]+)", path)
    asset = request.releases.find(*match.groups()) if match else None
    if asset is None:
        request.send(404, b"Not Found", "text/plain; charset=utf-8")
    else:
        request.send(302, b"", "text/html; charset=utf-8", {"Location": request.releases.object_url(asset)})


def github_api(request, path: str, query: str) -> None:
    if not request.headers.get("User-Agent"):
        request.send(403, b"Request forbidden by administrative rules. Please make sure your request has a "
                          b"User-Agent header.", "text/plain; charset=utf-8")
        return
    match = re.fullmatch(r"/repos/MetaCubeX/mihomo/releases/(?:(latest)|tags/([^/]+))", path)
    release = request.releases.release(match.group(1) or match.group(2)) if match else None
    if release is None:
        request.send(404, json.dumps({"message": "Not Found", "documentation_url": "https://docs.github.com/rest",
                                      "status": "404"}).encode())
    else:
        request.send(200, json.dumps(release).encode())


def object_host(request, path: str, query: str) -> None:
    match = re.fullmatch(rf"/github-production-release-asset/{Releases.REPOSITORY_ID}/(\d+)", path)
    asset = request.releases.by_id(int(match.group(1))) if match else None
    if asset is None:
        request.send(404, b"The specified blob does not exist.", "text/plain; charset=utf-8")
    else:
        request.send(200, request.releases.content(asset), "application/octet-stream",
                     {"Content-Disposition": f"attachment; filename={asset['name']}"})


def mirror(request, path: str, query: str) -> None:
    match = re.fullmatch(r"/(?:https?://)?github\.com/MetaCubeX/mihomo/releases/download/([^/]+)/([^/]+)", path)
    asset = request.releases.find(*match.groups()) if match else None
    if asset is None:
        request.send(404, b"Not Found", "text/plain; charset=utf-8")
    else:
        request.send(200, request.releases.content(asset), "application/octet-stream")


SITES = {"api.ipify.org": ipify, "github.com": github, "api.github.com": github_api, OBJECT_HOST: object_host,
         "mirror.test": mirror}


# ------------------------------------------------------------------ HTTP and HTTPS
def http_handler(scheme: str, log: Log, www, table: Table, releases: Releases):
    class Handler(BaseHTTPRequestHandler):
        # Over HTTPS a connection carries one request after another, as DNS-over-HTTPS clients
        # expect; plain HTTP closes it after each answer.
        protocol_version = "HTTP/1.1" if scheme == "https" else "HTTP/1.0"
        timeout = 60

        def log_message(self, *args):
            pass

        def send(self, status: int, body: bytes = b"", kind: str = "application/json", headers=None) -> None:
            self.send_response(status)
            if status != 204:
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
            for header, value in (headers or {}).items():
                self.send_header(header, str(value))
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)

        def answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            peer, local = self.client_address[0], self.connection.getsockname()[0]
            path, _, query = self.path.partition("?")
            if path == "/dns-query":
                self.dns_over_https(raw, query, peer, local)
                return
            body = raw.decode("utf-8", "replace")
            log.hit(scheme, peer, local, method=self.command, host=self.headers.get("Host", ""),
                    path=self.path, **({"body": body[:2000]} if body else {}))
            site = SITES.get(re.sub(r":\d+$", "", self.headers.get("Host", "")).lower())
            if site is not None:
                site(self, path, query)
                return
            if path == "/generate_204":
                self.send(204)
                return
            if path == "/stream":
                self.stream(urllib.parse.parse_qs(query))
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
            self.send(200, payload, kind, extra)

        def dns_over_https(self, raw: bytes, query: str, peer: str, local: str) -> None:
            """RFC 8484: the DNS message base64url-encoded in the parameter dns of a GET, or as the
            body of a POST of the type application/dns-message; the answer as such a body."""
            if self.command == "GET":
                value = (urllib.parse.parse_qs(query).get("dns") or [""])[0]
                try:
                    message = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
                except (ValueError, binascii.Error):
                    message = b""
            elif self.command == "POST":
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/dns-message":
                    self.send(415, b"Unsupported Media Type", "text/plain; charset=utf-8")
                    return
                message = raw
            else:
                self.send(405, b"Method Not Allowed", "text/plain; charset=utf-8")
                return
            try:
                reply = dns_answer(message, peer, local, table, log, transport="https", method=self.command)
            except (IndexError, struct.error):
                reply = None
            if reply is None:
                self.send(400, b"Bad Request", "text/plain; charset=utf-8")
            else:
                self.send(200, reply, "application/dns-message", {"Cache-Control": "max-age=30"})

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

    Handler.releases = releases
    return Handler


def http_server(family, host: str, port: int, handler, log: Log, tls=None):
    """A server for `handler` at host:port; with `tls`, an SSLContext, over TLS. The handshake
    takes place in the thread of the connection, so that a client that stalls in it holds up no
    one else."""
    class Server(ThreadingHTTPServer):
        address_family = family
        daemon_threads = True

        def server_bind(self):
            if family == socket.AF_INET6:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            super().server_bind()

        def get_request(self):
            sock, peer = self.socket.accept()
            if tls is not None:
                sock = tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            return sock, peer

        def finish_request(self, request, client_address):
            if tls is not None:
                try:
                    request.settimeout(10)
                    request.do_handshake()
                except (OSError, ValueError) as e:
                    log.hit("https", client_address[0], host, error=str(e)[:200])
                    return
            super().finish_request(request, client_address)

        def handle_error(self, request, client_address):
            pass

    return Server((host, port), handler)


# ------------------------------------------------------------------ plain TCP, UDP, STUN
def tcp_loop(sock, service: str, log: Log):
    sock.listen(64)
    while True:
        conn, peer = sock.accept()
        with conn:
            local = conn.getsockname()[0]
            log.hit(service, peer[0], local, port=conn.getsockname()[1])
            try:
                conn.sendall(json.dumps({"peer": peer[0], "local": local}).encode() + b"\n")
            except OSError:
                pass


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
def dns_answer(query: bytes, peer: str, local: str, table: Table, log: Log, **more):
    """The answer to a DNS query from the table, logged with the fields of `more`; None for a
    message that is not one."""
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
    log.hit("dns", peer, local, name=name, type=kind, **more)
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
    p.add_argument("--cert")
    p.add_argument("--key")
    p.add_argument("--tampered")
    for flag in ("--http", "--https", "--dns", "--udp", "--tcp", "--stun", "--release"):
        p.add_argument(flag, action="append", default=[])
    a = p.parse_args()
    log, table, jobs = Log(a.log), Table(a.table), []
    releases = Releases(a.release, a.tampered)

    def start(target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        thread.start()
        jobs.append(thread)

    tls = None
    if a.https:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(a.cert, a.key)
        tls.set_alpn_protocols(["http/1.1"])
    for scheme, port, addresses in (("http", 80, a.http), ("https", 443, a.https)):
        for address in addresses:
            family, host = split_address(address)
            handler = http_handler(scheme, log, a.www, table, releases)
            start(http_server(family, host, port, handler, log, tls if scheme == "https" else None).serve_forever)
    for address in a.dns:
        family, host = split_address(address)
        start(dns_udp_loop, bound(socket.SOCK_DGRAM, family, host, 53), table, log)
        start(dns_tcp_loop, bound(socket.SOCK_STREAM, family, host, 53), table, log)
    for kind, loop, items in ((socket.SOCK_DGRAM, udp_loop, a.udp), (socket.SOCK_STREAM, tcp_loop, a.tcp)):
        for item in items:
            address, port, name = item.rsplit(":", 2)
            family, host = split_address(address)
            start(loop, bound(kind, family, host, int(port)), name, log)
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
