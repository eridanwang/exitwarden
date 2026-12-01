#!/usr/bin/env python3
"""A stand-in for the panel's backend, for checking the front end in a browser.

    python3 -I -B tests/web/stub_server.py [PORT]

serves the panel at http://127.0.0.1:PORT/ until interrupted, on a free port when PORT is not
given; the password is "stub-password". tests/web/run_browser.py imports it and runs it itself.

It serves web/ with the security headers of the real panel, its Content Security Policy
included, and answers every request the panel makes from a state in memory: nodes of every
protocol, two subscriptions with their traffic and expiry and a node of one edited by the user,
rules and presets, settings with the kill switch on; a status with two host warnings; traffic,
logs, a self-test and a leak self-test result, the kill switch's history and pause, a config
preview and its diff, and an answer of the rule tester. Writes change that state, so the page
shows what it saved, and every API request is recorded with its body. Like the real panel it
wants a token for the API and the X-Requested-With header on each request. Nothing here runs a
command or reads a file outside web/.
"""

from __future__ import annotations

import copy
import json
import os
import socketserver
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "web")
PASSWORD = "stub-password"

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon"}

# The settings the backend knows, with their defaults (its DEFAULT_SETTINGS without the controller
# secret, which it never sends).
DEFAULT_SETTINGS = {
    "mixed_port": 7890, "allow_lan": False, "gateway_mode": False, "log_level": "warning", "ipv6": False,
    "dns_respect_rules": True, "tun_stack": "system", "tun_dns_hijack": ["any:53"], "tun_auto_redirect": True,
    "fake_ip_range": "198.18.0.1/16", "dns_nameservers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    "dns_china": ["223.5.5.5", "119.29.29.29"], "default_up": "20 Mbps", "default_down": "100 Mbps",
    "tcp_concurrent": True, "keep_alive_interval": 30, "keep_alive_idle": 600, "disable_proxy_udp": False,
    "auto_interval": 300, "auto_tolerance": 50, "presets": [], "final": "PROXY", "github_mirror": "",
    "webhook_url": "", "external_controller": "127.0.0.1:9090", "cloudflared_coexist": False,
    "kill_switch": False, "kill_switch_interval": 30, "kill_switch_firewall": True,
    "ipv6_guard": True, "lan_domains": ["lan", "home.arpa", "localdomain", "internal"], "lan_dns": "",
    "fake_ip_filter": ["*.lan", "*.local", "+.pool.ntp.org", "time.*.com"], "hosts": [], "udp_fallback": "front",
    "route_exclude": [], "kill_switch_fails": 2, "kill_switch_allow_ntp": True,
    "kill_switch_probe_urls": ["http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"],
    "kill_switch_failover": False, "exit_ip_check_minutes": 10, "exit_ip_url": "https://api.ipify.org",
    "expected_exit": [], "stun_server": "stun.l.google.com:19302",
    "webhook_format": "json", "webhook_events": ["subscription", "kill_switch", "exit_ip", "apply"],
    "webhook_chat_id": "",
}

# The fingerprint of the certificate the panel would show once HTTPS is on.
FINGERPRINT = ("29:1C:F1:97:96:25:D3:6F:AA:8A:A9:46:88:9F:63:20:"
               "E0:E8:9F:7C:C1:B6:6D:7B:E7:20:13:AC:52:FA:8A:67")

DIFF = ("--- config.yaml on disk\n+++ config.yaml after applying\n@@ -1,4 +1,4 @@\n mixed-port: 7890\n"
        "-secret: \"******\"\n+secret: \"******\"\n rules:\n+  - \"DOMAIN-SUFFIX,example.org,DIRECT\"\n")

RULE_STEPS = [{"line": "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "result": "no match", "note": ""},
              {"line": "GEOIP,CN,DIRECT", "result": "not evaluated", "note": "needs geodata, not evaluated"},
              {"line": "DOMAIN-SUFFIX,cn,DIRECT", "result": "match", "note": ""}]

PRESET_CATALOG = [
    {"key": "ads", "name": "Ad blocking", "desc": "Reject advertising and tracking domains"},
    {"key": "streaming", "name": "Streaming through the proxy",
     "desc": "Netflix, YouTube, Disney and others always go through the proxy"},
    {"key": "google", "name": "Google through the proxy", "desc": "All Google services go through the proxy"},
    {"key": "telegram", "name": "Telegram through the proxy",
     "desc": "Telegram domains and IP ranges go through the proxy"},
    {"key": "apple_cn", "name": "Apple China services direct", "desc": "Apple's China-region resources go direct"},
    {"key": "cn_direct", "name": "Mainland China direct (IP and domain)",
     "desc": "Mainland China IP ranges and domains go direct (broader than the default rule)"},
    # A preset the panel has no label of its own for, which it shows with these.
    {"key": "extra", "name": "Extra preset", "desc": "A preset that only the backend knows"},
]

WARNINGS = [
    "Port 53 is in use by systemd-resolved, which the TUN DNS hijack may conflict with; clear the "
    "hijack list in the settings when this host runs its own resolver",
    "Another VPN interface is up (wg0), and its routes may bypass the TUN device",
]

# The traffic and expiry figures of the subscriptions: 12 GB used of 100 GB, an expiry to come,
# and one that has passed.
USAGE = {"upload": 2 * 1024 ** 3, "download": 10 * 1024 ** 3, "total": 100 * 1024 ** 3, "expire": 1800043200}
EXPIRED = 1700000000

DELAYS = {"n1": 86, "n2": 243, "n3": 618, "n4": None, "n5": 1210, "n6": 0, "n7": 402, "n8": None, "n9": 132}

CONNECTIONS = [
    {"host": "www.google.com", "dest": "142.250.1.1:443", "net": "tcp", "chain": "Tokyo-01",
     "rule": "DomainSuffix(google.com)", "up": 18432, "down": 912384},
    {"host": "", "dest": "203.0.113.9:443", "net": "udp", "chain": "DIRECT", "rule": "GeoIP(CN)",
     "up": 2048, "down": 4096},
    {"host": "api.netflix.com", "dest": "198.51.100.30:443", "net": "tcp", "chain": "US Home",
     "rule": "DomainSuffix(netflix.com)", "up": 6144, "down": 3145728},
]

JOURNAL = ("Nov 30 08:00:01 gateway mihomo[812]: level=info msg=\"Start initial configuration in progress\"\n"
           "Nov 30 08:00:02 gateway mihomo[812]: level=info msg=\"[TCP] 192.168.1.20:51234 --> www.google.com:443 "
           "match DomainSuffix(google.com) using PROXY[Tokyo-01]\"\n")

LOG_LINES = ["2026-11-30 08:00:00 INFO apply Config checked with mihomo -t and applied\n",
             "2026-11-30 08:05:00 WARNING subscription Subscription update failed: HTTP 502 from backup.example.org\n"]

CONFIG = ("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nexternal-controller: 127.0.0.1:9090\n"
          "secret: \"***\"\nproxies:\n  - name: \"Tokyo-01\"\n    type: hysteria2\n    server: \"jp.example.net\"\n"
          "    port: 443\n    password: \"***\"\nrules:\n  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
          "  - DOMAIN-SUFFIX,google.com,PROXY\n  - MATCH,PROXY\n")

SELF_TEST = {
    "ok": False,
    "checks": [
        {"key": "root", "label": "Root privileges", "status": "ok", "detail": ""},
        {"key": "binary_installed", "label": "mihomo is installed", "status": "ok", "detail": "/usr/local/bin/mihomo"},
        {"key": "config", "label": "Config passes mihomo's check", "status": "warn",
         "detail": "mihomo -t passed; left out: the rule for example.org, whose node is missing"},
        {"key": "controller", "label": "Controller answers", "status": "fail",
         "detail": "Connection refused by 127.0.0.1:9090"},
        {"key": "geodata", "label": "Geodata", "status": "skip", "detail": "No preset or rule needs it"},
        {"key": "kill_switch", "label": "Kill switch", "status": "ok", "detail": "Gate open, watchdog active"},
    ],
    "summary": {"ok": 3, "warn": 1, "fail": 1, "skip": 1},
}

LEAK_TEST = {
    "ok": False,
    "checks": [
        {"key": "ipv4", "label": "IPv4 goes into the TUN device", "status": "ok", "detail": "IPv4 to 1.1.1.1 goes into Meta"},
        {"key": "ipv6", "label": "IPv6 is rejected while it is not proxied", "status": "ok",
         "detail": "IPv6 is not proxied, and the IPv6 guard rejects IPv6 to the internet"},
        {"key": "dns", "label": "Names resolve to fake-ip addresses", "status": "ok",
         "detail": "The system resolver answers api.ipify.org with 198.18.0.9, from mihomo's fake-ip range"},
        {"key": "firewall", "label": "Firewall parts are loaded", "status": "fail", "detail": "Not loaded: kill switch"},
        {"key": "exit", "label": "TCP and UDP leave through the same exit", "status": "warn",
         "detail": "TCP leaves from 203.0.113.45; the exit over UDP could not be seen: no answer"},
    ],
    "summary": {"ok": 3, "warn": 1, "fail": 1, "skip": 0},
}

# The gate's history, oldest first, as the backend keeps it.
GATE_HISTORY = [
    {"time": 1796000000, "from": "unknown", "to": "blocked", "reason": "Exit node Tokyo-01 does not answer "
                                                                        "(2 failed checks in a row)"},
    {"time": 1796000090, "from": "blocked", "to": "open", "reason": "Exit node Tokyo-01 answers"},
]

LINK_TYPES = {"hysteria2": "hysteria2", "hy2": "hysteria2", "vless": "vless", "vmess": "vmess",
              "trojan": "trojan", "ss": "ss", "tuic": "tuic"}


def initial_state() -> dict:
    """The state the stub starts with."""
    settings = dict(DEFAULT_SETTINGS, kill_switch=True, presets=["ads", "telegram"],
                    # A setting the panel has no field for: it must neither show it nor send it back.
                    mux_enabled=True)
    return {
        "nodes": [
            {"id": "n1", "type": "hysteria2", "name": "Tokyo-01", "server": "jp.example.net", "port": 443,
             "password": "hy2-pass", "sni": "jp.example.net", "obfs": "salamander", "obfs_password": "obfs-pass",
             "ports": "20000-30000", "alpn": ["h3"], "fast_open": True},
            {"id": "n2", "type": "vless", "name": "Hong Kong Reality", "server": "hk.example.net", "port": 443,
             "uuid": "0b7c5e9e-3a11-4b6e-9f0e-6c1d2a3b4c5d", "flow": "xtls-rprx-vision", "sni": "www.example.com",
             "client_fingerprint": "chrome", "reality_pbk": "Q0VSVElGSUNBVEUtS0VZ", "reality_sid": "6ba85179",
             "tls": True, "network": "tcp"},
            {"id": "n3", "type": "vmess", "name": "Singapore WS", "server": "sg.example.net", "port": 8443,
             "uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "alter_id": 0, "cipher": "auto", "tls": True,
             "network": "ws", "ws_path": "/ray", "ws_host": "sg.example.net"},
            {"id": "n4", "type": "trojan", "name": "Los Angeles gRPC, the relay with the longest name in the list",
             "server": "la.example.net", "port": 443, "password": "trojan-pass", "sni": "la.example.net",
             "network": "grpc", "grpc_service_name": "tunnel", "skip_cert_verify": True},
            {"id": "n5", "type": "ss", "name": "Frankfurt SS", "server": "203.0.113.20", "port": 8388,
             "cipher": "2022-blake3-aes-128-gcm", "password": "ss-pass", "udp": False},
            {"id": "n6", "type": "tuic", "name": "Seoul TUIC", "server": "kr.example.net", "port": 443,
             "uuid": "11111111-2222-4333-8444-555555555555", "password": "tuic-pass", "sni": "kr.example.net",
             "alpn": ["h3"], "congestion": "bbr", "udp_relay_mode": "native"},
            {"id": "n7", "type": "socks5", "name": "US Home", "server": "198.51.100.7", "port": 1080,
             "username": "home", "password": "home-pass", "tls": False, "dialer_proxy": "n1"},
            {"id": "n8", "type": "http", "name": "US Office", "server": "198.51.100.8", "port": 8080,
             "username": "", "password": "", "tls": True, "dialer_proxy": "n2"},
            # A node of a subscription that the user has renamed: local_edits holds the
            # subscription's values of the edited fields.
            {"id": "n9", "type": "hysteria2", "name": "Taipei", "server": "tw.example.net", "port": 443,
             "password": "sub-pass", "sub": "s1", "local_edits": {"name": "TW-01"}},
        ],
        "subscriptions": [
            {"id": "s1", "name": "Main subscription",
             "url": "https://sub.example.com/api/v1/client/subscribe?token=0123456789abcdef",
             "updated": "2026-11-30 08:00", "count": 1, "last_error": "", "usage": dict(USAGE)},
            {"id": "s2", "name": "Backup subscription", "url": "https://backup.example.org/sub",
             "updated": "2026-11-29 20:00", "count": 0, "last_error": "HTTP 502 from backup.example.org",
             "usage": {"expire": EXPIRED}},
        ],
        "rules": [
            {"value": "google.com", "type": "auto", "policy": "PROXY"},
            {"value": "*.cn", "type": "auto", "policy": "DIRECT"},
            {"value": "10.8.0.0/16", "type": "ip-cidr", "policy": "DIRECT"},
            {"value": "CN", "type": "geoip", "policy": "DIRECT"},
            {"value": "doubleclick", "type": "domain-keyword", "policy": "REJECT"},
            {"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "n7"},
            {"value": "Google Chrome", "type": "process-name", "policy": "PROXY"},
        ],
        "settings": settings,
        "sub_interval_hours": 12,
        "webui": {"port": 8088, "bind": "0.0.0.0", "https": False},
        "active": "n1",
        "auto_select": False,
    }


def parse_links(text: str):
    """Nodes from share links, one per line, and an error for each line that is none: enough of
    the backend's parser for the add dialog."""
    nodes, errors = [], []
    for number, line in enumerate(str(text).splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = urllib.parse.urlsplit(line)
        try:
            port = parts.port or 443
        except ValueError:
            port = None
        if parts.scheme not in LINK_TYPES or not parts.hostname or port is None:
            errors.append(f"Line {number}: not a share link this panel supports")
            continue
        nodes.append({"type": LINK_TYPES[parts.scheme], "name": urllib.parse.unquote(parts.fragment) or parts.hostname,
                      "server": parts.hostname, "port": port, "password": parts.username or ""})
    return nodes, errors


class Backend:
    """The state that the stub serves and the requests it has answered, shared by the threads that
    answer requests."""

    def __init__(self):
        self.lock = threading.Lock()
        self.data = initial_state()
        self.password = PASSWORD
        self.tokens = set()
        self.logins = 0
        self.mihomo = "active"
        self.traffic_polls = 0
        self.next_node = 10
        self.next_sub = 3
        self.paused_until = None     # the end of a pause of the kill switch, in epoch seconds
        self.history = [dict(e) for e in GATE_HISTORY]
        self.requests = []           # {"method", "path", "body"} of every API request
        self.refused = []            # requests without X-Requested-With, or to no endpoint

    # ------------------------------------------------------------------ answers to reads
    def state_answer(self) -> dict:
        d = self.data
        return {"ok": True, "need_auth": bool(self.password), "nodes": d["nodes"], "rules": d["rules"],
                "subscriptions": d["subscriptions"], "sub_interval_hours": d["sub_interval_hours"],
                "preset_catalog": PRESET_CATALOG, "settings": d["settings"],
                "webui": dict(d["webui"], has_password=bool(self.password),
                              fingerprint=FINGERPRINT if d["webui"]["https"] else ""),
                "active": d["active"], "auto_select": d["auto_select"]}

    def status_answer(self) -> dict:
        settings = self.data["settings"]
        kill_switch = {"enabled": False}
        if settings.get("kill_switch"):
            kill_switch = {"enabled": True, "gate": "open", "watchdog": "active"}
            if settings.get("kill_switch_firewall", True):
                kill_switch["firewall"] = "active"
            if self.paused_until:
                kill_switch["paused_until"] = self.paused_until
        running = self.mihomo == "active"
        return {"ok": True, "mihomo": {"active": self.mihomo, "enabled": "enabled"},
                "webui": {"active": "active", "enabled": "enabled"}, "ip": "203.0.113.45" if running else "",
                "installed": True, "warnings": WARNINGS, "kill_switch": kill_switch}

    def traffic_answer(self) -> dict:
        if self.mihomo != "active":
            return {"ok": True, "running": False, "up_total": 0, "down_total": 0, "count": 0, "conns": []}
        self.traffic_polls += 1
        return {"ok": True, "running": True, "up_total": 52428800 + self.traffic_polls * 262144,
                "down_total": 734003200 + self.traffic_polls * 2097152, "count": len(CONNECTIONS),
                "conns": CONNECTIONS}

    def node(self, node_id: str):
        return next((n for n in self.data["nodes"] if n["id"] == node_id), None)

    def add_node(self, node: dict) -> dict:
        node = dict(node, id=f"n{self.next_node}")
        self.next_node += 1
        self.data["nodes"].append(node)
        return node

    # ------------------------------------------------------------------ the API
    def get(self, path: str):
        if path == "/api/state":
            return 200, self.state_answer()
        if path == "/api/status":
            return 200, self.status_answer()
        if path == "/api/delays":
            if self.mihomo != "active":
                return 200, {"ok": False, "error": "mihomo is not running"}
            return 200, {"ok": True, "delays": {n["id"]: DELAYS.get(n["id"], 150) for n in self.data["nodes"]}}
        if path == "/api/traffic":
            return 200, self.traffic_answer()
        if path == "/api/logs":
            return 200, {"ok": True, "logs": JOURNAL}
        if path == "/api/config":
            return 200, {"ok": True, "config": CONFIG}
        if path == "/api/export":
            return 200, {"ok": True, "links": [
                f"{n['type']}://secret@{n['server']}:{n['port']}#{urllib.parse.quote(n['name'])}"
                for n in self.data["nodes"]]}
        if path == "/api/syslogs":
            return 200, {"ok": True, "logs": LOG_LINES}
        if path == "/api/backup":
            return 200, {"ok": True, "state": dict(copy.deepcopy(self.data), version=1)}
        if path == "/api/killswitch/history":
            return 200, {"ok": True, "history": list(reversed(self.history)), "paused_until": self.paused_until,
                         "exit_ip": {"ip": "203.0.113.45", "checked": 1796000100, "since": 1796000000}}
        if path == "/api/config/diff":
            return 200, {"ok": True, "changed": True, "diff": DIFF,
                         "notes": ["mihomo is not installed, so the config is not checked"]}
        return None

    def post(self, path: str, body: dict):
        d = self.data
        if path == "/api/parse":
            nodes, errors = parse_links(body.get("text", ""))
            return 200, {"ok": True, "nodes": nodes, "errors": errors}
        if path == "/api/nodes":
            if body.get("text"):
                nodes, errors = parse_links(body["text"])
                return 200, {"ok": True, "added": [self.add_node(n) for n in nodes], "errors": errors}
            if isinstance(body.get("node"), dict):
                return 200, {"ok": True, "added": [self.add_node(body["node"])]}
            return 400, {"ok": False, "error": "The request has neither text nor node"}
        if path == "/api/nodes/order":
            order = {node_id: i for i, node_id in enumerate(body.get("order", []))}
            d["nodes"].sort(key=lambda n: order.get(n["id"], 1e9))
            return 200, {"ok": True}
        if path == "/api/active":
            node_id = body.get("id", "")
            if node_id == "AUTO":
                if len(d["nodes"]) < 2:
                    return 400, {"ok": False, "error": "Automatic selection needs at least two nodes"}
                d["auto_select"] = True
            elif self.node(node_id):
                d["active"], d["auto_select"] = node_id, False
            else:
                return 400, {"ok": False, "error": "The node does not exist"}
            return 200, {"ok": True, "live": self.mihomo == "active", "info": ""}
        if path == "/api/apply":
            time.sleep(0.3)                  # long enough for a second click to arrive meanwhile
            return 200, {"ok": True, "message": "Config checked with mihomo -t and applied; mihomo restarted"}
        if path == "/api/service":
            action = body.get("action", "restart")
            if action not in ("restart", "stop", "start"):
                return 400, {"ok": False, "error": "The action must be restart, stop or start"}
            self.mihomo = "inactive" if action == "stop" else "active"
            return 200, {"ok": True}
        if path == "/api/connections/close":
            return 200, {"ok": True}
        if path.startswith("/api/nodes/revert/"):
            node = self.node(path.rsplit("/", 1)[-1])
            if not node:
                return 404, {"ok": False, "error": "The node does not exist"}
            node.update(node.pop("local_edits", {}))
            return 200, {"ok": True, "node": node}
        if path == "/api/subs":
            url = str(body.get("url") or "").strip()
            if not url.lower().startswith(("http://", "https://")):
                return 400, {"ok": False, "error": "The subscription URL must start with http:// or https://"}
            if any(s["url"] == url for s in d["subscriptions"]):
                return 400, {"ok": False, "error": "A subscription with this URL already exists"}
            sub = {"id": f"s{self.next_sub}", "name": str(body.get("name") or "").strip() or "Subscription",
                   "url": url, "updated": "2026-11-30 09:00", "count": 2, "last_error": ""}
            self.next_sub += 1
            d["subscriptions"].append(sub)
            for city in ("Osaka", "Kyoto"):
                self.add_node({"type": "hysteria2", "name": city, "server": city.lower() + ".example.net",
                               "port": 443, "password": "sub-pass", "sub": sub["id"]})
            return 200, {"ok": True, "sub": sub, "count": 2, "errors": []}
        if path == "/api/subs/update":
            sub_id = body.get("id", "all")
            total = 0
            for sub in d["subscriptions"]:
                if sub_id in ("all", sub["id"]) and not sub["last_error"]:
                    sub["updated"] = "2026-11-30 09:30"
                    total += sum(1 for n in d["nodes"] if n.get("sub") == sub["id"])
            return 200, {"ok": True, "count": total, "applied": "Config applied" if total else ""}
        if path == "/api/selftest":
            return 200, {"ok": True, "result": SELF_TEST}
        if path == "/api/selftest/leak":
            return 200, {"ok": True, "result": LEAK_TEST}
        if path == "/api/killswitch/pause":
            minutes = body.get("minutes")
            if not isinstance(minutes, int) or not 1 <= minutes <= 1440:
                return 400, {"ok": False, "error": "A pause lasts from 1 to 1440 minutes"}
            self.paused_until = 1796000400 + 60 * minutes
            self.history.append({"time": 1796000400, "from": "open", "to": "paused",
                                 "reason": f"Paused for {minutes} minutes by the user"})
            return 200, {"ok": True, "message": f"The kill switch is paused for {minutes} minutes"}
        if path == "/api/killswitch/resume":
            if not self.paused_until:
                return 400, {"ok": False, "error": "The kill switch is not paused"}
            self.paused_until = None
            self.history.append({"time": 1796000500, "from": "paused", "to": "open", "reason": "Resumed by the user"})
            return 200, {"ok": True, "message": "The kill switch is on again"}
        if path == "/api/restore-defaults":
            d["settings"] = copy.deepcopy(DEFAULT_SETTINGS)
            return 200, {"ok": True, "message": "Default settings restored; apply the config for them to take effect"}
        if path == "/api/restore":
            state = body.get("state")
            if not isinstance(state, dict) or not isinstance(state.get("nodes"), list):
                return 400, {"ok": False, "error": "This file is not an exitwarden backup"}
            return 200, {"ok": True, "message": "State restored"}
        if path == "/api/sessions/end":
            self.tokens.clear()
            return 200, {"ok": True, "message": "Every session has ended; log in again"}
        if path == "/api/rule-test":
            value = body.get("value")
            if not isinstance(value, str) or not value.strip():
                return 400, {"ok": False, "error": "value is missing"}
            port = body.get("port", 443)
            return 200, {"ok": True, "value": value.strip().lower(), "kind": "domain", "port": port,
                         "network": "udp" if body.get("udp") else "tcp", "steps": RULE_STEPS,
                         "match": {"line": "DOMAIN-SUFFIX,cn,DIRECT", "policy": "DIRECT", "exit": ""},
                         "summary": "DOMAIN-SUFFIX,cn,DIRECT matches first: the policy is DIRECT"}
        if path == "/api/notify/test":
            if not str((body.get("settings") or {}).get("webhook_url") or d["settings"]["webhook_url"]):
                return 400, {"ok": False, "error": "No webhook URL is set"}
            return 200, {"ok": True, "message": "The test message was sent (HTTP 200)"}
        if path == "/api/rotate-secret":
            return 200, {"ok": True, "message": "A new controller secret is stored. Config applied (mihomo restarted)"}
        if path == "/api/uninstall":
            if not body.get("confirm"):
                return 400, {"ok": False, "error": "Uninstalling needs an explicit confirmation (confirm=true)"}
            return 200, {"ok": True, "message": "Uninstalling in the background", "purge": bool(body.get("purge"))}
        return None

    def put(self, path: str, body: dict):
        d = self.data
        if path.startswith("/api/nodes/"):
            node = self.node(path.rsplit("/", 1)[-1])
            if not node:
                return 404, {"ok": False, "error": "The node does not exist"}
            node.update({k: v for k, v in body.items() if k not in ("id", "sub")})
            return 200, {"ok": True, "node": node}
        if path == "/api/rules":
            for rule in body.get("rules") or []:
                value = str(rule.get("value") or "").strip()
                if "," in value:
                    return 400, {"ok": False, "error": f"Rule '{value}': A rule value cannot contain a comma"}
            d["rules"] = [dict(r) for r in body.get("rules") or []]
            return 200, {"ok": True}
        if path == "/api/settings":
            d["settings"].update({k: v for k, v in (body.get("settings") or {}).items() if k in DEFAULT_SETTINGS})
            if "sub_interval_hours" in body:
                d["sub_interval_hours"] = max(1, int(body["sub_interval_hours"]))
            return 200, {"ok": True}
        if path == "/api/webui":
            bind = str(body.get("bind", d["webui"]["bind"])).strip()
            password = body.get("password", self.password)
            if password and len(password) < 10:
                return 400, {"ok": False, "error": "The panel password must have at least 10 characters"}
            if not password and bind not in ("127.0.0.1", "::1", "localhost"):
                return 400, {"ok": False, "error": "Without a panel password the panel can listen on loopback "
                                                   "(127.0.0.1) only"}
            https = bool(body.get("https", d["webui"]["https"]))
            switched = https != d["webui"]["https"]
            d["webui"].update(port=int(body.get("port", d["webui"]["port"])), bind=bind, https=https)
            self.password = password
            return 200, {"ok": True, "https": https, "fingerprint": FINGERPRINT if https else "",
                         "restart": switched}
        return None

    def delete(self, path: str):
        d = self.data
        if path.startswith("/api/nodes/"):
            node_id = path.rsplit("/", 1)[-1]
            before = len(d["nodes"])
            d["nodes"] = [n for n in d["nodes"] if n["id"] != node_id]
            if d["active"] == node_id:
                d["active"] = d["nodes"][0]["id"] if d["nodes"] else ""
            return 200, {"ok": len(d["nodes"]) < before}
        if path.startswith("/api/subs/"):
            sub_id = path.rsplit("/", 1)[-1]
            d["subscriptions"] = [s for s in d["subscriptions"] if s["id"] != sub_id]
            d["nodes"] = [n for n in d["nodes"] if n.get("sub") != sub_id]
            return 200, {"ok": True}
        return None

    def answer(self, method: str, path: str, headers, body: dict):
        """The status and JSON body for an API request."""
        route = path.split("?", 1)[0]
        with self.lock:
            self.requests.append({"method": method, "path": path, "body": body})
            if route == "/api/authinfo" and method == "GET":
                return 200, {"ok": True, "need_auth": bool(self.password)}
            if headers.get("X-Requested-With", "") != "exitwarden":
                self.refused.append(f"{method} {path}: no X-Requested-With header")
                return 403, {"ok": False, "error": "Refused: the X-Requested-With header is missing"}
            if route == "/api/login" and method == "POST":
                if self.password and body.get("password") == self.password:
                    self.logins += 1
                    token = f"stub-token-{self.logins}"
                    self.tokens.add(token)
                    return 200, {"ok": True, "token": token}
                return 401, {"ok": False, "error": "Wrong password"}
            if route == "/api/logout" and method == "POST":
                self.tokens.discard(headers.get("Authorization", "")[7:])
                return 200, {"ok": True}
            authorization = headers.get("Authorization", "")
            if self.password and authorization[7:] not in self.tokens:
                return 401, {"ok": False, "error": "Not logged in"}
            handler = {"GET": lambda: self.get(route), "POST": lambda: self.post(route, body),
                       "PUT": lambda: self.put(route, body), "DELETE": lambda: self.delete(route)}.get(method)
            result = handler() if handler else None
            if result is None:
                self.refused.append(f"{method} {path}: no such endpoint")
                return 404, {"ok": False, "error": "Not found"}
            return result


class Handler(BaseHTTPRequestHandler):
    server_version = "exitwarden-stub"

    def log_message(self, *args):
        pass

    def send(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def api(self, method: str):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}") if length else {}
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        status, answer = self.server.backend.answer(method, self.path, self.headers, body)
        self.send(status, json.dumps(answer, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/"):
            return self.api("GET")
        if path in ("/", ""):
            path = "/index.html"
        root = os.path.abspath(WEB_DIR)
        full = os.path.abspath(os.path.join(root, os.path.normpath(path).lstrip("/\\")))
        if os.path.commonpath([root, full]) != root or not os.path.isfile(full):
            return self.send(404, b"Not found", "text/plain; charset=utf-8")
        with open(full, "rb") as f:
            self.send(200, f.read(), MIME.get(os.path.splitext(full)[1].lower(), "application/octet-stream"))

    def do_POST(self):
        self.api("POST")

    def do_PUT(self):
        self.api("PUT")

    def do_DELETE(self):
        self.api("DELETE")


class StubServer(ThreadingHTTPServer):
    """The stub on a loopback port; `backend` holds its state and the requests it has answered."""

    daemon_threads = True

    def __init__(self, port: int = 0):
        self.backend = Backend()
        super().__init__(("127.0.0.1", port), Handler)

    def server_bind(self):
        # HTTPServer.server_bind would also look up the host name of the address.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


def main() -> int:
    server = StubServer(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print(f"The panel runs against the stub at {server.url}/ (password: {PASSWORD})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
