"""The management panel: an HTTP server with a REST API.

Only the standard library is used (http.server). The panel's static files are in the web/
directory of the repository.
Authentication: when a panel password is set, /api/login exchanges it for a token and later
requests carry `Authorization: Bearer <token>`. Without a password there is no authentication,
and the server listens on a loopback address only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import (apply, backup, config_gen, controller, deploy, health, host, killswitch, net,
               notify, parser, paths, proxies, rules, subscription, values)
from .log import setup_logging, bind_request_id, get_request_id, get_logger, read_logs
from .store import Store, state_lock, hash_password, password_is_hashed, verify_password

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")

TOKEN_TTL = 12 * 3600          # seconds a token stays valid
LOGIN_MAX_FAILS = 8            # failed logins in a row from one IP before it is locked out
LOGIN_LOCK_SECS = 60          # seconds the lockout lasts

_log = get_logger("webui")

_lock = threading.Lock()
_tokens: dict[str, float] = {}          # token -> expiry, on the monotonic clock
_login_fails: dict[str, list] = {}      # ip -> [failures in a row, time of the last one]


def _valid_listen_port(v):
    """The listen port as an int in 1..65535, or None for any other value, which the panel then
    refuses instead of saving a port the server cannot bind."""
    try:
        p = int(v)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def _valid_bind(v):
    """The listen address when it is an IP address or 'localhost', or None for any other value,
    which the panel then refuses instead of saving an address the server cannot listen on."""
    b = str(v or "").strip()
    if b == "localhost":
        return b
    try:
        ipaddress.ip_address(b)
        return b
    except ValueError:
        return None


_DNS_URL_SCHEMES = ("https://", "tls://", "quic://", "h3://", "udp://", "tcp://",
                    "dhcp://", "system://", "rcode://")


def _valid_dns(entry) -> bool:
    """Whether a DNS server entry has a usable form: an IP, IP:port, [IPv6] or [IPv6]:port, a DNS
    URL (DoH, DoT, DoQ and the like), `system` or `dhcp`. A mistyped entry is refused before it
    is saved: rendered into config.yaml it would make every later apply fail."""
    e = str(entry).strip()
    if not e:
        return False
    low = e.lower()
    if low in ("system", "dhcp") or low.startswith(_DNS_URL_SCHEMES):
        return True
    # mihomo accepts an IP with a #interface or #policy suffix (223.5.5.5#en0); it is cut off here.
    e = e.split("#", 1)[0].strip()
    if not e:
        return False
    try:
        if e.startswith("[") and "]" in e:           # [IPv6] or [IPv6]:port
            ipaddress.ip_address(e[1:e.index("]")])
            return True
        if e.count(":") == 1:                          # IPv4:port
            e = e.rsplit(":", 1)[0]
        ipaddress.ip_address(e)                        # a bare IPv4 or IPv6 address
        return True
    except ValueError:
        return False


def _sweep_locked():
    """Drop expired tokens and stale login-failure counts, so that neither dict grows without
    bound. The caller holds _lock."""
    now = time.monotonic()
    for t in [k for k, exp in _tokens.items() if exp < now]:
        _tokens.pop(t, None)
    for ip in [k for k, v in _login_fails.items() if now - v[1] > LOGIN_LOCK_SECS]:
        _login_fails.pop(ip, None)

_MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "exitwarden"
    # Read and write timeout per connection. ThreadingHTTPServer starts a thread per connection,
    # without a limit, so clients that connect and send nothing (slowloris, half-open connections)
    # would hold threads for good until memory runs out. An idle connection is dropped after 30 s.
    timeout = 30

    def log_message(self, *a):  # the default access log is switched off
        pass

    # ----------------------------------------------------------- helpers
    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # Security headers, as defence in depth: no framing (clickjacking), no MIME sniffing, no
        # Referer passed on, and a CSP limited to the panel's own origin. Scripts and styles need
        # 'unsafe-inline' for the panel's inline onclick and style attributes; its esc() escapes
        # what is inserted there.
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _err(self, msg: str, code: int = 400):
        self._json({"ok": False, "error": msg}, code)

    def _body(self) -> dict:
        try:                                # a malformed Content-Length ('abc') counts as no body
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            return {}
        if n <= 0:
            return {}
        if n > 4 * 1024 * 1024:          # size limit, so that a request body cannot fill memory
            self.rfile.read(min(n, 1 << 20))
            return {}
        try:
            d = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (json.JSONDecodeError, ValueError) as e:
            _log.debug("The request body is not valid JSON and counts as an empty object: %s", e)
            return {}
        # Valid JSON that is not an object ([1,2], 5, "x", null) would break every body.get(...),
        # so it becomes {} as well.
        return d if isinstance(d, dict) else {}

    def _store(self) -> Store:
        return Store()  # loaded from disk per request, so writes by the command line are seen

    def _need_auth(self, store: Store) -> bool:
        return bool(store.data["webui"].get("password"))

    def _authed(self, store: Store) -> bool:
        if not self._need_auth(store):
            return True
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        with _lock:                     # several threads read and change _tokens
            exp = _tokens.get(token)
            if exp is None:
                return False
            if exp < time.monotonic():       # expired: forget the token
                _tokens.pop(token, None)
                return False
        return True

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "?"

    # ----------------------------------------------------------- CSRF and DNS rebinding guard
    def _host_only(self) -> str:
        h = (self.headers.get("Host", "") or "").strip()
        if h.startswith("["):                       # [ipv6]:port
            return h[1:h.index("]")] if "]" in h else h
        return h.rsplit(":", 1)[0] if ":" in h else h

    def _host_port(self):
        """The port in the Host header, or None when it names none."""
        h = (self.headers.get("Host", "") or "").strip()
        if h.startswith("["):                       # [ipv6]:port
            rest = h[h.index("]") + 1:] if "]" in h else ""
            p = rest[1:] if rest.startswith(":") else ""
        elif ":" in h:
            p = h.rsplit(":", 1)[1]
        else:
            p = ""
        return int(p) if p.isdigit() else None

    def _guard_write(self, store: Store) -> bool:
        """Guard against cross-site requests, for every write and every API read except
        /api/authinfo. Answers 403 and returns False when the request is refused.

        1) An Origin or Referer must name the host of the Host header, and its port when both give
           one (CSRF). A request with neither must carry X-Requested-With: exitwarden.
        2) Without a panel password the Host must be an IP address or localhost. Such requests
           carry no credential, so DNS rebinding (an attacker's domain re-pointed at 127.0.0.1) is
           the main risk, and refusing a domain name as Host stops it. With a password the token
           is kept in the localStorage of the panel's real origin, which another origin cannot
           read: a rebound request gets a 401, so host names (*.local, for instance) are accepted.
        """
        host = self._host_only()
        origin = self.headers.get("Origin") or self.headers.get("Referer")
        if origin:
            # urlparse lowercases the Origin's host name while the Host header is taken as sent, so
            # both are compared in lower case: a panel opened as MyPi.local must not be refused.
            # An Origin that names no host ("null" from a sandboxed frame, or a value that does not
            # parse) is a cross-site request like any other foreign origin.
            try:
                pu = urllib.parse.urlparse(origin)
                oh, oport = pu.hostname or "", pu.port
            except ValueError:
                oh, oport = "", None
            if not oh or oh.lower() != host.lower():
                self._err("Refused: cross-site request", 403)
                return False
            # The same host on another port is another origin. The ports are compared when both
            # sides name one; a port left out (the scheme's default) is not held against a request.
            hp = self._host_port()
            if oport is not None and hp is not None and oport != hp:
                self._err("Refused: cross-site request (the origin is on another port)", 403)
                return False
        else:
            # A request without Origin and Referer must carry the custom header X-Requested-With.
            # A browser cannot send it across sites without a preflight, which makes it a defence
            # in depth next to the token and Host checks. The panel's own requests all carry it.
            if self.headers.get("X-Requested-With", "") != "exitwarden":
                self._err("Refused: the X-Requested-With header is missing "
                          "(possibly a cross-site request)", 403)
                return False
        if not store.data["webui"].get("password"):
            host_ok = host == "localhost"
            if not host_ok:
                try:
                    ipaddress.ip_address(host)
                    host_ok = True
                except ValueError:
                    host_ok = False
            if not host_ok:
                self._err("Refused: without a panel password, open the panel by this host's IP "
                          "address or as localhost (protection against DNS rebinding)", 403)
                return False
        return True

    # ----------------------------------------------------------- dispatch
    def _safe(self, fn, *a):
        """Run a handler and turn any unexpected exception into a 500 whose JSON body is
        {ok: false, error}, which the panel can show, instead of a bare 500. Locks are held with
        `with`, so an exception releases them.

        Every request gets a request ID. The traceback of an exception is logged under that ID and
        the ID is returned in the error, so that `grep <ID> /var/log/exitwarden/exitwarden.log`
        finds it."""
        bind_request_id()
        try:
            return fn(*a)
        except Exception:
            _log.exception("%s %s failed with an unhandled exception", self.command, self.path)
            return self._err(f"Internal server error (ID {get_request_id()})", 500)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/"):
            return self._safe(self._api_get, path)
        return self._safe(self._static, path)

    def do_POST(self):
        if not self.path.startswith("/api/"):
            return self._err("Not found", 404)
        if not self._guard_write(self._store()):
            return
        return self._safe(self._api_post, self.path.split("?", 1)[0])

    def do_PUT(self):
        if not self.path.startswith("/api/"):
            return self._err("Not found", 404)
        if not self._guard_write(self._store()):
            return
        return self._safe(self._api_put, self.path.split("?", 1)[0])

    def do_DELETE(self):
        if not self.path.startswith("/api/"):
            return self._err("Not found", 404)
        if not self._guard_write(self._store()):
            return
        return self._safe(self._api_delete, self.path.split("?", 1)[0])

    # ----------------------------------------------------------- static files
    def _static(self, path: str):
        if path in ("/", ""):
            path = "/index.html"
        # only files inside WEB_DIR are served (no directory traversal)
        rel = os.path.normpath(path).lstrip("/\\")
        root = os.path.abspath(WEB_DIR)
        full = os.path.abspath(os.path.join(root, rel))
        if os.path.commonpath([root, full]) != root or not os.path.isfile(full):
            return self._send(404, b"Not found", "text/plain; charset=utf-8")
        ext = os.path.splitext(full)[1].lower()
        with open(full, "rb") as f:
            self._send(200, f.read(), _MIME.get(ext, "application/octet-stream"))

    # ----------------------------------------------------------- GET API
    def _api_get(self, path: str):
        store = self._store()
        # Public, and therefore ahead of the guard: the login page asks it whether to show a login.
        if path == "/api/authinfo":
            return self._json({"ok": True, "need_auth": self._need_auth(store)})
        # Every GET that returns data passes the same guard as a write. Without a password these
        # endpoints (/api/export and others) would give node credentials and the config to a
        # rebound or cross-site page, so the Host must be an IP address or localhost here too.
        if not self._guard_write(store):
            return
        if path == "/api/state":
            if not self._authed(store):
                return self._err("Not logged in", 401)
            return self._json({
                "ok": True,
                "need_auth": self._need_auth(store),
                "nodes": store.data["nodes"],
                "rules": store.data["rules"],
                "subscriptions": store.data.get("subscriptions", []),
                "sub_interval_hours": store.data.get("sub_interval_hours", 12),
                "preset_catalog": [{"key": k, "name": v[0], "desc": v[1]}
                                   for k, v in rules.RULE_PRESETS.items()],
                "settings": {k: v for k, v in store.data["settings"].items()
                             if k != "secret"},
                "webui": {"port": store.data["webui"]["port"],
                          "bind": store.data["webui"]["bind"],
                          "has_password": bool(store.data["webui"].get("password"))},
                "active": store.data["active"],
                "auto_select": bool(store.data.get("auto_select")),
            })
        if not self._authed(store):
            return self._err("Not logged in", 401)
        if path == "/api/status":
            mihomo_st = host.service_status("mihomo")
            installed = os.path.exists(paths.MIHOMO_BIN)
            # The exit IP is probed only while mihomo runs: otherwise the request would block until
            # its timeout, exactly when something is broken and the panel has to open at once.
            # Retries and timeout are bounded as well, so that a cold start does not take long.
            ip = (health.current_ip(timeout=5, retries=2)
                  if installed and mihomo_st.get("active") == "active" else "")
            return self._json({
                "ok": True,
                "mihomo": mihomo_st,
                "webui": host.service_status("exitwarden-web"),
                "ip": ip,
                "installed": installed,
                # The DNS and VPN conflict warnings that an apply prints. The panel shows them, so
                # they are seen even when every apply is run by the subscription timer.
                "warnings": health.host_conflict_warnings(store.data["settings"]),
                "kill_switch": killswitch.status(store.data["settings"]),
            })
        if path == "/api/delays":
            s = store.data["settings"]
            # The controller knows the nodes by their names in the config, where duplicates are
            # numbered. They are probed in parallel: dozens of nodes one after another take long.
            names = proxies.display_names(store.nodes_active_first())
            nodes = list(store.data["nodes"])
            out = {}
            if nodes:
                def _probe(n):
                    return n["id"], controller.delay(names.get(n["id"], n["name"]), s)
                with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as ex:
                    for nid, d in ex.map(_probe, nodes):
                        out[nid] = d
            return self._json({"ok": True, "delays": out})
        if path == "/api/traffic":  # snapshot of the traffic totals and the connections
            data = controller.connections(store.data["settings"]) or {}
            conns = data.get("connections") or []
            top = sorted(conns, key=lambda x: (x.get("upload", 0) + x.get("download", 0)),
                         reverse=True)[:40]
            brief = []
            for c in top:
                md = c.get("metadata", {}) or {}
                brief.append({
                    "host": md.get("host") or md.get("destinationIP") or "",
                    "dest": (md.get("destinationIP", "") + (":" + str(md.get("destinationPort", "")) if md.get("destinationPort") else "")),
                    "net": md.get("network", ""),
                    "chain": (c.get("chains") or [""])[0],
                    "rule": c.get("rule", ""),
                    "up": c.get("upload", 0), "down": c.get("download", 0),
                })
            return self._json({"ok": True, "running": bool(data),
                               "up_total": data.get("uploadTotal", 0),
                               "down_total": data.get("downloadTotal", 0),
                               "count": len(conns), "conns": brief})
        if path == "/api/logs":
            return self._json({"ok": True, "logs": host.journal("mihomo", 60)})
        if path == "/api/config":  # the config that would be generated, with secrets redacted
            return self._json({"ok": True,
                               "config": config_gen.redact_secrets(store.render_config())})
        if path == "/api/export":  # all node links; a node that cannot be written as one is skipped
            links = []
            for n in store.data["nodes"]:
                try:
                    links.append(parser.node_to_link(n))
                except Exception:
                    continue
            return self._json({"ok": True, "links": links})
        if path == "/api/syslogs":   # exitwarden's own log; /api/logs is the mihomo journal
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            try:
                n = int((qs.get("n") or ["200"])[0])
            except ValueError:
                n = 200
            level = (qs.get("level") or [""])[0]
            grep = (qs.get("grep") or [""])[0]
            return self._json({"ok": True, "logs": read_logs(n, level, grep)})
        # The whole state, for a backup, with credentials in plain text. It sits behind the same
        # login and guard as the other reads.
        if path == "/api/backup":
            return self._json({"ok": True, "state": store.data})
        return self._err("Not found", 404)

    # ----------------------------------------------------------- POST API
    def _api_post(self, path: str):
        store = self._store()
        body = self._body()

        if path == "/api/login":
            ip = self._client_ip()
            pw = store.data["webui"].get("password", "")
            token = None
            locked = False
            # The lockout check, the password comparison and the failure count share one critical
            # section. Otherwise concurrent requests would all read the same count and get past the
            # limit on failed logins together.
            with _lock:
                _sweep_locked()                 # also drops expired tokens and stale failure counts
                fails = _login_fails.get(ip, [0, 0.0])
                if fails[0] >= LOGIN_MAX_FAILS and time.monotonic() - fails[1] < LOGIN_LOCK_SECS:
                    locked = True
                elif pw and verify_password(pw, body.get("password", "")):
                    token = secrets.token_urlsafe(24)
                    _tokens[token] = time.monotonic() + TOKEN_TTL
                    _login_fails.pop(ip, None)
                else:
                    _login_fails[ip] = [fails[0] + 1, time.monotonic()]
            if locked:
                return self._err("Too many failed login attempts, try again later", 429)
            if token:
                if not password_is_hashed(pw):
                    # A plain-text password in the state file is replaced by its hash on first use.
                    with _lock, state_lock():
                        fresh = self._store()
                        if fresh.data["webui"].get("password") == pw:
                            fresh.data["webui"]["password"] = hash_password(pw)
                            fresh.save()
                return self._json({"ok": True, "token": token})
            # Every failed login waits half a second, which makes guessing slower. The wait is
            # outside the lock, so logins from other addresses are not held up by it.
            time.sleep(0.5)
            return self._err("Wrong password", 401)

        if path == "/api/logout":
            auth = self.headers.get("Authorization", "")
            tok = auth[7:] if auth.startswith("Bearer ") else ""
            with _lock:
                _tokens.pop(tok, None)
            return self._json({"ok": True})

        if not self._authed(store):
            return self._err("Not logged in", 401)

        if path == "/api/parse":  # preview only, nothing is saved
            nodes, errs = parser.parse_many(body.get("text", ""))
            return self._json({"ok": True, "nodes": nodes, "errors": errs})

        # Rule for the write endpoints: _lock and state_lock are held only while the state is read,
        # changed and saved. Network and subprocess I/O (fetching a subscription, mihomo -t and the
        # restart, the controller) stays outside them, so that one slow or stuck request cannot
        # freeze every other write from the panel.
        if path in ("/api/nodes", "/api/nodes/order"):
            with _lock, state_lock():
                store = self._store()
                if path == "/api/nodes/order":
                    store.reorder_nodes(body.get("order", []))
                    store.save()
                    return self._json({"ok": True})
                if body.get("text"):  # several nodes, from links
                    nodes, errs = parser.parse_many(body["text"])
                    added = store.add_nodes(nodes)
                    store.save()
                    return self._json({"ok": True, "added": added, "errors": errs})
                if body.get("node"):  # one node, from the form
                    added = store.add_node(body["node"])
                    store.save()
                    return self._json({"ok": True, "added": [added]})
                return self._err("The request has neither text nor node")

        if path == "/api/active":
            nid = body.get("id", "")
            with _lock, state_lock():
                store = self._store()
                if nid == "AUTO":
                    # The AUTO group exists only with two or more nodes in the rendered config.
                    if len(proxies.display_names(store.data["nodes"])) < 2:
                        return self._err("Automatic selection needs at least two nodes")
                    store.set_auto_select(True)
                    disp = "AUTO"
                else:
                    node = store.get_node(nid)
                    if not node:
                        return self._err("The node does not exist")
                    store.set_active(nid)
                    # The controller uses the node's name in the config, which is made unique and
                    # kept clear of reserved words there and can differ from the name in the state.
                    disp = proxies.display_names(store.nodes_active_first()).get(nid, node["name"])
                store.save()
                settings = dict(store.data["settings"])
            ok, info = controller.select("PROXY", disp, settings)   # network I/O, unlocked
            return self._json({"ok": True, "live": ok, "info": info})

        if path == "/api/apply":
            ok, msg = apply.apply_config(self._store(), restart=True)  # subprocess I/O, unlocked
            return self._json({"ok": ok, "message": msg})

        if path == "/api/service":
            action = body.get("action", "restart")
            if action not in ("restart", "stop", "start"):
                return self._err("The action must be restart, stop or start")
            done = host.service_action("mihomo", action)
            if action != "stop" and done.returncode == 0:
                apply.config_loaded()
            return self._json({"ok": True})

        if path == "/api/connections/close":
            return self._json({"ok": controller.close_all(self._store().data["settings"])})

        if path == "/api/subs":              # add a subscription, fetch it at once, apply
            url = (body.get("url") or "").strip()
            if not url.lower().startswith(("http://", "https://")):
                return self._err("The subscription URL must start with http:// or https://")
            with _lock, state_lock():            # 1) locked: record the subscription and save
                store = self._store()
                if any((s.get("url") or "").strip() == url        # one subscription per URL
                       for s in store.data.get("subscriptions", [])):
                    return self._err("A subscription with this URL already exists")
                sub = store.add_subscription(body.get("name", ""), url)
                sid = sub["id"]
                interval = store.data.get("sub_interval_hours", 12)
                store.save()
            # The update timer is installed here as well (repeatable), so that subscriptions are
            # refreshed on a deployment that was not set up by the wizard.
            deploy.install_sub_timer(interval)
            nodes, errs = subscription.fetch_nodes(url)  # 2) unlocked: fetch, which can be slow
            cnt = 0
            with _lock, state_lock():            # 3) locked: store its nodes, or why there are none
                store = self._store()
                if store.get_subscription(sid):
                    if nodes:
                        cnt = store.set_subscription_nodes(sid, nodes)
                    else:
                        store.mark_subscription_error(sid, "; ".join(errs[:2]) or "No nodes found")
                    store.save()
            if not nodes:   # reported in the log and, when a webhook is set, to the webhook
                notify.notify(self._store().data["settings"], "Subscription update failed",
                              f"{sub.get('name', '')}: {'; '.join(errs[:2]) or 'No nodes found'}")
            if cnt:
                apply.apply_config(self._store())   # 4) unlocked: apply
            return self._json({"ok": True, "sub": sub, "count": cnt, "errors": errs})

        if path == "/api/subs/update":       # update one subscription or all of them, then apply
            sid = body.get("id", "all")
            subs = self._store().data.get("subscriptions", [])
            targets = subs if sid == "all" else [s for s in subs if s["id"] == sid]
            total = 0
            for s in targets:
                nodes, errs = subscription.fetch_nodes(s["url"])  # fetched one by one, unlocked
                if not nodes:
                    with _lock, state_lock():    # a failure is stored with its reason
                        store = self._store()
                        if store.get_subscription(s["id"]):
                            store.mark_subscription_error(
                                s["id"], "; ".join(errs[:2]) or "No nodes found")
                            store.save()
                    notify.notify(self._store().data["settings"], "Subscription update failed",
                                  f"{s.get('name', '')}: {'; '.join(errs[:2]) or 'No nodes found'}")
                    continue
                with _lock, state_lock():        # locked for the write-back only, not for the fetch
                    store = self._store()
                    if store.get_subscription(s["id"]):
                        total += store.set_subscription_nodes(s["id"], nodes)
                        store.save()
            applied = ""
            if total:
                applied = apply.apply_config(self._store())[1]   # applied unlocked
            return self._json({"ok": True, "count": total, "applied": applied})

        if path == "/api/selftest":          # the self-test only reads, so no lock is held
            probe = body.get("probe_ip", True)
            return self._json({"ok": True,
                               "result": health.self_test(store, probe_ip=bool(probe))})

        # Restore the default settings. The controller secret, nodes, subscriptions, rules and the
        # panel password stay.
        if path == "/api/restore-defaults":
            with _lock, state_lock():
                store = self._store()
                store.restore_default_settings()
                store.save()
            return self._json({"ok": True, "message": "Default settings restored; apply the config "
                                                      "for them to take effect"})

        if path == "/api/restore":   # replace the state with a backup, cleaned the way a load is
            # Serialised by _lock like the other writes, so that a restore next to /api/subs or
            # another write cannot lose data silently. Only _lock is taken here: restore_state
            # takes state_lock itself, and that lock cannot be taken a second time by its holder.
            with _lock:
                ok, msg = backup.restore_state(body.get("state"))
            if not ok:
                return self._err(msg)
            return self._json({"ok": True, "message": msg})

        if path == "/api/uninstall":         # run by a separate process, see spawn_uninstall
            # Besides the login and the cross-site guard, the request must say confirm explicitly,
            # so that a stray click or a replayed request cannot start a destructive action.
            if not body.get("confirm"):
                return self._err("Uninstalling needs an explicit confirmation (confirm=true)")
            purge = bool(body.get("purge"))
            ok, msg = deploy.spawn_uninstall(purge=purge)   # starts the process, returns at once
            return self._json({"ok": ok, "message": msg, "purge": purge})

        return self._err("Not found", 404)

    # ----------------------------------------------------------- PUT API
    def _api_put(self, path: str):
        store = self._store()
        if not self._authed(store):
            return self._err("Not logged in", 401)
        body = self._body()
        # Checking that the mirror host has a public address takes a DNS lookup (getaddrinfo can
        # block), so it is done before _lock and state_lock are taken: slow I/O under the locks
        # would freeze the panel's other writes.
        if path == "/api/settings":
            _bs = body.get("settings")
            _mir = str((_bs.get("github_mirror") if isinstance(_bs, dict) else "") or "").strip()
            # The panel sends every setting on each save; the mirror is checked only when it is
            # being changed, so a mirror host that does not resolve at the moment cannot block
            # saving unrelated settings.
            if _mir and _mir != str(store.data["settings"].get("github_mirror") or "").strip():
                if not _mir.lower().startswith("https://"):
                    return self._err("The download mirror must start with https://")
                try:
                    net.resolve_public(urllib.parse.urlparse(_mir).hostname or "")
                except Exception as e:
                    return self._err(f"The download mirror must resolve to a public address ({e})")
        timer_hours = None
        settings_saved = False
        with _lock, state_lock():
            store = self._store()
            if path.startswith("/api/nodes/"):
                nid = path.rsplit("/", 1)[-1]
                node = store.update_node(nid, body)
                if not node:
                    return self._err("The node does not exist", 404)
                store.save()
                return self._json({"ok": True, "node": node})
            if path == "/api/rules":
                # A value the generator cannot turn into a rule line is refused here, with the
                # reason, instead of being saved and then left out of the config.
                for r in body.get("rules") or []:
                    if isinstance(r, dict) and str(r.get("value") or "").strip():
                        try:
                            rules.classify_rule(r.get("value"), r.get("type") or "auto")
                        except ValueError as e:
                            return self._err(f"Rule '{str(r.get('value')).strip()}': {e}")
                store.set_rules(body.get("rules", []))
                store.save()
                return self._json({"ok": True})
            if path == "/api/settings":
                # Only the known user-facing settings are accepted. Internal fields such as the
                # controller secret cannot be overwritten or injected through this endpoint.
                allowed = set(config_gen.DEFAULT_SETTINGS)
                allowed.discard("secret")
                settings = {k: v for k, v in dict(body.get("settings", {})).items()
                            if k in allowed}
                # external_controller must be a loopback address: requests to it carry the
                # controller secret, so any other address would mean SSRF and a leaked secret.
                ec = settings.get("external_controller")
                if ec is not None:
                    if not str(ec).strip():
                        # An emptied field keeps the stored value. Checked as an address it would
                        # be refused, and no other setting on the form could be saved either.
                        settings.pop("external_controller", None)
                    else:
                        host = urllib.parse.urlparse(
                            ec if ec.startswith("http") else "http://" + ec).hostname or ""
                        if host not in ("127.0.0.1", "::1", "localhost"):
                            return self._err("The controller address must be a loopback address "
                                             "(127.0.0.1)")
                # The download mirror was checked before the locks were taken (top of this method).
                # DNS servers are checked entry by entry, because being a list is not enough: a bad
                # entry (a mistyped word in place of an address) would be rendered into config.yaml
                # as it is, fail mihomo -t and, once saved, block every apply, the timer's included.
                for _dk in ("dns_nameservers", "dns_china"):
                    if _dk in settings and isinstance(settings[_dk], list):
                        bad = [x for x in settings[_dk] if not _valid_dns(x)]
                        if bad:
                            return self._err(f"Not a valid DNS server: {bad[0]} "
                                             "(use an IP, IP:port, or an https, tls or udp URL)")
                # The fake-ip range must be a valid CIDR: an empty or bad value would fail mihomo -t
                # and, once saved, block every apply.
                if "fake_ip_range" in settings:
                    fr = str(settings["fake_ip_range"]).strip()
                    try:
                        ipaddress.ip_network(fr, strict=False)
                    except ValueError:
                        return self._err("The fake-ip range must be a CIDR such as 198.18.0.1/16")
                    settings["fake_ip_range"] = fr
                # settings that take one of a few values
                if settings.get("tun_stack") not in (None, "system", "gvisor", "mixed"):
                    return self._err("The TUN stack must be system, gvisor or mixed")
                if settings.get("log_level") not in (None, "silent", "error", "warning", "info", "debug"):
                    return self._err("The log level must be silent, error, warning, info or debug")
                # Types: a wrong value must not break rendering. presets and the DNS lists have to
                # be lists; a value of another type is dropped, which keeps the stored one.
                if "presets" in settings and not isinstance(settings["presets"], list):
                    settings.pop("presets")
                for _dk in ("dns_nameservers", "dns_china", "tun_dns_hijack"):
                    if _dk in settings and not isinstance(settings[_dk], list):
                        settings.pop(_dk)
                if "tun_auto_redirect" in settings:
                    settings["tun_auto_redirect"] = bool(settings["tun_auto_redirect"])
                # Boolean settings are converted explicitly. In Python a non-empty string is true,
                # and "false", "0" or "no" would otherwise switch on gateway mode and IP forwarding.
                for _bk in ("gateway_mode", "allow_lan", "ipv6", "kill_switch", "kill_switch_firewall",
                            "cloudflared_coexist", "tcp_concurrent", "mux_enabled", "disable_proxy_udp",
                            "dns_respect_rules"):
                    if _bk in settings:
                        _v = settings[_bk]
                        settings[_bk] = (str(_v).strip().lower() not in ("", "0", "false", "no", "off")
                                         if isinstance(_v, str) else bool(_v))
                if "kill_switch_interval" in settings:
                    settings["kill_switch_interval"] = max(
                        5, min(3600, values.safe_int(settings["kill_switch_interval"], 30)))
                store.set_settings(settings)
                if "sub_interval_hours" in body:     # hours between subscription updates
                    h = int(body["sub_interval_hours"]) if str(body["sub_interval_hours"]).isdigit() else 12
                    store.data["sub_interval_hours"] = max(1, h)
                    if os.path.exists(paths.SUB_TIMER):
                        # the timer itself is rewritten after the locks are released
                        timer_hours = store.data["sub_interval_hours"]
                store.save()
                settings_saved = True            # install_sub_timer and the answer follow unlocked
            elif path == "/api/webui":
                w = store.data["webui"]
                new_bind = w.get("bind", "0.0.0.0")
                if "bind" in body:
                    b = _valid_bind(body["bind"])
                    if b is None:
                        return self._err("The listen address must be an IP address or localhost")
                    new_bind = b
                new_pw = w.get("password", "")
                if "password" in body:          # an empty string removes the password
                    new_pw = body["password"]
                # Invariant: without a password the panel listens on loopback only, or it would be
                # a root console open to the LAN without authentication. serve() enforces that at
                # start; here the combination is refused when it is saved (the password removed
                # while the address stays open to the LAN).
                if not new_pw and new_bind not in ("127.0.0.1", "::1", "localhost"):
                    return self._err("Without a panel password the panel can listen on loopback "
                                     "(127.0.0.1) only. Set a password first, or change the listen "
                                     "address to 127.0.0.1 before removing the password.")
                if "port" in body:
                    p = _valid_listen_port(body["port"])
                    if p is None:
                        return self._err("The listen port must be an integer from 1 to 65535")
                    w["port"] = p
                w["bind"] = new_bind
                if "password" in body:
                    w["password"] = hash_password(body["password"]) if body["password"] else ""
                    _tokens.clear()
                store.save()
                return self._json({"ok": True})
        # /api/settings ends here. Rewriting the systemd timer runs subprocesses (daemon-reload,
        # enable, start), so it happens after _lock and state_lock are released: slow I/O under
        # them would freeze the panel's other writes.
        if settings_saved:
            if timer_hours is not None:
                deploy.install_sub_timer(timer_hours)
            return self._json({"ok": True})
        return self._err("Not found", 404)

    # ----------------------------------------------------------- DELETE API
    def _api_delete(self, path: str):
        store = self._store()
        if not self._authed(store):
            return self._err("Not logged in", 401)
        with _lock, state_lock():
            store = self._store()
            if path.startswith("/api/nodes/"):
                nid = path.rsplit("/", 1)[-1]
                ok = store.delete_node(nid)
                store.save()
                return self._json({"ok": ok})
            if path.startswith("/api/subs/"):
                sid = path.rsplit("/", 1)[-1]
                ok = store.delete_subscription(sid, remove_nodes=True)
                store.save()
                return self._json({"ok": ok})
        return self._err("Not found", 404)


def serve(port: int | None = None, bind: str | None = None):
    setup_logging(os.environ.get("EXITWARDEN_LOG_LEVEL", "INFO"))   # logging for the panel process
    store = Store()
    port = port or store.data["webui"]["port"]
    bind = bind or store.data["webui"].get("bind", "0.0.0.0")
    # Safety net: without a panel password the server never listens on a non-loopback address,
    # which would be a root console open to the LAN without authentication.
    if not store.data["webui"].get("password") and bind not in ("127.0.0.1", "::1", "localhost"):
        print("No panel password is set, so the panel listens on 127.0.0.1 only. "
              "Set a password in the panel or the wizard before opening it to the local network.")
        bind = "127.0.0.1"
    # ThreadingHTTPServer uses AF_INET (IPv4 only) unless told otherwise. For an IPv6 literal the
    # family has to be AF_INET6, or binding ('::1', port) raises gaierror and the panel does not
    # start; _valid_bind accepts IPv6 addresses such as ::1 and ::.
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(bind).version == 6 else socket.AF_INET
    except ValueError:
        family = socket.AF_INET                  # a host name such as 'localhost': IPv4
    server_cls = type("_Server", (ThreadingHTTPServer,), {"address_family": family})
    httpd = server_cls((bind, port), Handler)
    print(f"The exitwarden panel is running at http://{bind}:{port} (static files in {WEB_DIR})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
