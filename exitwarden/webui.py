"""The management panel: an HTTP server with a REST API.

Only the standard library is used (http.server). The panel's static files are in the web/
directory of the repository.
Authentication: when a panel password is set, /api/login exchanges it for a token and later
requests carry `Authorization: Bearer <token>`. Without a password there is no authentication,
and the server listens on a loopback address only.

This module is the HTTP plumbing: the server, the request handler, authentication, the guard
against cross-site requests and DNS rebinding, static files, the JSON helpers, and ROUTES, the
table that maps each endpoint to a plain function. The functions of the endpoints are in the
api_* modules, one per area (api_state, api_nodes, api_settings, api_ops, api_leak), apart from
those of authentication, which are here. Each takes the request handler and answers through its
helpers.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import api_leak, api_nodes, api_ops, api_settings, api_state
from .log import setup_logging, bind_request_id, get_request_id, get_logger
from .store import Store, state_lock, hash_password, password_is_hashed, verify_password

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")

TOKEN_TTL = 12 * 3600          # seconds a token stays valid
LOGIN_MAX_FAILS = 8            # failed logins in a row from one IP before it is locked out
LOGIN_LOCK_SECS = 60          # seconds the lockout lasts

_log = get_logger("webui")

_lock = threading.Lock()
_tokens: dict[str, float] = {}          # token -> expiry, on the monotonic clock
_login_fails: dict[str, list] = {}      # ip -> [failures in a row, time of the last one]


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

    # ----------------------------------------------------------- helpers for the endpoints
    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # Security headers, as defence in depth: no framing (clickjacking), no MIME sniffing, no
        # Referer passed on, and a CSP that allows scripts and styles from the panel's own files
        # only. The panel has no inline script, handler or style attribute, so markup that ends up
        # in the page cannot run code.
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; "
                         "style-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def error(self, msg: str, code: int = 400):
        self.json({"ok": False, "error": msg}, code)

    def body(self) -> dict:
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

    def store(self) -> Store:
        return Store()  # loaded from disk per request, so writes by the command line are seen

    @contextlib.contextmanager
    def locked(self, state: bool = True):
        """Hold the panel's process lock, and with `state` the state lock as well, while an
        endpoint reads, changes and saves the state.

        The rule for the write endpoints: the locks are held only while the state is read, changed
        and saved. Network and subprocess I/O (fetching a subscription, mihomo -t and the restart,
        the controller) stays outside them, so that one slow or stuck request cannot freeze every
        other write from the panel. A request body is read before the locks are taken, for the
        same reason. The process lock cannot be taken a second time by the thread that holds it,
        nor the state lock by the process that holds it."""
        with _lock:
            if state:
                with state_lock():
                    yield
            else:
                yield

    def forget_tokens(self) -> None:
        """End every login, for a changed panel password. The caller holds locked()."""
        _tokens.clear()

    def need_auth(self, store: Store) -> bool:
        return bool(store.data["webui"].get("password"))

    def _authed(self, store: Store) -> bool:
        if not self.need_auth(store):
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

    def client_ip(self) -> str:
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
                self.error("Refused: cross-site request", 403)
                return False
            # The same host on another port is another origin. The ports are compared when both
            # sides name one; a port left out (the scheme's default) is not held against a request.
            hp = self._host_port()
            if oport is not None and hp is not None and oport != hp:
                self.error("Refused: cross-site request (the origin is on another port)", 403)
                return False
        else:
            # A request without Origin and Referer must carry the custom header X-Requested-With.
            # A browser cannot send it across sites without a preflight, which makes it a defence
            # in depth next to the token and Host checks. The panel's own requests all carry it.
            if self.headers.get("X-Requested-With", "") != "exitwarden":
                self.error("Refused: the X-Requested-With header is missing "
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
                self.error("Refused: without a panel password, open the panel by this host's IP "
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
            return self.error(f"Internal server error (ID {get_request_id()})", 500)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/"):
            return self._safe(self._api, path)
        return self._safe(self._static, path)

    def do_POST(self):
        if not self.path.startswith("/api/"):
            return self.error("Not found", 404)
        return self._safe(self._api, self.path.split("?", 1)[0])

    do_PUT = do_DELETE = do_POST

    def _api(self, path: str):
        """Answer an API request through ROUTES: the guard and the login check first, as the
        endpoint's access says; a path that names no endpoint is answered after both."""
        function, access, arguments = _route(self.command, path)
        store = self.store()
        if access != OPEN and not self._guard_write(store):
            return
        if access == LOGGED_IN and not self._authed(store):
            return self.error("Not logged in", 401)
        if function is None:
            return self.error("Not found", 404)
        return function(self, *arguments)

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


# ----------------------------------------------------------- authentication
def get_authinfo(req):
    """GET /api/authinfo: whether the panel asks for a login. It is public and comes ahead of the
    guard: the login page asks it whether to show a login."""
    return req.json({"ok": True, "need_auth": req.need_auth(req.store())})


def post_login(req):
    """POST /api/login: a token for the panel password."""
    store = req.store()
    body = req.body()
    ip = req.client_ip()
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
        return req.error("Too many failed login attempts, try again later", 429)
    if token:
        if not password_is_hashed(pw):
            # A plain-text password in the state file is replaced by its hash on first use.
            with req.locked():
                fresh = req.store()
                if fresh.data["webui"].get("password") == pw:
                    fresh.data["webui"]["password"] = hash_password(pw)
                    fresh.save()
        return req.json({"ok": True, "token": token})
    # Every failed login waits half a second, which makes guessing slower. The wait is
    # outside the lock, so logins from other addresses are not held up by it.
    time.sleep(0.5)
    return req.error("Wrong password", 401)


def post_logout(req):
    """POST /api/logout: end the login of the token the request carries."""
    auth = req.headers.get("Authorization", "")
    tok = auth[7:] if auth.startswith("Bearer ") else ""
    with _lock:
        _tokens.pop(tok, None)
    return req.json({"ok": True})


# ----------------------------------------------------------- routing
# Who may call an endpoint. OPEN: anyone (authinfo only). GUARDED: a request that passes the guard
# against cross-site requests and DNS rebinding (logging in and out). LOGGED_IN: such a request
# with a login, when a panel password is set. Every endpoint that returns data passes the guard,
# reads as well as writes: without a password, /api/export and others would otherwise give node
# credentials and the config to a rebound or cross-site page.
OPEN, GUARDED, LOGGED_IN = "open", "guarded", "logged in"

# Every endpoint: (method, path) -> (function, access). A path that ends in "/" stands for every
# path below it, and its function gets the last segment of the request path (a node or
# subscription id) as a second argument.
ROUTES = {
    ("GET", "/api/authinfo"): (get_authinfo, OPEN),
    ("POST", "/api/login"): (post_login, GUARDED),
    ("POST", "/api/logout"): (post_logout, GUARDED),

    ("GET", "/api/state"): (api_state.get_state, LOGGED_IN),
    ("GET", "/api/status"): (api_state.get_status, LOGGED_IN),
    ("GET", "/api/config"): (api_state.get_config, LOGGED_IN),
    ("GET", "/api/export"): (api_state.get_export, LOGGED_IN),
    ("GET", "/api/backup"): (api_state.get_backup, LOGGED_IN),
    ("POST", "/api/restore"): (api_state.post_restore, LOGGED_IN),

    ("POST", "/api/parse"): (api_nodes.post_parse, LOGGED_IN),
    ("POST", "/api/nodes"): (api_nodes.post_nodes, LOGGED_IN),
    ("POST", "/api/nodes/order"): (api_nodes.post_nodes_order, LOGGED_IN),
    ("PUT", "/api/nodes/"): (api_nodes.put_node, LOGGED_IN),
    ("POST", "/api/nodes/revert/"): (api_nodes.post_node_revert, LOGGED_IN),
    ("DELETE", "/api/nodes/"): (api_nodes.delete_node, LOGGED_IN),
    ("POST", "/api/active"): (api_nodes.post_active, LOGGED_IN),
    ("GET", "/api/delays"): (api_nodes.get_delays, LOGGED_IN),
    ("POST", "/api/subs"): (api_nodes.post_subs, LOGGED_IN),
    ("POST", "/api/subs/update"): (api_nodes.post_subs_update, LOGGED_IN),
    ("DELETE", "/api/subs/"): (api_nodes.delete_sub, LOGGED_IN),

    ("PUT", "/api/rules"): (api_settings.put_rules, LOGGED_IN),
    ("PUT", "/api/settings"): (api_settings.put_settings, LOGGED_IN),
    ("PUT", "/api/webui"): (api_settings.put_webui, LOGGED_IN),

    ("POST", "/api/apply"): (api_ops.post_apply, LOGGED_IN),
    ("POST", "/api/service"): (api_ops.post_service, LOGGED_IN),
    ("POST", "/api/connections/close"): (api_ops.post_connections_close, LOGGED_IN),
    ("GET", "/api/traffic"): (api_ops.get_traffic, LOGGED_IN),
    ("GET", "/api/logs"): (api_ops.get_logs, LOGGED_IN),
    ("GET", "/api/syslogs"): (api_ops.get_syslogs, LOGGED_IN),
    ("POST", "/api/selftest"): (api_ops.post_selftest, LOGGED_IN),
    ("POST", "/api/restore-defaults"): (api_ops.post_restore_defaults, LOGGED_IN),
    ("POST", "/api/uninstall"): (api_ops.post_uninstall, LOGGED_IN),

    ("POST", "/api/selftest/leak"): (api_leak.post_leaktest, LOGGED_IN),
    ("POST", "/api/killswitch/pause"): (api_leak.post_pause, LOGGED_IN),
    ("POST", "/api/killswitch/resume"): (api_leak.post_resume, LOGGED_IN),
    ("GET", "/api/killswitch/history"): (api_leak.get_history, LOGGED_IN),
}


def _route(method: str, path: str):
    """(function, access, arguments) of the endpoint for a request. A path that names no endpoint
    gives no function, with the access of an ordinary endpoint."""
    found = ROUTES.get((method, path))
    if found:
        return found[0], found[1], ()
    for (route_method, prefix), (function, access) in ROUTES.items():
        if route_method == method and prefix.endswith("/") and path.startswith(prefix):
            return function, access, (path.rsplit("/", 1)[-1],)
    return None, LOGGED_IN, ()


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
    # start; the panel accepts IPv6 listen addresses such as ::1 and ::.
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
