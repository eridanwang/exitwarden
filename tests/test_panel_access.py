"""Access to the panel: password length, sessions and ending them, the constant-time comparison of
tokens, and HTTPS with a self-signed certificate (made with openssl, shown by its fingerprint)."""

import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import shutil
import socket
import ssl
import stat
import sys
import threading
import time

from tests import support
from tests.test_webui import PanelTest, request
from exitwarden import __main__ as cli
from exitwarden import panelcert, store, webui, wizard
from exitwarden.store import Store

# A self-signed EC certificate and its key, valid until 2126, standing in for what openssl makes.
TEST_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtr8VKz5ep6JGqcP4
r2jhLV0W9tUM9SJirDy1t3bPQ56hRANCAATGf+Cf2bcVx2ehsiWLH34M6KP2DYd9
4jt0FY37ZKkn4h1hoOdhEOdI3OYtoO2P1JJKMNoPr9FCmyI8WXJH+CWH
-----END PRIVATE KEY-----
"""
TEST_CERT = """-----BEGIN CERTIFICATE-----
MIIBqDCCAU2gAwIBAgIUS0LJpcP2cji3Lw0qFOFywKz6H8owCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPZXhpdHdhcmRlbiB0ZXN0MCAXDTI2MTIwMTA3MzEyNloYDzIx
MjYxMTA3MDczMTI2WjAaMRgwFgYDVQQDDA9leGl0d2FyZGVuIHRlc3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATGf+Cf2bcVx2ehsiWLH34M6KP2DYd94jt0FY37
ZKkn4h1hoOdhEOdI3OYtoO2P1JJKMNoPr9FCmyI8WXJH+CWHo28wbTAdBgNVHQ4E
FgQUZ5sG5LKHVKGnsBzSpOye2/hgPeUwHwYDVR0jBBgwFoAUZ5sG5LKHVKGnsBzS
pOye2/hgPeUwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwCgYIKoZIzj0EAwIDSQAwRgIhAP/SxSY4iBrp5yWF8Q3shf8uoN39lX6I
62QxWUTroJ6hAiEA2vTRVLjXVcodvJOlkV/S0YMKquMhx71OMGyH+gzQf8c=
-----END CERTIFICATE-----
"""
TEST_FINGERPRINT = ("29:1C:F1:97:96:25:D3:6F:AA:8A:A9:46:88:9F:63:20:"
                    "E0:E8:9F:7C:C1:B6:6D:7B:E7:20:13:AC:52:FA:8A:67")

# The stand-in for openssl: it writes the files that -keyout and -out name, and its arguments to
# openssl.args next to itself. With FAIL in its directory it fails as openssl does.
FAKE_OPENSSL = """#!{python} -I
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "openssl.args"), "w") as f:
    json.dump(args, f)
if os.path.exists(os.path.join(here, "FAIL")):
    sys.stderr.write("req: Error making the request\\nunable to write certificate\\n")
    sys.exit(1)
with open(args[args.index("-keyout") + 1], "w") as f:
    f.write({key!r})
with open(args[args.index("-out") + 1], "w") as f:
    f.write({cert!r})
"""


def install_openssl(test):
    """Put the stand-in for openssl into the scratch directory and have shutil.which find it there.
    Returns its directory."""
    directory = os.path.join(support.ROOT, "misc", "openssl-bin")
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "openssl")
    with open(path, "w") as f:
        f.write(FAKE_OPENSSL.format(python=sys.executable, key=TEST_KEY, cert=TEST_CERT))
    os.chmod(path, 0o755)
    which = shutil.which
    test.patch(shutil, "which", lambda name, *a, **k: path if name == "openssl" else which(name, *a, **k))
    return directory


def no_openssl(test):
    which = shutil.which
    test.patch(shutil, "which", lambda name, *a, **k: None if name == "openssl" else which(name, *a, **k))


def tls_request(port, method="GET", path="/api/authinfo", body=None, headers=None):
    """A request over TLS that does not verify the certificate, as a browser makes it once the user
    has accepted the certificate. Returns (status, headers, body, the SHA-256 fingerprint of the
    certificate the server showed)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
    sent = {"X-Requested-With": "exitwarden", **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        sent["Content-Type"] = "application/json"
    try:
        connection.request(method, path, body=data, headers=sent)
        digest = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest().upper()
        response = connection.getresponse()
        return (response.status, dict(response.getheaders()), response.read().decode(),
                ":".join(digest[i:i + 2] for i in range(0, 64, 2)))
    finally:
        connection.close()


def plain_answer(port):
    """What a plain HTTP request gets: the bytes the server sends back before it closes."""
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        connection.sendall(b"GET /api/authinfo HTTP/1.0\r\nX-Requested-With: exitwarden\r\n\r\n")
        data = b""
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        return data


class SessionTest(PanelTest):

    def login(self, port, password="plain-pass"):
        status, body = request(port, "POST", "/api/login", body={"password": password})
        return {"Authorization": "Bearer " + json.loads(body).get("token", "")} if status == 200 else {}

    def test_changing_the_password_in_the_panel_ends_every_session(self):
        port, path, status, first = self.serve_two_nodes()
        second = self.login(port)
        status, body = request(port, "PUT", "/api/webui", first, body={"password": "another-password"})
        self.check("the password is changed", status == 200, body)
        for name, auth in (("the session that changed it", first), ("another session", second)):
            self.check(f"{name} has ended", request(port, "GET", "/api/state", auth)[0] == 401)
        self.check("the new password logs in", request(port, "GET", "/api/state", self.login(port, "another-password"))[0]
                   == 200)

    def test_changing_the_password_elsewhere_ends_every_session(self):
        """The wizard, a restore or a hand edit change the stored password outside the panel."""
        port, path, status, auth = self.serve_two_nodes()
        self.check("the session works", request(port, "GET", "/api/state", auth)[0] == 200)
        st = Store(path)
        st.data["webui"]["password"] = store.hash_password("set-by-the-wizard")
        st.save()
        self.check("after the stored password changed, the session has ended",
                   request(port, "GET", "/api/state", auth)[0] == 401)

    def test_ending_every_session(self):
        port, path, status, first = self.serve_two_nodes()
        second = self.login(port)
        status, body = request(port, "POST", "/api/sessions/end", first)
        self.check("every session can be ended", status == 200 and json.loads(body)["ok"] is True, body)
        self.check("the caller's session has ended", request(port, "GET", "/api/state", first)[0] == 401)
        self.check("and every other one", request(port, "GET", "/api/state", second)[0] == 401)
        self.check("logging in works afterwards", request(port, "GET", "/api/state", self.login(port))[0] == 200)

    def test_logout_ends_one_session(self):
        port, path, status, first = self.serve_two_nodes()
        second = self.login(port)
        request(port, "POST", "/api/logout", first)
        self.check("the session that logged out has ended", request(port, "GET", "/api/state", first)[0] == 401)
        self.check("the other one goes on", request(port, "GET", "/api/state", second)[0] == 200)

    def test_tokens_are_compared_in_constant_time_and_not_kept(self):
        port, path, status, first = self.serve_two_nodes()
        second = self.login(port)
        token = first["Authorization"][7:]
        self.check("the server keeps no token, only its digest", token not in webui._tokens
                   and hashlib.sha256(token.encode()).hexdigest() in webui._tokens)
        compared = []
        real = hmac.compare_digest

        def counting(a, b):
            compared.append((a, b))
            return real(a, b)

        self.patch(webui.hmac, "compare_digest", counting)
        self.check("a request with a token is served", request(port, "GET", "/api/state", second)[0] == 200)
        digests = [a for a, b in compared if len(a) == 64 and a in webui._tokens]
        self.check("the token is compared with every session, by hmac.compare_digest",
                   sorted(digests) == sorted(webui._tokens) and len(digests) == 2, compared)


class WizardPasswordTest(support.TestCase):

    def ask(self, typed, existing=""):
        """Run the wizard's password prompt with `typed` as the answers. Returns (the store, the
        generated password, what was printed)."""
        answers, printed = iter(typed), []
        self.patch(wizard, "_p", lambda msg="": printed.append(msg))
        import getpass
        self.patch(getpass, "getpass", lambda prompt="": next(answers))
        st = Store(support.tmp_path())
        st.data["webui"]["password"] = existing
        return st, wizard._ask_panel_password(st), "\n".join(printed)

    def test_a_typed_password_has_at_least_ten_characters(self):
        st, generated, printed = self.ask(["short", "123456789", "long-enough-pw"])
        self.check("shorter passwords are asked for again, with the reason",
                   printed.count("at least 10 characters") == 2, printed)
        self.check("the long one is stored hashed and not shown",
                   store.verify_password(st.data["webui"]["password"], "long-enough-pw") and generated == "")

    def test_enter_generates_a_longer_password_or_keeps_the_current_one(self):
        st, generated, printed = self.ask([""])
        self.check("a generated password has 16 characters", len(generated) == 16
                   and store.verify_password(st.data["webui"]["password"], generated), generated)
        kept = store.hash_password("the-current-one")
        st, generated, printed = self.ask(["short", ""], existing=kept)
        self.check("Enter after a short one keeps the current password",
                   st.data["webui"]["password"] == kept and generated == "" and "keep the current one" in printed)


class CertificateTest(support.TestCase):

    def test_made_with_openssl(self):
        directory = install_openssl(self)
        panelcert.create()
        with open(os.path.join(directory, "openssl.args")) as f:
            args = json.load(f)
        self.check("openssl makes a self-signed EC certificate without a passphrase",
                   args[:2] == ["req", "-x509"] and "ec_paramgen_curve:prime256v1" in args and "-nodes" in args
                   and args[args.index("-subj") + 1] == "/CN=exitwarden panel", args)
        self.check("for the loopback addresses and this host's name",
                   "IP:127.0.0.1" in args[args.index("-addext") + 1], args)
        self.check("in the state directory",
                   os.path.dirname(panelcert.cert_path()) == store.STATE_DIR and panelcert.exists())
        mode = stat.S_IMODE(os.stat(panelcert.key_path()).st_mode)
        self.check("the key is readable by its owner only", mode == 0o600, oct(mode))
        self.check("nothing else is left in the state directory",
                   sorted(os.listdir(store.STATE_DIR)) == [panelcert.CERT_FILE, panelcert.KEY_FILE],
                   os.listdir(store.STATE_DIR))
        self.check("the fingerprint is the certificate's SHA-256, as browsers show it",
                   panelcert.fingerprint() == TEST_FINGERPRINT, panelcert.fingerprint())
        os.remove(os.path.join(directory, "openssl.args"))
        panelcert.ensure()
        self.check("a certificate that exists is not made again",
                   not os.path.exists(os.path.join(directory, "openssl.args")))

    def test_without_openssl_or_when_it_fails(self):
        no_openssl(self)
        with self.assertRaises(RuntimeError) as caught:
            panelcert.create()
        self.check("without openssl the reason names it", "openssl command is not installed" in str(caught.exception))
        directory = install_openssl(self)
        open(os.path.join(directory, "FAIL"), "w").close()
        with self.assertRaises(RuntimeError) as caught:
            panelcert.create()
        self.check("a failing openssl is reported with its last words",
                   "unable to write certificate" in str(caught.exception), str(caught.exception))
        self.check("and nothing is left behind", os.listdir(store.STATE_DIR) == [], os.listdir(store.STATE_DIR))
        self.check("no certificate, no fingerprint", panelcert.fingerprint() == "")


class HttpsTest(PanelTest):

    def listen_in_the_background(self):
        """webui.listen on a free loopback port, serving in a thread until the test ends."""
        server = webui.listen(port=0, bind="127.0.0.1")
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, server.server_address[1]

    def test_switched_on_in_the_panel(self):
        install_openssl(self)
        restarts = []
        self.patch(webui.Handler, "restart_listener", lambda handler: restarts.append(True))
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "PUT", "/api/webui", auth, body={"https": True})
        self.check("switching HTTPS on answers with the fingerprint and that the panel restarts",
                   status == 200 and json.loads(body) == {"ok": True, "https": True, "fingerprint": TEST_FINGERPRINT,
                                                          "restart": True}, body)
        self.check("it is stored in the webui part of the state", Store(path).data["webui"]["https"] is True)
        self.check("the listener is made again once", restarts == [True], restarts)
        status, body = request(port, "PUT", "/api/webui", auth, body={"https": True, "port": 8089})
        self.check("saving without a switch of HTTPS does not make it again",
                   status == 200 and json.loads(body)["restart"] is False and restarts == [True], body)
        server, tls_port = self.listen_in_the_background()
        status, headers, body, fingerprint = tls_request(tls_port)
        self.check("the panel answers over HTTPS", status == 200 and json.loads(body)["ok"] is True, body)
        self.check("with the certificate whose fingerprint the panel showed", fingerprint == TEST_FINGERPRINT,
                   fingerprint)
        self.check("and without Strict-Transport-Security, for a self-signed certificate",
                   not any(name.lower() == "strict-transport-security" for name in headers), headers)
        self.check("plain HTTP gets no answer", not plain_answer(tls_port).startswith(b"HTTP/"))
        status, headers, body, _ = tls_request(tls_port, "POST", "/api/login", {"password": "plain-pass"})
        token = json.loads(body).get("token", "")
        status, headers, body, _ = tls_request(tls_port, "GET", "/api/state", headers={"Authorization": "Bearer " + token})
        self.check("over HTTPS, the panel logs in and shows the fingerprint",
                   status == 200 and json.loads(body)["webui"]["fingerprint"] == TEST_FINGERPRINT, body)
        status, headers, body, _ = tls_request(tls_port, "PUT", "/api/webui", {"https": False},
                                               {"Authorization": "Bearer " + token})
        self.check("switching HTTPS off answers with the restart and no fingerprint",
                   status == 200 and json.loads(body) == {"ok": True, "https": False, "fingerprint": "",
                                                          "restart": True}, body)

    def test_client_that_does_not_start_its_handshake(self):
        """The TLS handshake runs in the thread of its connection, so a client that connects and
        sends nothing holds up no other client."""
        install_openssl(self)
        panelcert.create()
        path = support.tmp_path()
        st = Store(path)
        st.data["webui"].update(password=store.hash_password("long-password"), https=True)
        st.save()
        self.patch(webui, "Store", lambda: Store(path))
        server, port = self.listen_in_the_background()
        idle = socket.create_connection(("127.0.0.1", port), 5)
        self.addCleanup(idle.close)
        started = time.time()
        self.check("another client is served meanwhile",
                   tls_request(port)[0] == 200 and time.time() - started < 3)

    def test_refused_without_openssl(self):
        no_openssl(self)
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "PUT", "/api/webui", auth, body={"https": True})
        self.check("switching HTTPS on without openssl is refused with the reason",
                   status == 400 and "openssl command is not installed" in body, body)
        self.check("and not stored", Store(path).data["webui"]["https"] is False)
        self.check("the panel goes on over HTTP", request(port, "GET", "/api/state", auth)[0] == 200)

    def test_state_shows_the_fingerprint(self):
        install_openssl(self)
        panelcert.create()
        port, path, status, auth = self.serve_two_nodes()
        st = Store(path)
        st.data["webui"]["https"] = True
        st.save()
        shown = json.loads(request(port, "GET", "/api/state", auth)[1])["webui"]
        self.check("the panel gets the scheme and the fingerprint",
                   shown["https"] is True and shown["fingerprint"] == TEST_FINGERPRINT, shown)

    def test_certificate_that_cannot_be_had(self):
        """HTTPS is on, but there is no certificate and no openssl: plain HTTP would carry the
        password readable over the network, so the panel listens on the host itself only."""
        no_openssl(self)
        path = support.tmp_path()
        st = Store(path)
        st.data["webui"].update(password=store.hash_password("long-password"), https=True, bind="0.0.0.0")
        st.save()
        self.patch(webui, "Store", lambda: Store(path))
        server, port = self.listen_in_the_background()
        self.check("the listener is on loopback, over HTTP",
                   server.server_address[0] == "127.0.0.1" and server.tls is None
                   and request(port, "GET", "/api/authinfo")[0] == 200)

    def test_serve_makes_the_listener_again(self):
        """serve() runs until the process stops, and a switch of HTTPS makes its listener again."""
        install_openssl(self)
        path = support.tmp_path()
        st = Store(path)
        st.data["webui"]["password"] = "plain-pass"
        st.save()
        self.patch(store, "Store", lambda path=path: Store(path))
        self.patch(webui, "Store", lambda: Store(path))
        self.patch(webui, "setup_logging", lambda level="INFO", file_path=None: None)
        self.patch_dict(webui._tokens)
        self.patch_dict(webui._login_fails)
        servers = []
        listen = webui.listen

        def recording(port=None, bind=None):
            server = listen(port, bind)
            servers.append(server)
            return server

        self.patch(webui, "listen", recording)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        thread = threading.Thread(target=webui.serve, kwargs={"port": port, "bind": "127.0.0.1"}, daemon=True)
        thread.start()
        self.addCleanup(lambda: servers and servers[-1].shutdown())
        deadline = time.time() + 5
        while not servers and time.time() < deadline:
            time.sleep(0.02)
        auth = {}
        while time.time() < deadline:
            try:
                status, body = request(port, "POST", "/api/login", body={"password": "plain-pass"})
                auth = {"Authorization": "Bearer " + json.loads(body)["token"]}
                break
            except OSError:
                time.sleep(0.05)
        status, body = request(port, "PUT", "/api/webui", auth, body={"https": True})
        self.check("HTTPS is switched on", status == 200 and json.loads(body)["restart"] is True, body)
        while len(servers) < 2 and time.time() < deadline:
            time.sleep(0.02)
        answer = None
        while time.time() < deadline:
            try:
                answer = tls_request(port)
                break
            except OSError:
                time.sleep(0.05)
        self.check("the same port answers over HTTPS now, with the certificate",
                   answer is not None and answer[0] == 200 and answer[3] == TEST_FINGERPRINT, answer)
        self.check("and not over plain HTTP", not plain_answer(port).startswith(b"HTTP/"))
        servers[-1].shutdown()
        thread.join(5)
        self.check("serve() ends when its listener stops without a restart", not thread.is_alive())


class StatusTest(support.TestCase):

    def test_status_and_wizard_show_the_fingerprint(self):
        install_openssl(self)
        panelcert.create()
        st = Store()
        st.data["webui"]["https"] = True
        st.save()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = cli.build_parser().parse_args(["status"])
            args.func(args)
        self.check("exitwarden status shows the HTTPS address and the fingerprint",
                   "Panel         : https://<address of this host>:8088" in out.getvalue()
                   and f"Certificate   : SHA-256 {TEST_FINGERPRINT}" in out.getvalue(), out.getvalue())
        printed = []
        self.patch(wizard, "_p", lambda msg="": printed.append(msg))
        wizard._print_status(Store())
        self.check("so does the wizard's status", any(TEST_FINGERPRINT in line for line in printed)
                   and any("https://" in line for line in printed), printed)
