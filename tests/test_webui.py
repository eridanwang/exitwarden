"""The panel's HTTP server: login, the guard against cross-site requests, backup and restore,
rules, the selected exit, status, and static files."""

import http.client
import json
import os
import socket

from tests import support
from exitwarden import api_state, paths, store, webui
from exitwarden.store import Store


def send(port, method, path, headers, body=None):
    """Send one request to the panel on the loopback `port`; returns (status, body text)."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def request(port, method, path, headers=None, body=None):
    """Send a request as the panel's own page does: with its X-Requested-With header, and with
    `body` as JSON. Returns (status, body text)."""
    sent = {"X-Requested-With": "exitwarden"}
    sent.update(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        sent["Content-Type"] = "application/json"
    return send(port, method, path, sent, data)


def get_raw(port, target):
    """The complete answer to a GET whose request line carries `target` exactly as given."""
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        connection.sendall(("GET %s HTTP/1.0\r\n\r\n" % target).encode())
        data = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                return data
            data += chunk


class PanelTest(support.TestCase):

    def serve(self, state_path):
        """Run the panel on a free loopback port, with `state_path` as its state file, until the
        test ends; returns the port."""
        self.patch(store, "Store", lambda path=None: Store(state_path))
        self.patch(webui, "Store", store.Store)
        self.patch_dict(webui._tokens)
        self.patch_dict(webui._login_fails)
        return self.serve_http(webui.Handler)

    def serve_without_password(self):
        """A panel on a fresh state, which has no password; returns (port, state path)."""
        path = support.tmp_path()
        Store(path).save()
        return self.serve(path), path

    def serve_two_nodes(self):
        """A panel whose state has two nodes and the password "plain-pass" in plain text, logged
        in to; returns (port, state path, the status of the login, the header that carries its token)."""
        path = support.tmp_path()
        st = Store(path)
        st.add_node(support.node())
        st.add_node(support.node(name="second", server="g.example.com"))
        st.data["webui"]["password"] = "plain-pass"
        st.save()
        port = self.serve(path)
        status, body = request(port, "POST", "/api/login", body={"password": "plain-pass"})
        token = json.loads(body).get("token", "") if status == 200 else ""
        return port, path, status, {"Authorization": "Bearer " + token}


class LoginTest(PanelTest):

    def test_password_protects_the_api(self):
        path = support.tmp_path()
        st = Store(path)
        st.data["webui"]["password"] = "testpw"
        st.save()
        port = self.serve(path)
        self.check("authinfo public", request(port, "GET", "/api/authinfo")[0] == 200)
        self.check("syslogs requires auth", request(port, "GET", "/api/syslogs")[0] == 401)
        self.check("backup requires auth", request(port, "GET", "/api/backup")[0] == 401)
        status, body = request(port, "POST", "/api/login", body={"password": "testpw"})
        token = json.loads(body).get("token", "") if status == 200 else ""
        self.check("login works", status == 200 and bool(token))
        auth = {"Authorization": "Bearer " + token}
        self.check("syslogs ok with token", request(port, "GET", "/api/syslogs", auth)[0] == 200)
        status, body = request(port, "GET", "/api/backup", auth)
        self.check("backup ok with token", status == 200 and "state" in body)
        status, body = request(port, "POST", "/api/restore", auth, body={"state": Store(path).data})
        self.check("restore ok with token", status == 200)

    def test_password_stored_as_plain_text(self):
        """A password typed into the state file logs in, and that login replaces it by its hash."""
        port, path, status, auth = self.serve_two_nodes()
        self.check("login with a plain stored password", status == 200)
        self.check("the plain password is replaced by its hash",
                   store.password_is_hashed(Store(path).data["webui"]["password"]))
        self.check("the hashed password logs in",
                   request(port, "POST", "/api/login", body={"password": "plain-pass"})[0] == 200)
        self.check("a wrong password does not",
                   request(port, "POST", "/api/login", body={"password": "nope"})[0] == 401)

    def test_password_set_in_the_panel(self):
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "PUT", "/api/webui", auth, body={"password": "short-pw9", "bind": "0.0.0.0"})
        self.check("a password shorter than 10 characters is refused",
                   status == 400 and "at least 10 characters" in body
                   and store.verify_password(Store(path).data["webui"]["password"], "plain-pass"), body)
        status, body = request(port, "PUT", "/api/webui", auth, body={"password": "new-password", "bind": "0.0.0.0"})
        self.check("a password set in the panel is stored hashed",
                   status == 200 and store.verify_password(Store(path).data["webui"]["password"], "new-password")
                   and "new-password" not in Store(path).data["webui"]["password"], body)


class CrossSiteGuardTest(PanelTest):
    """Without a password a request carries no credential, so the guard alone decides."""

    def test_host_header_must_be_an_address(self):
        """A host name in the Host header can be a foreign domain pointed at this address."""
        port, path = self.serve_without_password()
        self.check("rebinding host rejected (no pw)",
                   request(port, "GET", "/api/state", {"Host": "evil.attacker.com"})[0] == 403)
        self.check("localhost host allowed (no pw)", request(port, "GET", "/api/state")[0] == 200)

    def test_origin_must_be_the_panel(self):
        port, path = self.serve_without_password()

        def post_node(headers):
            return send(port, "POST", "/api/nodes", headers,
                        json.dumps({"text": "hysteria2://pw@evil.example.com:443#x"}))[0]

        self.check("request with Origin: null refused",
                   post_node({"Origin": "null", "Content-Type": "text/plain"}) == 403)
        self.check("request with an Origin that does not parse refused",
                   post_node({"Origin": "http://[", "Content-Type": "text/plain"}) == 403)
        self.check("request from another origin refused",
                   post_node({"Origin": "http://evil.example", "Content-Type": "text/plain"}) == 403)
        self.check("nothing was added by the refused requests", Store(path).data["nodes"] == [])
        self.check("request from the panel's own origin accepted",
                   post_node({"Origin": "http://127.0.0.1:%d" % port, "Content-Type": "application/json"}) == 200
                   and len(Store(path).data["nodes"]) == 1)


class ApiTest(PanelTest):

    def test_backup_then_restore(self):
        """A backup that the panel downloads can be restored through the panel.

        The panel saves the "state" member of the backup answer as the backup file, and sends
        the file back as {"state": ...}."""
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "GET", "/api/backup", auth)
        status, body = request(port, "POST", "/api/restore", auth, body={"state": json.loads(body)["state"]})
        self.check("backup then restore keeps the nodes",
                   status == 200 and len(Store(path).data["nodes"]) == 2, body)
        self.check("backup then restore keeps the panel password", bool(Store(path).data["webui"]["password"]))
        status, body = request(port, "POST", "/api/restore", auth, body={})
        self.check("restore without a state is an error",
                   status == 400 and len(Store(path).data["nodes"]) == 2, body)

    def test_rules_are_checked_when_saved(self):
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "PUT", "/api/rules", auth,
                               body={"rules": [{"value": "a.example,b.example", "type": "auto", "policy": "PROXY"}]})
        self.check("rule value with a comma refused at save", status == 400 and "comma" in body, body)
        status, body = request(port, "PUT", "/api/rules", auth,
                               body={"rules": [{"value": "ok.example", "type": "auto", "policy": "DIRECT"}]})
        self.check("a valid rule is saved",
                   status == 200 and Store(path).data["rules"][0]["value"] == "ok.example", body)

    def test_selected_exit(self):
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "POST", "/api/active", auth, body={"id": "AUTO"})
        self.check("AUTO can be selected", status == 200 and Store(path).data["auto_select"] is True, body)
        status, body = request(port, "POST", "/api/active", auth, body={"id": Store(path).data["nodes"][0]["id"]})
        self.check("selecting a node leaves AUTO", status == 200 and Store(path).data["auto_select"] is False, body)
        self.check("state reports auto_select",
                   json.loads(request(port, "GET", "/api/state", auth)[1]).get("auto_select") is False)

    def test_status(self):
        port, path, status, auth = self.serve_two_nodes()
        status, body = request(port, "GET", "/api/status", auth)
        self.check("status reports the kill switch",
                   status == 200 and json.loads(body).get("kill_switch") == {"enabled": False}, body)

    def test_status_looks_the_exit_ip_up_at_most_once_a_minute(self):
        """The exit IP lookup goes through the node and is slow while the exit does not answer, so
        the status shows a result up to a minute old; selecting an exit forgets it."""
        port, path, status, auth = self.serve_two_nodes()
        lookups = []
        self.patch(api_state.health, "current_ip",
                   lambda timeout=8, retries=3, settings=None: lookups.append(1) or f"203.0.113.{len(lookups)}")
        self.patch(api_state.host, "service_status", lambda name: {"active": "active", "enabled": "enabled"})
        self.patch(api_state.os.path, "exists", lambda p, real=os.path.exists: p == paths.MIHOMO_BIN or real(p))
        self.patch_dict(api_state._exit_ip)
        api_state.forget_exit_ip()
        ips = [json.loads(request(port, "GET", "/api/status", auth)[1]).get("ip") for _ in range(3)]
        self.check("three status requests in a row look the exit IP up once",
                   ips == ["203.0.113.1"] * 3 and len(lookups) == 1, f"{ips} {lookups}")
        request(port, "POST", "/api/active", auth, body={"id": Store(path).data["nodes"][1]["id"]})
        ip = json.loads(request(port, "GET", "/api/status", auth)[1]).get("ip")
        self.check("after another exit is selected the status looks it up again",
                   ip == "203.0.113.2" and len(lookups) == 2, f"{ip} {lookups}")


class StaticFileTest(PanelTest):

    def test_only_the_web_directory_is_served(self):
        port, path = self.serve_without_password()
        base = support.tmp_path()
        web, other = os.path.join(base, "web"), os.path.join(base, "web-other")
        for directory, name, text in ((web, "index.html", "INDEX"), (other, "secret.txt", "SECRET")):
            os.makedirs(directory)
            with open(os.path.join(directory, name), "w") as f:
                f.write(text)
        self.patch(webui, "WEB_DIR", web)
        self.check("static file served", b"INDEX" in get_raw(port, "/index.html"))
        sibling = get_raw(port, "../web-other/secret.txt")
        self.check("a sibling directory with the same name prefix is not served",
                   b"SECRET" not in sibling and b" 404 " in sibling[:20], repr(sibling[:40]))
