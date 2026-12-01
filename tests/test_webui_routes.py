"""The panel's routing table: which endpoints need a login and pass the guard against cross-site
requests, what a path that names no endpoint gets, and the id at the end of a path."""

import json

from tests import support
from tests.test_webui import PanelTest, request, send
from exitwarden import webui
from exitwarden.store import Store


def example_path(path):
    """A request path for a route: a route that stands for the paths below it gets an id."""
    return path + "n1" if path.endswith("/") else path


class AccessTest(PanelTest):

    def serve_with_password(self):
        """A panel whose state has the password "route-pass"; returns (port, password)."""
        path = support.tmp_path()
        st = Store(path)
        st.data["webui"]["password"] = "route-pass"
        st.save()
        return self.serve(path), "route-pass"

    def test_every_endpoint_but_those_of_authentication_needs_a_login(self):
        port, _ = self.serve_with_password()
        for (method, path), (function, access) in sorted(webui.ROUTES.items()):
            if path == "/api/login":          # a refused login is delayed; it has tests of its own
                continue
            status, body = request(port, method, example_path(path))
            if access == webui.LOGGED_IN:
                self.check(f"{method} {path} needs a login", status == 401 and "Not logged in" in body, body)
            else:
                self.check(f"{method} {path} answers without a login", status == 200, f"{status} {body}")

    def test_every_endpoint_but_authinfo_passes_the_guard(self):
        port, _ = self.serve_with_password()
        for (method, path), (function, access) in sorted(webui.ROUTES.items()):
            status, body = send(port, method, example_path(path), {})
            if access == webui.OPEN:
                self.check(f"{method} {path} is open", status == 200, f"{status} {body}")
            else:
                self.check(f"{method} {path} is refused without the panel's header",
                           status == 403 and "X-Requested-With" in body, f"{status} {body}")

    def test_path_that_names_no_endpoint(self):
        port, password = self.serve_with_password()
        self.check("an unknown API path needs a login like any other",
                   request(port, "GET", "/api/nothing")[0] == 401)
        token = json.loads(request(port, "POST", "/api/login", body={"password": password})[1])["token"]
        auth = {"Authorization": "Bearer " + token}
        for method in ("GET", "POST", "PUT", "DELETE"):
            status, body = request(port, method, "/api/nothing", auth)
            self.check(f"{method} of an unknown API path is not found", status == 404 and "Not found" in body, body)
        self.check("a write outside the API is not found", request(port, "POST", "/index.html")[0] == 404)


class PathWithIdTest(PanelTest):

    def test_id_at_the_end_of_the_path(self):
        port, path, status, auth = self.serve_two_nodes()
        first, second = [n["id"] for n in Store(path).data["nodes"]]
        status, body = request(port, "PUT", "/api/nodes/" + first, auth, body={"name": "renamed"})
        self.check("PUT /api/nodes/<id> changes that node",
                   status == 200 and Store(path).get_node(first)["name"] == "renamed", body)
        status, body = request(port, "PUT", "/api/nodes/ghost", auth, body={"name": "x"})
        self.check("PUT /api/nodes/<id> of a node that does not exist",
                   status == 404 and "The node does not exist" in body, body)
        status, body = request(port, "DELETE", "/api/nodes/" + second, auth)
        self.check("DELETE /api/nodes/<id> deletes that node",
                   status == 200 and json.loads(body)["ok"] is True
                   and [n["id"] for n in Store(path).data["nodes"]] == [first], body)
        status, body = request(port, "DELETE", "/api/subs/ghost", auth)
        self.check("DELETE /api/subs/<id> of a subscription that does not exist",
                   status == 200 and json.loads(body)["ok"] is False, body)
