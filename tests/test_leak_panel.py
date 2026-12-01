"""The panel's leak protection endpoints: the leak self-test, pausing and resuming the kill switch,
and the gate's history."""

import json

from tests import support
from tests.test_leak_guard import FakeMihomo
from tests.test_webui import PanelTest, request
from exitwarden import controller, health, killswitch
from exitwarden.store import Store


class LeakEndpointTest(PanelTest):

    def serve_logged_in(self, **settings):
        path = support.tmp_path()
        st = Store(path)
        st.data["settings"].update(settings)
        st.data["webui"]["password"] = "panel-pass"
        st.save()
        port = self.serve(path)
        token = json.loads(request(port, "POST", "/api/login", body={"password": "panel-pass"})[1])["token"]
        return port, {"Authorization": "Bearer " + token}

    def test_leak_self_test(self):
        port, auth = self.serve_logged_in()
        self.patch(health, "leak_test", lambda st: {"ok": True, "checks": [{"key": "dns"}],
                                                    "summary": {"ok": 1}})
        status, body = request(port, "POST", "/api/selftest/leak", auth)
        self.check("the result of the leak self-test", status == 200 and json.loads(body) == {
            "ok": True, "result": {"ok": True, "checks": [{"key": "dns"}], "summary": {"ok": 1}}}, body)

    def test_pause_resume_and_history(self):
        port, auth = self.serve_logged_in(kill_switch=True)
        mihomo = FakeMihomo()
        self.patch(controller, "request", mihomo.request)
        status, body = request(port, "POST", "/api/killswitch/pause", auth, body={"minutes": "x"})
        self.check("a pause needs its minutes", status == 400 and "1 to 1440 minutes" in body, body)
        status, body = request(port, "POST", "/api/killswitch/pause", auth, body={"minutes": 20})
        self.check("pausing opens the gate", status == 200 and json.loads(body)["ok"]
                   and mihomo.gate == "PASS" and killswitch.paused_until(), body)
        status, body = request(port, "GET", "/api/killswitch/history", auth)
        answer = json.loads(body)
        self.check("the history, newest first, with the pause",
                   answer["history"][0]["to"] == "paused" and answer["paused_until"] == killswitch.paused_until()
                   and answer["exit_ip"] == {}, answer)
        status, body = request(port, "POST", "/api/killswitch/resume", auth)
        self.check("resuming ends the pause", status == 200 and killswitch.pause_record() == {}, body)
        status, body = request(port, "POST", "/api/killswitch/resume", auth)
        self.check("resuming again is refused with the reason",
                   status == 400 and "The kill switch is not paused" in body, body)

    def test_pause_with_the_kill_switch_off(self):
        port, auth = self.serve_logged_in()
        status, body = request(port, "POST", "/api/killswitch/pause", auth, body={"minutes": 5})
        self.check("is refused with the reason", status == 400 and "nothing to pause" in body, body)
