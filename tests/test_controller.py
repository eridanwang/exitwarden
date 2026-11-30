"""The exit that mihomo uses after a start: select_exit puts the PROXY selector on its first
entry, which is where the generated config lists the exit that the state names."""

from tests import support
from exitwarden import controller


def selector(now, names=("AUTO", "node-a", "node-b"), fail=0):
    """A controller whose PROXY group has `now` selected; its first `fail` answers are errors.
    Returns (its request function, its state, the requests it has received)."""
    state = {"now": now, "left": fail}
    requests = []

    def request(method, path, settings, body=None, timeout=10):
        requests.append((method, path, body))
        if state["left"] > 0:
            state["left"] -= 1
            raise OSError("not listening yet")
        if method == "PUT":
            state["now"] = body["name"]
            return {}
        return {"now": state["now"], "all": list(names)}

    return request, state, requests


class SelectExitTest(support.TestCase):

    def test_selection_that_mihomo_restored(self):
        """mihomo restores the last selection made through its controller.

        That can be another exit than the one the state names."""
        request, state, requests = selector("node-b")
        self.patch(controller, "request", request)
        self.check("a selection mihomo restored is replaced by the first entry of the selector",
                   controller.select_exit({}, pause=0) and state["now"] == "AUTO"
                   and ("PUT", "/proxies/PROXY", {"name": "AUTO"}) in requests, str(requests))

    def test_selector_on_its_first_entry(self):
        request, state, requests = selector("AUTO")
        self.patch(controller, "request", request)
        self.check("a selector that is on its first entry is left alone",
                   controller.select_exit({}, pause=0) and [method for method, _, _ in requests] == ["GET"],
                   str(requests))

    def test_controller_that_answers_late(self):
        request, state, requests = selector("node-b", fail=3)
        self.patch(controller, "request", request)
        self.check("the controller is asked again until it answers",
                   controller.select_exit({}, attempts=5, pause=0) and state["now"] == "AUTO")

    def test_controller_that_never_answers(self):
        request, state, requests = selector("node-b", fail=9)
        self.patch(controller, "request", request)
        self.check("a controller that never answers is reported",
                   not controller.select_exit({}, attempts=3, pause=0))
