"""mihomo's controller API: the one function that sends a request to it, to a loopback address
only and without following redirects, and the calls built on that function (selecting a proxy in
a group, measuring a delay, listing and closing connections).

Other modules call `request` as an attribute of this module at the time of use, so that the
regression suite can stand in for the controller.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

from .log import get_logger

_log = get_logger("controller")


def _controller_base(settings: dict) -> str:
    """Base URL of mihomo's controller, which must be a loopback address.

    external_controller can be changed in the panel. A request to an address that is not loopback
    would be SSRF and would send the controller secret there, so every request passes through
    this check: only 127.0.0.1, ::1 and localhost are accepted.
    """
    base = settings.get("external_controller") or "127.0.0.1:9090"
    if not base.startswith("http"):
        base = "http://" + base
    host = urllib.parse.urlparse(base).hostname or ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("The mihomo controller must be on a loopback address (127.0.0.1)")
    return base


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The controller is on loopback and has no reason to redirect. Redirects are not followed, so
    the Bearer secret is never sent on to a redirect target."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def request(method: str, path: str, settings: dict, body=None, timeout: int = 10):
    url = _controller_base(settings).rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if settings.get("secret"):
        req.add_header("Authorization", "Bearer " + settings["secret"])
    with _OPENER.open(req, timeout=timeout) as resp:   # no redirects (see _NoRedirect)
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


def select(group: str, name: str, settings: dict) -> tuple[bool, str]:
    """Switch the proxy group `group` to `name` through the controller. On success the change is
    in effect without a restart."""
    try:
        request("PUT", f"/proxies/{urllib.parse.quote(group)}",
                settings, body={"name": name})
        return True, "Switched"
    except Exception as e:
        return False, str(e)


def select_exit(settings: dict, attempts: int = 12, pause: float = 0.5) -> bool:
    """Point the PROXY selector of the running mihomo at its first entry, the place the rendered
    config gives to the exit the state names: the selected node, or AUTO. mihomo keeps the last
    selection made through its controller and restores it at start, and that is another exit
    whenever the choice was made while mihomo was stopped or ran a config without that entry.
    The controller is asked up to `attempts` times, `pause` seconds apart, because it starts
    answering a moment after the service counts as started. Returns whether the selector is on
    that entry."""
    import time
    for attempt in range(max(1, attempts)):
        try:
            group = request("GET", "/proxies/PROXY", settings, timeout=3)
            names = group.get("all") or []
            if not names:
                return False
            if group.get("now") == names[0] or select("PROXY", names[0], settings)[0]:
                return True
        except Exception:
            pass
        if attempt + 1 < attempts:
            time.sleep(pause)
    return False


DELAY_TEST_URL = "http://www.gstatic.com/generate_204"


def delay(name: str, settings: dict, timeout: int = 5000, url: str = DELAY_TEST_URL) -> int | None:
    """Measure the delay of a node in milliseconds. None on failure."""
    try:
        path = (f"/proxies/{urllib.parse.quote(name, safe='')}/delay"
                f"?timeout={timeout}&url={urllib.parse.quote(url, safe='')}")
        r = request("GET", path, settings, timeout=timeout / 1000 + 3)
        return r.get("delay")
    except Exception:
        return None


def connections(settings: dict, timeout: int = 5) -> dict | None:
    """A snapshot of the current connections, with the total bytes up and down and the list of
    active connections. None on failure."""
    try:
        return request("GET", "/connections", settings, timeout=timeout)
    except Exception:
        return None


def close_all(settings: dict) -> bool:
    try:
        request("DELETE", "/connections", settings)
        return True
    except Exception:
        return False
