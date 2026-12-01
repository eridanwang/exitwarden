"""The panel's API for leak protection: the leak self-test, and pausing, resuming and the history
of the kill switch.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked).
"""

from __future__ import annotations

from . import guard, health, killswitch, values


def post_leaktest(req):
    """POST /api/selftest/leak: the leak self-test; it only reads, so no lock is held."""
    return req.json({"ok": True, "result": health.leak_test(req.store())})


def post_pause(req):
    """POST /api/killswitch/pause: pause the kill switch for {"minutes"}."""
    minutes = values.safe_int(req.body().get("minutes"), 0)
    ok, message = guard.pause(req.store().data["settings"], minutes, log=lambda m: None)
    return req.json({"ok": True, "message": message}) if ok else req.error(message)


def post_resume(req):
    """POST /api/killswitch/resume: end a pause of the kill switch."""
    ok, message = guard.resume(req.store().data["settings"], log=lambda m: None)
    return req.json({"ok": True, "message": message}) if ok else req.error(message)


def get_history(req):
    """GET /api/killswitch/history: the gate's last changes, newest first, the pause and the exit
    IP the watchdog saw last."""
    return req.json({"ok": True, "history": list(reversed(killswitch.history())),
                     "paused_until": killswitch.paused_until(),
                     "exit_ip": killswitch.exit_ip_record()})
