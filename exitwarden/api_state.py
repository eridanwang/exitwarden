"""The panel's API for the state as a whole: what the panel shows, the status of the services, the
config preview and its difference from the config on disk, the rule tester, the export of node
links, and backup and restore.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked), and reads its input through api_input.
"""

from __future__ import annotations

import os
import threading
import time

from . import (api_input, backup, config_gen, configdiff, health, host, killswitch, panelcert, parser, paths,
               rules, ruletest)


def get_state(req):
    """GET /api/state: everything the panel shows, without the controller secret."""
    store = req.store()
    https = bool(store.data["webui"].get("https"))
    return req.json({
        "ok": True,
        "need_auth": req.need_auth(store),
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
                  "has_password": bool(store.data["webui"].get("password")),
                  "https": https,
                  "fingerprint": panelcert.fingerprint() if https else ""},
        "active": store.data["active"],
        "auto_select": bool(store.data.get("auto_select")),
    })


# The exit IP the status shows, looked up at most once a minute: each lookup is a request to the
# exit IP service through the node, and while the exit does not answer it takes seconds, which
# would make the status, and the panel with it, slow exactly during an outage. A change of the
# selected exit, an apply and a service action forget it.
EXIT_IP_MAX_AGE = 60
_exit_ip = {"at": 0.0, "ip": ""}
_exit_ip_lock = threading.Lock()


def forget_exit_ip() -> None:
    with _exit_ip_lock:
        _exit_ip.update(at=0.0, ip="")


def _cached_exit_ip(settings: dict) -> str:
    with _exit_ip_lock:
        if time.monotonic() - _exit_ip["at"] < EXIT_IP_MAX_AGE and _exit_ip["at"]:
            return _exit_ip["ip"]
    ip = health.current_ip(timeout=4, retries=1, settings=settings)
    with _exit_ip_lock:
        _exit_ip.update(at=time.monotonic(), ip=ip)
    return ip


def get_status(req):
    """GET /api/status: the services, the exit IP, warnings about the host and the kill switch."""
    store = req.store()
    mihomo_st = host.service_status("mihomo")
    installed = os.path.exists(paths.MIHOMO_BIN)
    # The exit IP is looked up only while mihomo runs: otherwise the request would block until
    # its timeout, exactly when something is broken and the panel has to open at once.
    ip = (_cached_exit_ip(store.data["settings"])
          if installed and mihomo_st.get("active") == "active" else "")
    return req.json({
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


def get_config(req):
    """GET /api/config: the config that would be generated, with secrets redacted."""
    return req.json({"ok": True,
                     "config": config_gen.redact_secrets(req.store().render_config())})


def get_config_diff(req):
    """GET /api/config/diff: the unified diff between the config on disk and the one applying
    would write, with secrets redacted on both sides (see configdiff)."""
    return req.json({"ok": True, **configdiff.diff(req.store())})


def post_rule_test(req):
    """POST /api/rule-test: which rule line of the rendered config a connection to `value` (a
    domain name or an IP address) matches first, and the policy that gives; `udp` and `port`
    describe the connection (see ruletest)."""
    body = req.body()
    value = api_input.text(body, "value", required=True)
    udp = api_input.flag(body, "udp")
    port = api_input.number(body, "port", 1, 65535, default=ruletest.DEFAULT_PORT)
    try:
        result = ruletest.test(req.store(), value, udp=udp, port=port)
    except ValueError as e:
        return req.error(str(e))
    return req.json({"ok": True, **result})


def get_export(req):
    """GET /api/export: all node links; a node that cannot be written as one is skipped."""
    links = []
    for n in req.store().data["nodes"]:
        try:
            links.append(parser.node_to_link(n))
        except Exception:
            continue
    return req.json({"ok": True, "links": links})


def get_backup(req):
    """GET /api/backup: the whole state, for a backup, with credentials in plain text. It sits
    behind the same login and guard as the other reads."""
    return req.json({"ok": True, "state": req.store().data})


def post_restore(req):
    """POST /api/restore: replace the state with a backup, cleaned the way a load is."""
    state = api_input.mapping(req.body(), "state", required=True)
    # Serialised by the panel's process lock like the other writes, so that a restore next to
    # /api/subs or another write cannot lose data silently. Only that lock is taken here:
    # restore_state takes the state lock itself.
    with req.locked(state=False):
        ok, msg = backup.restore_state(state)
    if not ok:
        return req.error(msg)
    return req.json({"ok": True, "message": msg})
