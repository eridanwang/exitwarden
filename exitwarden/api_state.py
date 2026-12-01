"""The panel's API for the state as a whole: what the panel shows, the status of the services, the
config preview, the export of node links, and backup and restore.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked).
"""

from __future__ import annotations

import os

from . import backup, config_gen, health, host, killswitch, parser, paths, rules


def get_state(req):
    """GET /api/state: everything the panel shows, without the controller secret."""
    store = req.store()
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
                  "has_password": bool(store.data["webui"].get("password"))},
        "active": store.data["active"],
        "auto_select": bool(store.data.get("auto_select")),
    })


def get_status(req):
    """GET /api/status: the services, the exit IP, warnings about the host and the kill switch."""
    store = req.store()
    mihomo_st = host.service_status("mihomo")
    installed = os.path.exists(paths.MIHOMO_BIN)
    # The exit IP is probed only while mihomo runs: otherwise the request would block until
    # its timeout, exactly when something is broken and the panel has to open at once.
    # Retries and timeout are bounded as well, so that a cold start does not take long.
    ip = (health.current_ip(timeout=5, retries=2)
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
    body = req.body()
    # Serialised by the panel's process lock like the other writes, so that a restore next to
    # /api/subs or another write cannot lose data silently. Only that lock is taken here:
    # restore_state takes the state lock itself.
    with req.locked(state=False):
        ok, msg = backup.restore_state(body.get("state"))
    if not ok:
        return req.error(msg)
    return req.json({"ok": True, "message": msg})
