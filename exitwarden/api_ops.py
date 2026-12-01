"""The panel's API for running the deployment: applying the config, the mihomo service, connections
and traffic, the logs, the self-test, restoring the default settings, and uninstalling.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked).
"""

from __future__ import annotations

import urllib.parse

from . import apply, controller, deploy, health, host, log


def post_apply(req):
    """POST /api/apply: render, check and apply the config, restarting mihomo."""
    ok, msg = apply.apply_config(req.store(), restart=True)  # subprocess I/O, unlocked
    return req.json({"ok": ok, "message": msg})


def post_service(req):
    """POST /api/service: restart, stop or start mihomo."""
    action = req.body().get("action", "restart")
    if action not in ("restart", "stop", "start"):
        return req.error("The action must be restart, stop or start")
    done = host.service_action("mihomo", action)
    if action != "stop" and done.returncode == 0:
        apply.config_loaded()
    return req.json({"ok": True})


def post_connections_close(req):
    """POST /api/connections/close: close every connection mihomo holds."""
    return req.json({"ok": controller.close_all(req.store().data["settings"])})


def get_traffic(req):
    """GET /api/traffic: a snapshot of the traffic totals and the connections."""
    data = controller.connections(req.store().data["settings"]) or {}
    conns = data.get("connections") or []
    top = sorted(conns, key=lambda x: (x.get("upload", 0) + x.get("download", 0)),
                 reverse=True)[:40]
    brief = []
    for c in top:
        md = c.get("metadata", {}) or {}
        brief.append({
            "host": md.get("host") or md.get("destinationIP") or "",
            "dest": (md.get("destinationIP", "") + (":" + str(md.get("destinationPort", "")) if md.get("destinationPort") else "")),
            "net": md.get("network", ""),
            "chain": (c.get("chains") or [""])[0],
            "rule": c.get("rule", ""),
            "up": c.get("upload", 0), "down": c.get("download", 0),
        })
    return req.json({"ok": True, "running": bool(data),
                     "up_total": data.get("uploadTotal", 0),
                     "down_total": data.get("downloadTotal", 0),
                     "count": len(conns), "conns": brief})


def get_logs(req):
    """GET /api/logs: the mihomo journal."""
    return req.json({"ok": True, "logs": host.journal("mihomo", 60)})


def get_syslogs(req):
    """GET /api/syslogs: exitwarden's own log; /api/logs is the mihomo journal."""
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(req.path).query)
    try:
        n = int((qs.get("n") or ["200"])[0])
    except ValueError:
        n = 200
    level = (qs.get("level") or [""])[0]
    grep = (qs.get("grep") or [""])[0]
    return req.json({"ok": True, "logs": log.read_logs(n, level, grep)})


def post_selftest(req):
    """POST /api/selftest: the self-test; it only reads, so no lock is held."""
    probe = req.body().get("probe_ip", True)
    return req.json({"ok": True,
                     "result": health.self_test(req.store(), probe_ip=bool(probe))})


def post_restore_defaults(req):
    """POST /api/restore-defaults: restore the default settings. The controller secret, nodes,
    subscriptions, rules and the panel password stay."""
    with req.locked():
        store = req.store()
        store.restore_default_settings()
        store.save()
    return req.json({"ok": True, "message": "Default settings restored; apply the config "
                                            "for them to take effect"})


def post_uninstall(req):
    """POST /api/uninstall: uninstall, in a separate process (see deploy.spawn_uninstall)."""
    body = req.body()
    # Besides the login and the cross-site guard, the request must say confirm explicitly,
    # so that a stray click or a replayed request cannot start a destructive action.
    if not body.get("confirm"):
        return req.error("Uninstalling needs an explicit confirmation (confirm=true)")
    purge = bool(body.get("purge"))
    ok, msg = deploy.spawn_uninstall(purge=purge)   # starts the process, returns at once
    return req.json({"ok": ok, "message": msg, "purge": purge})
