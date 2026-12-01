"""The panel's API for running the deployment: applying the config, a new controller secret, the
mihomo service, connections and traffic, the logs, the self-test, restoring the default settings,
and uninstalling.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked), and reads its input through api_input.
"""

from __future__ import annotations

import secrets
import urllib.parse

from . import api_input, api_state, apply, controller, deploy, health, host, log

_LEVELS = ("", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def post_apply(req):
    """POST /api/apply: render, check and apply the config, reloading or restarting mihomo."""
    api_state.forget_exit_ip()
    ok, msg = apply.apply_config(req.store(), restart=True)  # subprocess I/O, unlocked
    return req.json({"ok": ok, "message": msg})


def post_rotate_secret(req):
    """POST /api/rotate-secret: a new controller secret, then an apply, which restarts mihomo with
    it. The panel's sessions do not depend on the secret and stay."""
    with req.locked():
        store = req.store()
        store.data["settings"]["secret"] = secrets.token_hex(16)
        store.save()
    ok, msg = apply.apply_config(req.store(), restart=True)  # subprocess I/O, unlocked
    return req.json({"ok": ok, "message": "A new controller secret is stored. " + msg})


def post_service(req):
    """POST /api/service: restart, stop or start mihomo."""
    api_state.forget_exit_ip()
    action = api_input.choice(req.body(), "action", ("restart", "stop", "start"), "restart")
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
        port = md.get("destinationPort")
        brief.append({
            "host": md.get("host") or md.get("destinationIP") or "",
            "dest": md.get("destinationIP", "") + (":" + str(port) if port else ""),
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
    """GET /api/syslogs?n=&level=&grep=: exitwarden's own log; /api/logs is the mihomo journal."""
    query = {key: values[-1] for key, values in
             urllib.parse.parse_qs(urllib.parse.urlsplit(req.path).query).items()}
    lines = api_input.number(query, "n", 0, 100000, default=200)
    level = api_input.text(query, "level").upper()
    if level not in _LEVELS:
        return req.error("level must be one of " + ", ".join(_LEVELS[1:]))
    return req.json({"ok": True, "logs": log.read_logs(lines, level, api_input.text(query, "grep"))})


def post_selftest(req):
    """POST /api/selftest: the self-test; it only reads, so no lock is held."""
    probe = api_input.flag(req.body(), "probe_ip", True)
    return req.json({"ok": True, "result": health.self_test(req.store(), probe_ip=probe)})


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
    if not api_input.flag(body, "confirm"):
        return req.error("Uninstalling needs an explicit confirmation (confirm=true)")
    purge = api_input.flag(body, "purge")
    ok, msg = deploy.spawn_uninstall(purge=purge)   # starts the process, returns at once
    return req.json({"ok": ok, "message": msg, "purge": purge})
