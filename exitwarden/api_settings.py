"""The panel's API for the settings: the routing rules, the settings, and access to the panel.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked).
"""

from __future__ import annotations

import ipaddress
import os

from . import deploy, paths, rules, settings
from .store import hash_password


def _valid_listen_port(v):
    """The listen port as an int in 1..65535, or None for any other value, which the panel then
    refuses instead of saving a port the server cannot bind."""
    try:
        p = int(v)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def _valid_bind(v):
    """The listen address when it is an IP address or 'localhost', or None for any other value,
    which the panel then refuses instead of saving an address the server cannot listen on."""
    b = str(v or "").strip()
    if b == "localhost":
        return b
    try:
        ipaddress.ip_address(b)
        return b
    except ValueError:
        return None


def put_rules(req):
    """PUT /api/rules: the routing rules."""
    body = req.body()
    with req.locked():
        store = req.store()
        # A value the generator cannot turn into a rule line is refused here, with the
        # reason, instead of being saved and then left out of the config.
        for r in body.get("rules") or []:
            if isinstance(r, dict) and str(r.get("value") or "").strip():
                try:
                    rules.classify_rule(r.get("value"), r.get("type") or "auto")
                except ValueError as e:
                    return req.error(f"Rule '{str(r.get('value')).strip()}': {e}")
        store.set_rules(body.get("rules", []))
        store.save()
        return req.json({"ok": True})


def put_settings(req):
    """PUT /api/settings: settings, each one validated by the settings table, and the hours between
    subscription updates. The first value the table refuses, or a key that is not a setting, is
    answered with 400 and the table's message, and nothing is saved."""
    store = req.store()
    body = req.body()
    sent = body.get("settings", {})
    if not isinstance(sent, dict):
        return req.error("The settings must be an object")
    changes = {}
    for name, value in sent.items():
        # The panel sends every setting on each save, and an emptied controller field keeps the
        # stored address: checked as an address it would be refused, and no other setting on the
        # form could be saved either.
        if name == "external_controller" and isinstance(value, str) and not value.strip():
            continue
        # Validating a changed download mirror looks its host up (getaddrinfo can block), so it
        # happens before the locks are taken: slow I/O under them would freeze the panel's other
        # writes.
        try:
            changes[name] = settings.validate(name, value, store.data["settings"].get(name))
        except ValueError as e:
            return req.error(str(e))
    timer_hours = None
    with req.locked():
        store = req.store()
        store.set_settings(changes)
        if "sub_interval_hours" in body:     # hours between subscription updates
            h = int(body["sub_interval_hours"]) if str(body["sub_interval_hours"]).isdigit() else 12
            store.data["sub_interval_hours"] = max(1, h)
            if os.path.exists(paths.SUB_TIMER):
                # the timer itself is rewritten after the locks are released
                timer_hours = store.data["sub_interval_hours"]
        store.save()
    # Rewriting the systemd timer runs subprocesses (daemon-reload, enable, start), so it happens
    # after the locks are released: slow I/O under them would freeze the panel's other writes.
    if timer_hours is not None:
        deploy.install_sub_timer(timer_hours)
    return req.json({"ok": True})


def put_webui(req):
    """PUT /api/webui: the panel's listen address, port and password."""
    body = req.body()
    with req.locked():
        store = req.store()
        w = store.data["webui"]
        new_bind = w.get("bind", "0.0.0.0")
        if "bind" in body:
            b = _valid_bind(body["bind"])
            if b is None:
                return req.error("The listen address must be an IP address or localhost")
            new_bind = b
        new_pw = w.get("password", "")
        if "password" in body:          # an empty string removes the password
            new_pw = body["password"]
        # Invariant: without a password the panel listens on loopback only, or it would be
        # a root console open to the LAN without authentication. serve() enforces that at
        # start; here the combination is refused when it is saved (the password removed
        # while the address stays open to the LAN).
        if not new_pw and new_bind not in ("127.0.0.1", "::1", "localhost"):
            return req.error("Without a panel password the panel can listen on loopback "
                             "(127.0.0.1) only. Set a password first, or change the listen "
                             "address to 127.0.0.1 before removing the password.")
        if "port" in body:
            p = _valid_listen_port(body["port"])
            if p is None:
                return req.error("The listen port must be an integer from 1 to 65535")
            w["port"] = p
        w["bind"] = new_bind
        if "password" in body:
            w["password"] = hash_password(body["password"]) if body["password"] else ""
            req.forget_tokens()
        store.save()
        return req.json({"ok": True})
