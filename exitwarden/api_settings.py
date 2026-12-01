"""The panel's API for the settings: the routing rules, the settings, access to the panel (its
address, port, password and HTTPS), and a test message to the alert webhook.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked), and reads its input through api_input.
"""

from __future__ import annotations

import ipaddress
import os

from . import api_input, deploy, notify, panelcert, paths, rules, settings
from .store import hash_password

# The shortest panel password that the panel and the wizard take when one is typed.
PASSWORD_MIN_LENGTH = 10
LOOPBACK = ("127.0.0.1", "::1", "localhost")

# The rule types a rule may name; see rules.classify_rule.
RULE_TYPES = ("auto", "domain", "domain-suffix", "suffix", "domain-keyword", "keyword", "domain-wildcard",
              "wildcard", "ip-cidr", "ip", "geoip", "geosite", "process-name")
RULE_POLICIES = ("PROXY", "DIRECT", "REJECT", "NODE")
# The settings that a test message can be sent with before they are saved.
_WEBHOOK_SETTINGS = ("webhook_url", "webhook_format", "webhook_chat_id")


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


def _rule(entry, index: int, node_ids: set) -> dict:
    """One rule of PUT /api/rules, checked: a value the generator can turn into a rule line, a
    known type and policy, and with the policy NODE the id of a node that exists."""
    label = f"rules[{index}]"
    if not isinstance(entry, dict):
        raise api_input.Refused(f"{label} must be an object")
    value = api_input.text(entry, "value", required=True, label=f"{label}.value").strip()
    if not value:
        raise api_input.Refused(f"{label}.value is empty")
    kind = api_input.choice(entry, "type", RULE_TYPES, "auto", label=f"{label}.type")
    policy = api_input.text(entry, "policy", default="PROXY", label=f"{label}.policy").strip().upper()
    if policy not in RULE_POLICIES:
        raise api_input.Refused(f"{label}.policy must be one of {', '.join(RULE_POLICIES)}")
    # A value the generator cannot turn into a rule line is refused here, with the reason,
    # instead of being saved and then left out of the config.
    try:
        rules.classify_rule(value, kind)
    except ValueError as e:
        raise api_input.Refused(f"Rule '{value}': {e}") from None
    node = api_input.text(entry, "node", label=f"{label}.node")
    if policy != "NODE":
        if node:
            raise api_input.Refused(f"Rule '{value}': a node is named only with the policy NODE")
        return {"value": value, "type": kind, "policy": policy}
    if node not in node_ids:
        raise api_input.Refused(f"Rule '{value}': the node {node or '(none)'} does not exist")
    return {"value": value, "type": kind, "policy": policy, "node": node}


def put_rules(req):
    """PUT /api/rules: the routing rules."""
    sent = api_input.sequence(req.body(), "rules", required=True)
    with req.locked():
        store = req.store()
        node_ids = {n["id"] for n in store.data["nodes"]}
        store.set_rules([_rule(entry, i, node_ids) for i, entry in enumerate(sent)])
        store.save()
        return req.json({"ok": True})


def put_settings(req):
    """PUT /api/settings: settings, each one validated by the settings table, and the hours between
    subscription updates. The first value the table refuses, or a key that is not a setting, is
    answered with 400 and the table's message, and nothing is saved."""
    store = req.store()
    body = req.body()
    sent = api_input.mapping(body, "settings") or {}
    hours = (api_input.number(body, "sub_interval_hours", 1, 8760)
             if "sub_interval_hours" in body else None)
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
        if hours is not None:             # hours between subscription updates
            store.data["sub_interval_hours"] = hours
            if os.path.exists(paths.SUB_TIMER):
                # the timer itself is rewritten after the locks are released
                timer_hours = hours
        store.save()
    # Rewriting the systemd timer runs subprocesses (daemon-reload, enable, start), so it happens
    # after the locks are released: slow I/O under them would freeze the panel's other writes.
    if timer_hours is not None:
        deploy.install_sub_timer(timer_hours)
    return req.json({"ok": True})


def put_webui(req):
    """PUT /api/webui: the panel's listen address, port, password and HTTPS. A changed password
    ends every session. Switching HTTPS makes the certificate when there is none, and the panel's
    listener is made again once the answer is sent, and the panel answers with the scheme it was
    switched to."""
    body = req.body()
    bind = api_input.text(body, "bind") if "bind" in body else None
    port = api_input.number(body, "port", 1, 65535) if "port" in body else None
    password = api_input.text(body, "password") if "password" in body else None
    https = api_input.flag(body, "https") if "https" in body else None
    if bind is not None and _valid_bind(bind) is None:
        return req.error("The listen address must be an IP address or localhost")
    if password and len(password) < PASSWORD_MIN_LENGTH:
        return req.error(f"The panel password must have at least {PASSWORD_MIN_LENGTH} characters")
    if https:
        # openssl runs before the locks are taken: subprocess I/O under them would hold up the
        # panel's other writes.
        try:
            panelcert.ensure()
        except RuntimeError as e:
            return req.error(f"HTTPS cannot be switched on: {e}")
    with req.locked():
        store = req.store()
        w = store.data["webui"]
        new_bind = _valid_bind(bind) if bind is not None else w.get("bind", "0.0.0.0")
        new_pw = w.get("password", "") if password is None else password
        # Invariant: without a password the panel listens on loopback only, or it would be
        # a root console open to the LAN without authentication. serve() enforces that at
        # start; here the combination is refused when it is saved (the password removed
        # while the address stays open to the LAN).
        if not new_pw and new_bind not in LOOPBACK:
            return req.error("Without a panel password the panel can listen on loopback "
                             "(127.0.0.1) only. Set a password first, or change the listen "
                             "address to 127.0.0.1 before removing the password.")
        if port is not None:
            w["port"] = port
        w["bind"] = new_bind
        if password is not None:
            w["password"] = hash_password(password) if password else ""
            req.forget_tokens()
        switched = https is not None and https != bool(w.get("https"))
        if https is not None:
            w["https"] = https
        store.save()
        on = bool(w.get("https"))
    req.json({"ok": True, "https": on, "fingerprint": panelcert.fingerprint() if on else "",
              "restart": switched})
    if switched:
        req.restart_listener()


def post_notify_test(req):
    """POST /api/notify/test: send a test message to the alert webhook, with the webhook settings
    of the request (webhook_url, webhook_format, webhook_chat_id) where it gives them and the
    stored ones otherwise, so that they can be tried before they are saved. A message that does
    not get through is answered with 502 and what went wrong."""
    sent = api_input.mapping(req.body(), "settings") or {}
    other = sorted(set(sent) - set(_WEBHOOK_SETTINGS))
    if other:
        return req.error(f"Only the webhook settings can be tried, not {', '.join(other)}")
    stored = req.store().data["settings"]
    trial = dict(stored)
    for name, value in sent.items():
        try:
            trial[name] = settings.validate(name, value, stored.get(name))
        except ValueError as e:
            return req.error(str(e))
    if not trial.get("webhook_url"):
        return req.error("No webhook URL is set")
    ok, detail = notify.send(trial, "Test message", "This is a test message from the exitwarden panel",
                             event="test")
    if not ok:
        return req.error(f"The test message could not be sent: {detail}", 502)
    return req.json({"ok": True, "message": f"The test message was sent ({detail})"})
