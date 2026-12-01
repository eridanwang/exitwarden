"""Alerts: each one is logged, and posted to the webhook when the settings name one."""

from __future__ import annotations

import json
import urllib.parse

from . import net
from .log import get_logger

_log = get_logger("notify")


def notify(settings: dict, title: str, msg: str, *, event: str = "general") -> None:
    """Send an alert. It is always logged as a WARNING; when webhook_url is set it is also POSTed
    there as JSON, best effort: {"title", "message", "event"}. `event` says what the alert is
    about: "subscription" for a subscription update that failed, "kill_switch" for the watchdog's
    report of an outage, "general" for anything else. The webhook address is set by the user, so
    the request uses the pinned, SSRF-checked connection of the subscription fetch. The timeout is
    short and nothing is raised: a failed alert does not affect the caller."""
    _log.warning("Alert %s: %s", title, msg)
    url = str((settings or {}).get("webhook_url") or "").strip()
    if not url:
        return
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return
        scheme = parts.scheme.lower()
        ips = net.resolve_public(parts.hostname, settings)  # SSRF check: no private or local target
        port = parts.port or (443 if scheme == "https" else 80)
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        body = json.dumps({"title": title, "message": msg, "event": event}).encode()
        cls = net.PinnedHTTPSConnection if scheme == "https" else net.PinnedHTTPConnection
        conn = cls(parts.hostname, ips, port=port, timeout=8)
        try:
            conn.request("POST", path, body=body,
                         headers={"Content-Type": "application/json",
                                  "Host": net.host_header(parts.hostname, port, scheme)})
            conn.getresponse().read()
        finally:
            conn.close()
    except Exception as e:
        _log.debug("Sending the webhook alert failed (ignored): %s", e)
