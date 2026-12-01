"""Fetching subscriptions: a subscription URL is downloaded and parsed into nodes, with the traffic
and expiry figures that the provider sends along, and the nodes of a stored subscription are
replaced by what was fetched.
"""

from __future__ import annotations

import math
import time

from . import net, notify
from .log import get_logger, redact
from .store import USAGE_FIELDS

_log = get_logger("subscription")


def parse_userinfo(header: str) -> dict:
    """The figures of a subscription-userinfo header, such as "upload=455727941;
    download=6174315083; total=1073741824000; expire=1735689600": bytes uploaded, downloaded and
    allowed in total, and the expiry as a Unix time. A field that is missing, or whose value is
    not a number of 0 or more, is left out; an expire of 0 means that there is none."""
    usage = {}
    for part in str(header or "").split(";"):
        key, _, value = part.partition("=")
        key = key.strip().lower()
        if key not in USAGE_FIELDS:
            continue
        try:
            number = float(value.strip())        # some providers write 1.0E+12
        except ValueError:
            continue
        if math.isfinite(number) and 0 <= number < 10 ** 18:
            usage[key] = int(number)
    return usage


def _size(n: int) -> str:
    value, unit = float(n), 0
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    while value >= 1024 and unit < len(units) - 1:
        value /= 1024
        unit += 1
    return f"{int(value)} B" if unit == 0 else f"{value:.2f} {units[unit]}"


def usage_text(usage: dict, now: float | None = None) -> str:
    """The traffic and expiry of a subscription in words, for `exitwarden sub list`; "" when the
    provider sent no figures."""
    if not usage:
        return ""
    parts = []
    used = usage.get("upload", 0) + usage.get("download", 0)
    if usage.get("total"):
        parts.append(f"traffic {_size(used)} of {_size(usage['total'])} used")
    elif "upload" in usage or "download" in usage:
        parts.append(f"traffic {_size(used)} used")
    if usage.get("expire"):
        day = time.strftime("%Y-%m-%d", time.localtime(usage["expire"]))
        expired = usage["expire"] <= (time.time() if now is None else now)
        parts.append(f"expired on {day}" if expired else f"expires on {day}")
    return ", ".join(parts)


def fetch_nodes(url: str, usage: dict | None = None) -> tuple[list, list]:
    """Fetch a subscription and parse it into nodes, without touching the store.
    Returns (nodes, errors). `usage`, when given, receives the figures of the provider's
    subscription-userinfo header (see parse_userinfo) and stays empty without one.

    Network I/O is kept apart from changing the store, so the panel can fetch while holding
    neither its process lock nor the state lock, and a slow or hanging subscription does not
    freeze every write the panel makes.
    The errors are redacted (log.redact): they reach the panel, the journal and the webhook, and
    a line that could not be parsed is quoted with its share link.
    """
    from . import parser
    headers: dict = {}
    try:
        text = net.fetch_text(url, headers=headers)
    except Exception as e:
        _log.warning("Could not fetch the subscription %s: %s", url, e)
        return [], [redact(f"Fetch failed: {e}")]
    if usage is not None:
        usage.update(parse_userinfo(headers.get("subscription-userinfo", "")))
    try:
        nodes, errors = parser.parse_many(text)
    except Exception as e:                    # no bad data may bring down the scheduled update
        _log.exception("Could not parse the subscription %s", url)
        return [], [redact(f"Parse failed: {e}")]
    return nodes, [redact(e) for e in errors]


def update(sid: str) -> tuple[int, list]:
    """Fetch the stored subscription `sid` and keep what came: its nodes and figures, or why there
    are none, which is also reported as an alert. The fetch runs without the state lock, which is
    taken for the read-modify-write of the state alone. Returns (number of nodes, errors)."""
    from .store import Store, state_lock
    sub = Store().get_subscription(sid)
    if not sub:
        return 0, ["The subscription does not exist"]
    usage: dict = {}
    nodes, errors = fetch_nodes(sub["url"], usage)
    reason = "; ".join(errors[:2]) or "No nodes found"
    count = 0
    with state_lock():
        store = Store()
        if store.get_subscription(sid):
            if nodes:
                count = store.set_subscription_nodes(sid, nodes, usage)
            else:
                store.mark_subscription_error(sid, reason, usage)
            store.save()
    if not nodes:
        notify.notify(Store().data["settings"], "Subscription update failed",
                      f"{sub['name']}: {reason}", event="subscription")
    return count, errors
