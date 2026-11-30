"""Fetching subscriptions: a subscription URL is downloaded and parsed into nodes, and the nodes
of a stored subscription are replaced by what was fetched.
"""

from __future__ import annotations

from . import net
from .log import get_logger

_log = get_logger("subscription")


def fetch_nodes(url: str) -> tuple[list, list]:
    """Fetch a subscription and parse it into nodes, without touching the store.
    Returns (nodes, errors).

    Network I/O is kept apart from changing the store, so the panel can fetch while holding
    neither its process lock nor the state lock, and a slow or hanging subscription does not
    freeze every write the panel makes.
    """
    from . import parser
    try:
        text = net.fetch_text(url)
    except Exception as e:
        _log.warning("Could not fetch the subscription %s: %s", url, e)
        return [], [f"Fetch failed: {e}"]
    try:
        return parser.parse_many(text)
    except Exception as e:                    # no bad data may bring down the scheduled update
        _log.exception("Could not parse the subscription %s", url)
        return [], [f"Parse failed: {e}"]


def refresh(store, sid: str, log=print) -> tuple[int, list]:
    """Fetch and parse one subscription and replace the nodes that belong to it.
    Returns (number of nodes, errors)."""
    sub = store.get_subscription(sid)
    if not sub:
        return 0, ["The subscription does not exist"]
    nodes, errors = fetch_nodes(sub["url"])
    if not nodes:
        return 0, (errors or ["The subscription has no node that can be parsed (it may have "
                              "returned a login page or nothing, or only protocols that are not "
                              "supported)"])
    n = store.set_subscription_nodes(sid, nodes)
    log(f"Subscription '{sub['name']}' updated with {n} node(s)")
    return n, errors
