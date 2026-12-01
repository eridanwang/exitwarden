"""Alerts: each one is logged, and sent to the webhook when the settings name one, in the format of
`webhook_format` and only for the events in `webhook_events`.

The formats, each the request of the service's documented API:
  json      a POST of {"title", "message", "event"} to the URL
  slack     a POST of {"text"} to an incoming webhook (https://hooks.slack.com/services/...)
  discord   a POST of {"content"} to a webhook (https://discord.com/api/webhooks/<id>/<token>);
            Discord takes at most 2000 characters
  telegram  a POST of {"chat_id", "text"} to the Bot API's sendMessage
            (https://api.telegram.org/bot<token>/sendMessage, or the URL up to the token);
            webhook_chat_id names the chat; Telegram takes at most 4096 characters
  ntfy      a POST of the message as text to the topic (https://ntfy.sh/<topic>), with the title in
            the Title header (RFC 2047 encoded when it is not ASCII) and the event as a tag
  feishu    a POST of {"msg_type": "text", "content": {"text"}} to a custom bot
            (https://open.feishu.cn/open-apis/bot/v2/hook/...)
  dingtalk  a POST of {"msgtype": "text", "text": {"content"}} to a custom robot
            (https://oapi.dingtalk.com/robot/send?access_token=...)
  bark      a POST of {"device_key", "title", "body", "group"} to the server's /push, where the
            URL is the device's address that the Bark app shows (https://api.day.app/<device key>)
The text of the chat services begins with "exitwarden", which a Feishu or DingTalk bot can take as
its keyword; their signature check needs a secret, which is not supported.

The webhook address is set by the user, so every request uses the pinned, SSRF-checked connection
of net: a host that points into the local network is refused, whatever the format.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse

from . import net
from .log import get_logger

_log = get_logger("notify")

FORMATS = ("json", "slack", "discord", "telegram", "ntfy", "feishu", "dingtalk", "bark")
# The events a caller names; webhook_events chooses among them. An alert of any other event (a
# test message, for example) is sent whatever webhook_events holds.
EVENTS = ("subscription", "kill_switch", "exit_ip", "apply")
TIMEOUT = 8                    # seconds; an alert must not hold up its caller for long


def _text(title: str, msg: str) -> str:
    return f"exitwarden: {title}\n{msg}"


def _header_value(text: str) -> str:
    """A header value for ntfy: as it is when it is printable ASCII, else encoded as RFC 2047."""
    text = " ".join(str(text).split())
    if text.isascii() and text.isprintable():
        return text
    return "=?UTF-8?B?" + base64.b64encode(text.encode("utf-8")).decode() + "?="


def build(settings: dict, title: str, msg: str, event: str) -> tuple:
    """(URL, headers, body) of the request that posts an alert in the format of the settings.
    Raises ValueError when the settings cannot make one."""
    url = str(settings.get("webhook_url") or "").strip()
    if not url:
        raise ValueError("No webhook URL is set")
    kind = settings.get("webhook_format") or "json"
    headers = {"Content-Type": "application/json"}
    if kind == "json":
        payload = {"title": title, "message": msg, "event": event}
    elif kind == "slack":
        payload = {"text": _text(title, msg)}
    elif kind == "discord":
        payload = {"content": _text(title, msg)[:2000]}
    elif kind == "telegram":
        chat = str(settings.get("webhook_chat_id") or "").strip()
        if not chat:
            raise ValueError("Telegram needs the chat the message goes to: set webhook_chat_id")
        parts = urllib.parse.urlsplit(url)
        if not parts.path.rstrip("/").endswith("/sendMessage"):
            url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/") + "/sendMessage",
                                           parts.query, ""))
        payload = {"chat_id": int(chat) if re.fullmatch(r"-?\d+", chat) else chat,
                   "text": _text(title, msg)[:4096]}
    elif kind == "ntfy":
        headers = {"Content-Type": "text/plain; charset=utf-8", "Title": _header_value(title),
                   "Tags": _header_value(event)}
        return url, headers, msg.encode("utf-8")
    elif kind == "feishu":
        payload = {"msg_type": "text", "content": {"text": _text(title, msg)}}
    elif kind == "dingtalk":
        payload = {"msgtype": "text", "text": {"content": _text(title, msg)}}
    elif kind == "bark":
        parts = urllib.parse.urlsplit(url)
        segments = [s for s in parts.path.split("/") if s]
        if not segments:
            raise ValueError("A Bark URL ends in the device key: https://api.day.app/<device key>")
        url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/".join([""] + segments[:-1] + ["push"]),
                                       "", ""))
        payload = {"device_key": urllib.parse.unquote(segments[-1]), "title": title, "body": msg,
                   "group": "exitwarden"}
    else:
        raise ValueError(f"Unknown webhook format: {kind}")
    return url, headers, json.dumps(payload).encode()


def _post(url: str, headers: dict, body: bytes, settings: dict) -> tuple:
    """POST `body` through a pinned connection; (HTTP status, start of the answer)."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("The webhook URL must start with http:// or https:// and name a host")
    ips = net.resolve_public(parts.hostname, settings)  # SSRF check: no private or local target
    port = parts.port or (443 if scheme == "https" else 80)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    cls = net.PinnedHTTPSConnection if scheme == "https" else net.PinnedHTTPConnection
    conn = cls(parts.hostname, ips, port=port, timeout=TIMEOUT)
    try:
        conn.request("POST", path, body=body,
                     headers={**headers, "User-Agent": net.USER_AGENT,
                              "Host": net.host_header(parts.hostname, port, scheme)})
        response = conn.getresponse()
        return response.status, response.read(65536).decode("utf-8", "replace")
    finally:
        conn.close()


def _answer(kind: str, status: int, text: str) -> tuple:
    """(whether the service took the alert, what it said). Feishu, DingTalk, Telegram and Bark
    answer an error in the JSON body, some of them with HTTP 200."""
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not 200 <= status < 300:
        return False, f"HTTP {status}" + (f": {text.strip()[:200]}" if text.strip() else "")
    if isinstance(data, dict):
        if kind == "telegram" and data.get("ok") is False:
            return False, str(data.get("description") or "Telegram refused the message")
        if kind == "feishu" and data.get("code", data.get("StatusCode", 0)) != 0:
            return False, str(data.get("msg") or data.get("StatusMessage") or "Feishu refused the message")
        if kind == "dingtalk" and data.get("errcode", 0) != 0:
            return False, str(data.get("errmsg") or "DingTalk refused the message")
        if kind == "bark" and data.get("code", 200) != 200:
            return False, str(data.get("message") or "Bark refused the message")
    return True, f"HTTP {status}"


def send(settings: dict, title: str, msg: str, *, event: str = "general") -> tuple:
    """Post one alert to the webhook, whatever webhook_events says. Returns (whether the service
    took it, what happened); nothing is raised."""
    kind = settings.get("webhook_format") or "json"
    try:
        url, headers, body = build(settings, title, msg, event)
        status, text = _post(url, headers, body, settings)
    except Exception as e:
        return False, str(e) or type(e).__name__
    return _answer(kind, status, text)


def notify(settings: dict, title: str, msg: str, *, event: str = "general") -> None:
    """Send an alert. It is always logged as a WARNING; when webhook_url is set and the event is
    one webhook_events chooses (or none of EVENTS), it is also posted there, best effort. `event`
    says what the alert is about: "subscription" for a subscription update that failed,
    "kill_switch" for the watchdog's report of an outage, "exit_ip" for a changed exit address,
    "apply" for an apply, "general" for anything else. The timeout is short and nothing is raised:
    a failed alert does not affect the caller."""
    _log.warning("Alert %s: %s", title, msg)
    settings = settings or {}
    if not str(settings.get("webhook_url") or "").strip():
        return
    chosen = settings.get("webhook_events")
    if event in EVENTS and event not in (chosen if isinstance(chosen, list) else EVENTS):
        _log.debug("The %s alert is not posted to the webhook: webhook_events leaves it out", event)
        return
    ok, detail = send(settings, title, msg, event=event)
    if not ok:
        _log.debug("Sending the webhook alert failed (ignored): %s", detail)
