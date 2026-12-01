"""The panel's API for the settings: the routing rules, the settings, and access to the panel.

Each function serves one endpoint of webui.ROUTES. It takes the request handler and answers
through its helpers (json, error, body, store, locked).
"""

from __future__ import annotations

import ipaddress
import os
import urllib.parse

from . import config_gen, deploy, net, paths, rules, values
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


_DNS_URL_SCHEMES = ("https://", "tls://", "quic://", "h3://", "udp://", "tcp://",
                    "dhcp://", "system://", "rcode://")


def _valid_dns(entry) -> bool:
    """Whether a DNS server entry has a usable form: an IP, IP:port, [IPv6] or [IPv6]:port, a DNS
    URL (DoH, DoT, DoQ and the like), `system` or `dhcp`. A mistyped entry is refused before it
    is saved: rendered into config.yaml it would make every later apply fail."""
    e = str(entry).strip()
    if not e:
        return False
    low = e.lower()
    if low in ("system", "dhcp") or low.startswith(_DNS_URL_SCHEMES):
        return True
    # mihomo accepts an IP with a #interface or #policy suffix (223.5.5.5#en0); it is cut off here.
    e = e.split("#", 1)[0].strip()
    if not e:
        return False
    try:
        if e.startswith("[") and "]" in e:           # [IPv6] or [IPv6]:port
            ipaddress.ip_address(e[1:e.index("]")])
            return True
        if e.count(":") == 1:                          # IPv4:port
            e = e.rsplit(":", 1)[0]
        ipaddress.ip_address(e)                        # a bare IPv4 or IPv6 address
        return True
    except ValueError:
        return False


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
    """PUT /api/settings: the settings, and the hours between subscription updates."""
    store = req.store()
    body = req.body()
    # Checking that the mirror host has a public address takes a DNS lookup (getaddrinfo can
    # block), so it is done before the locks are taken: slow I/O under the locks would freeze the
    # panel's other writes.
    _bs = body.get("settings")
    _mir = str((_bs.get("github_mirror") if isinstance(_bs, dict) else "") or "").strip()
    # The panel sends every setting on each save; the mirror is checked only when it is
    # being changed, so a mirror host that does not resolve at the moment cannot block
    # saving unrelated settings.
    if _mir and _mir != str(store.data["settings"].get("github_mirror") or "").strip():
        if not _mir.lower().startswith("https://"):
            return req.error("The download mirror must start with https://")
        try:
            net.resolve_public(urllib.parse.urlparse(_mir).hostname or "")
        except Exception as e:
            return req.error(f"The download mirror must resolve to a public address ({e})")
    timer_hours = None
    with req.locked():
        store = req.store()
        # Only the known user-facing settings are accepted. Internal fields such as the
        # controller secret cannot be overwritten or injected through this endpoint.
        allowed = set(config_gen.DEFAULT_SETTINGS)
        allowed.discard("secret")
        settings = {k: v for k, v in dict(body.get("settings", {})).items()
                    if k in allowed}
        # external_controller must be a loopback address: requests to it carry the
        # controller secret, so any other address would mean SSRF and a leaked secret.
        ec = settings.get("external_controller")
        if ec is not None:
            if not str(ec).strip():
                # An emptied field keeps the stored value. Checked as an address it would
                # be refused, and no other setting on the form could be saved either.
                settings.pop("external_controller", None)
            else:
                host = urllib.parse.urlparse(
                    ec if ec.startswith("http") else "http://" + ec).hostname or ""
                if host not in ("127.0.0.1", "::1", "localhost"):
                    return req.error("The controller address must be a loopback address "
                                     "(127.0.0.1)")
        # The download mirror was checked before the locks were taken (top of this function).
        # DNS servers are checked entry by entry, because being a list is not enough: a bad
        # entry (a mistyped word in place of an address) would be rendered into config.yaml
        # as it is, fail mihomo -t and, once saved, block every apply, the timer's included.
        for _dk in ("dns_nameservers", "dns_china"):
            if _dk in settings and isinstance(settings[_dk], list):
                bad = [x for x in settings[_dk] if not _valid_dns(x)]
                if bad:
                    return req.error(f"Not a valid DNS server: {bad[0]} "
                                     "(use an IP, IP:port, or an https, tls or udp URL)")
        # The fake-ip range must be a valid CIDR: an empty or bad value would fail mihomo -t
        # and, once saved, block every apply.
        if "fake_ip_range" in settings:
            fr = str(settings["fake_ip_range"]).strip()
            try:
                ipaddress.ip_network(fr, strict=False)
            except ValueError:
                return req.error("The fake-ip range must be a CIDR such as 198.18.0.1/16")
            settings["fake_ip_range"] = fr
        # settings that take one of a few values
        if settings.get("tun_stack") not in (None, "system", "gvisor", "mixed"):
            return req.error("The TUN stack must be system, gvisor or mixed")
        if settings.get("log_level") not in (None, "silent", "error", "warning", "info", "debug"):
            return req.error("The log level must be silent, error, warning, info or debug")
        # Types: a wrong value must not break rendering. presets and the DNS lists have to be
        # lists; a value of another type is dropped, which keeps the stored one.
        if "presets" in settings and not isinstance(settings["presets"], list):
            settings.pop("presets")
        for _dk in ("dns_nameservers", "dns_china", "tun_dns_hijack"):
            if _dk in settings and not isinstance(settings[_dk], list):
                settings.pop(_dk)
        if "tun_auto_redirect" in settings:
            settings["tun_auto_redirect"] = bool(settings["tun_auto_redirect"])
        # Boolean settings are converted explicitly. In Python a non-empty string is true,
        # and "false", "0" or "no" would otherwise switch on gateway mode and IP forwarding.
        for _bk in ("gateway_mode", "allow_lan", "ipv6", "kill_switch", "kill_switch_firewall",
                    "cloudflared_coexist", "tcp_concurrent", "mux_enabled", "disable_proxy_udp",
                    "dns_respect_rules"):
            if _bk in settings:
                _v = settings[_bk]
                settings[_bk] = (str(_v).strip().lower() not in ("", "0", "false", "no", "off")
                                 if isinstance(_v, str) else bool(_v))
        if "kill_switch_interval" in settings:
            settings["kill_switch_interval"] = max(
                5, min(3600, values.safe_int(settings["kill_switch_interval"], 30)))
        store.set_settings(settings)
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
