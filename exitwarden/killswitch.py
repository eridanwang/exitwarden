"""The firewall layer and the kill switch's state outside the mihomo config: the nftables table that
keeps traffic from leaving outside the proxy and its boot-time unit, the watchdog's unit, the
pause, the history of the gate and the exit IP the watchdog saw, and their status. The watchdog's
loop is in guard.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import sys
import time

from . import host, paths

# The kill switch has two parts outside the mihomo config (see config_gen for the part inside it):
#   * the watchdog service, which checks the exit node and steers the KILL-SWITCH selector;
#   * a part of the firewall table, which keeps traffic from leaving directly while mihomo is not
#     running.
# The firewall table, `inet exitwarden`, holds every rule that keeps traffic from leaving outside
# the proxy. It is loaded while at least one of its parts is wanted (see firewall_parts).

NFT_TABLE = "exitwarden"
HISTORY_SIZE = 100                        # gate changes kept in the history

# Destinations that are never proxied: loopback, private, link-local, CGNAT and multicast ranges.
LOCAL_V4 = ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
LOCAL_V6 = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]


def _state_file(name: str) -> str:
    from .store import STATE_DIR
    return os.path.join(STATE_DIR, name)


def rules_file() -> str:
    """The firewall rules as the settings want them; the boot-time unit loads this file."""
    return _state_file("firewall.nft")


def paused_rules_file() -> str:
    """The firewall rules loaded while the kill switch is paused; never loaded at boot."""
    return _state_file("firewall-paused.nft")


def firewall_parts(settings: dict) -> list:
    """The parts of the firewall table that the settings want:
      * kill_switch: sent and forwarded packets to non-local addresses leave only through the TUN
        device, as mihomo's marked traffic, or as replies;
      * ipv6_guard: while IPv6 is not proxied, sent and forwarded IPv6 packets to non-local
        addresses are rejected;
      * gateway_guard: in gateway mode, forwarded packets to non-local addresses leave only
        through the TUN device, also while mihomo is stopped and with the kill switch off.
    A part whose switch is missing from `settings` is not wanted, so that a partial settings
    object such as {"kill_switch": False} wants none."""
    parts = []
    if settings.get("kill_switch") and settings.get("kill_switch_firewall", True):
        parts.append("kill_switch")
    if settings.get("ipv6_guard") and not settings.get("ipv6"):
        parts.append("ipv6_guard")
    if settings.get("gateway_mode"):
        parts.append("gateway_guard")
    return parts


def firewall_wanted(settings: dict) -> bool:
    return bool(firewall_parts(settings))


def _local_sets(settings: dict) -> tuple:
    """The local destinations of each family, with the ranges that bypass the proxy, merged so
    that no two elements of an nftables set overlap."""
    from . import config_gen
    nets = [ipaddress.ip_network(c) for c in LOCAL_V4 + LOCAL_V6 + config_gen.excluded_ranges(settings)]
    return tuple(", ".join(str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == v))
                 for v in (4, 6))


def ruleset(settings: dict | None = None, paused_until: float | None = None) -> str:
    """nftables rules of the firewall layer. Local destinations are accepted first: the local
    network, loopback and multicast, and the ranges that bypass the proxy. Then each part that
    the settings want (see firewall_parts) decides about the rest.
    The kill switch part lets NTP through when the settings allow it: a Raspberry Pi has no
    battery-backed clock, and with a clock that is far off the TLS handshake to the node fails and
    the clock could never be corrected. With Cloudflare Tunnel coexistence on, the tunnel's port
    on the edge ranges is let through as well: those ranges are direct for every program while
    mihomo runs, and a tunnel that is the way into this host should not go down with mihomo.
    With `paused_until`, an epoch time, the kill switch part lets everything pass until then; the
    kernel's clock ends the pause, also when no process of exitwarden runs.
    ICMP redirects from this host are dropped: with gateway mode on they would tell a LAN device
    to send around this host what the rules here have just refused to forward.
    The first two lines make loading the file repeatable."""
    from . import config_gen, rules
    s = settings or {}
    parts = firewall_parts(s)
    mark = f"meta mark {config_gen.GUARD_MARK:#010x} accept"
    tun = f'oifname "{config_gen.TUN_DEVICE}" accept'
    reject = "reject with icmpx type admin-prohibited"
    local4, local6 = _local_sets(s)
    chains = [("local", ['oifname "lo" accept', f"ip daddr {{ {local4} }} accept",
                         f"ip6 daddr {{ {local6} }} accept"])]
    edge = bool(s.get("cloudflared_coexist"))
    if edge:
        lines = []
        for family, ranges in (("ip", rules.EDGE_DIRECT_CIDRS),
                               ("ip6", rules.EDGE_DIRECT_CIDRS6 if s.get("ipv6") else [])):
            if ranges:
                lines += [f"{family} daddr {{ {', '.join(ranges)} }} {proto} dport {rules.EDGE_PORT} accept"
                          for proto in ("tcp", "udp")]
        chains.append(("edge", lines))
    if "kill_switch" in parts:
        lines = [f"meta time < {int(paused_until)} return"] if paused_until else []
        lines += [tun, mark, "ct direction reply accept"]
        if s.get("kill_switch_allow_ntp", True):
            lines.append("udp dport 123 accept")
        chains.append(("kill_switch", lines + (["jump edge"] if edge else []) + [reject]))
    if "ipv6_guard" in parts:
        chains.append(("ipv6_guard", ["meta nfproto ipv4 return", mark, "ct direction reply accept",
                                      reject]))
    if "gateway_guard" in parts:
        chains.append(("gateway_guard", [tun, "ct direction reply accept"]
                       + (["jump edge"] if edge else []) + [reject]))
    jumps = {"output": ["kill_switch", "ipv6_guard"],
             "forward": ["kill_switch", "gateway_guard", "ipv6_guard"]}
    chains.append(("output", ["type filter hook output priority 0; policy accept;",
                              "icmp type redirect drop", "icmpv6 type nd-redirect drop", "jump local"]
                   + [f"jump {part}" for part in jumps["output"] if part in parts]))
    chains.append(("forward", ["type filter hook forward priority 0; policy accept;", "jump local"]
                   + [f"jump {part}" for part in jumps["forward"] if part in parts]))
    body = "".join(f"    chain {name} {{\n" + "".join(f"        {line}\n" for line in lines) + "    }\n"
                   for name, lines in chains)
    return (f"#!/usr/sbin/nft -f\n"
            f"# Generated by exitwarden (firewall layer). Change it through the exitwarden settings, "
            f"not by hand.\n"
            f"table inet {NFT_TABLE}\n"
            f"delete table inet {NFT_TABLE}\n"
            f"table inet {NFT_TABLE} {{\n{body}}}\n")


def load_firewall(settings: dict | None = None, log=print) -> bool:
    """Load the firewall table at once and have it loaded at every boot before the network is up.
    While the kill switch is paused, the table loaded here lets traffic past its kill switch part
    until the pause ends; the one that the boot-time unit loads never does."""
    nft = shutil.which("nft")
    if not nft:
        log("Firewall: the nft command is not installed, so the firewall does not keep traffic "
            "from leaving outside the proxy (install nftables, then apply again)")
        return False
    settings = settings or {}
    rules = rules_file()
    os.makedirs(os.path.dirname(rules), mode=0o700, exist_ok=True)
    host.write_if_changed(rules, ruleset(settings))
    until = paused_until() if "kill_switch" in firewall_parts(settings) else None
    load = rules
    if until:
        load = paused_rules_file()
        host.write_text(load, ruleset(settings, paused_until=until))
    elif os.path.exists(paused_rules_file()):
        os.remove(paused_rules_file())
    r = host.run([nft, "-f", load])
    if r.returncode != 0:
        log(f"Firewall: loading the rules failed: {(r.stderr or r.stdout).strip()}")
        return False
    # Not stopped at shutdown (no Conflicts=shutdown.target): the table stays until the kernel halts.
    unit = f"""[Unit]
Description=exitwarden firewall (no traffic to the internet outside the proxy)
DefaultDependencies=no
After=local-fs.target nftables.service
Wants=network-pre.target
Before=network-pre.target mihomo.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft} -f {rules}
ExecStop={nft} delete table inet {NFT_TABLE}
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_NETLINK

[Install]
WantedBy=sysinit.target
"""
    if host.write_if_changed(paths.FIREWALL_SERVICE, unit):
        host.run(["systemctl", "daemon-reload"])
    host.service_action("exitwarden-firewall", "enable", log)
    host.service_action("exitwarden-firewall", "start", log)
    _remove_killswitch_unit(log)
    return True


def table_loaded() -> bool:
    """Whether the firewall table is in the kernel's ruleset now."""
    nft = shutil.which("nft")
    return bool(nft) and host.run([nft, "list", "table", "inet", NFT_TABLE]).returncode == 0


def ensure_firewall(settings: dict, log=print) -> bool:
    """Load the firewall table again when it is wanted, its unit is installed, and the table is
    gone: `systemctl restart nftables` and other tools that flush the whole ruleset remove it.
    Returns whether it had to be loaded. Runs one nft command when the table is there."""
    if not (os.path.exists(paths.FIREWALL_SERVICE) and firewall_wanted(settings)):
        return False
    if not shutil.which("nft") or table_loaded():
        return False
    log("Firewall: the table was gone (flushed by another program); loading it again")
    load_firewall(settings, log)
    return True


def _remove_killswitch_unit(log) -> None:
    """Take away the firewall's unit and rules files as exitwarden 0.4.0 and earlier named them
    (exitwarden-killswitch.service, killswitch.nft, killswitch-paused.nft): left in place, that
    unit would load its own rules at boot next to exitwarden-firewall, and after an uninstall
    without it. The unit is disabled and removed without being stopped: its ExecStop deletes the
    table `inet exitwarden`, the one that exitwarden-firewall loads."""
    for name in ("killswitch.nft", "killswitch-paused.nft"):
        if os.path.exists(_state_file(name)):
            os.remove(_state_file(name))
    if not os.path.exists(paths.KILLSWITCH_SERVICE):
        return
    host.service_action("exitwarden-killswitch", "disable", log)
    os.remove(paths.KILLSWITCH_SERVICE)
    host.run(["systemctl", "daemon-reload"])
    log("Firewall: removed exitwarden-killswitch.service; exitwarden-firewall.service loads the table now")


def remove_firewall(log=print) -> None:
    """Remove the firewall table, its rules files and the unit that loads it. Does nothing, and
    runs no command, when the firewall layer was never set up."""
    files = [f for f in (rules_file(), paused_rules_file()) if os.path.exists(f)]
    if not (os.path.exists(paths.FIREWALL_SERVICE) or os.path.exists(paths.KILLSWITCH_SERVICE) or files):
        return
    _remove_killswitch_unit(log)
    if os.path.exists(paths.FIREWALL_SERVICE):
        host.service_action("exitwarden-firewall", "disable", log)
        host.service_action("exitwarden-firewall", "stop", log)
        os.remove(paths.FIREWALL_SERVICE)
        host.run(["systemctl", "daemon-reload"])
    nft = shutil.which("nft")
    if nft:
        host.run([nft, "delete", "table", "inet", NFT_TABLE])
    for f in files:
        os.remove(f)


def sync(settings: dict, log=print, load_firewall_now: bool = True) -> None:
    """Bring the watchdog service and the firewall layer in line with the settings. Repeatable;
    with nothing wanted and nothing set up it runs no command.
    The firewall rules accept mihomo's own traffic by its mark, which mihomo carries only once it
    runs the config rendered for these settings. A caller that has not restarted mihomo with
    that config passes load_firewall_now=False; rules loaded earlier stay loaded either way."""
    if settings.get("kill_switch"):
        py = sys.executable or "/usr/bin/python3"
        pkg = host.package_dir()
        unit = f"""[Unit]
Description=exitwarden exit-node watchdog (kill switch)
After=mihomo.service
PartOf=mihomo.service

[Service]
Type=simple
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden guard
Restart=always
RestartSec=5
RestartPreventExitStatus={host.EXIT_NEWER_STATE}
{host.SERVICE_HARDENING}
[Install]
WantedBy=mihomo.service
"""
        # The unit is wanted by mihomo's, so every start of mihomo starts the watchdog, and
        # PartOf stops and restarts it together with mihomo. A restart from here is needed only
        # for a changed unit; one on every apply would make the watchdog forget the failed checks
        # it has counted and the outage it is going to report.
        changed = host.write_if_changed(paths.GUARD_SERVICE, unit)
        if changed:
            host.run(["systemctl", "daemon-reload"])
        host.service_action("exitwarden-guard", "enable", log)
        host.service_action("exitwarden-guard", "restart" if changed else "start", log)
    elif os.path.exists(paths.GUARD_SERVICE):
        host.service_action("exitwarden-guard", "disable", log)
        host.service_action("exitwarden-guard", "stop", log)
        os.remove(paths.GUARD_SERVICE)
        host.run(["systemctl", "daemon-reload"])
    if not firewall_wanted(settings):
        remove_firewall(log)
    elif load_firewall_now:
        load_firewall(settings, log)
    else:
        log("Firewall: the rules are loaded by the next apply after mihomo has been restarted "
            "with this config")


def status(settings: dict) -> dict:
    """What the panel, `exitwarden status` and the self-test report about the kill switch."""
    if not settings.get("kill_switch"):
        return {"enabled": False}
    from . import guard
    info = {"enabled": True,
            "gate": {guard.OPEN: "open", guard.BLOCKED: "blocked"}.get(guard.gate(settings), "unknown"),
            "watchdog": host.service_status("exitwarden-guard")["active"] or "unknown"}
    if "kill_switch" in firewall_parts(settings):
        state = host.run(["systemctl", "is-active", "exitwarden-firewall"]).stdout.strip() or "unknown"
        # A flush of the whole ruleset removes the table and leaves the oneshot unit active.
        info["firewall"] = "table missing" if state == "active" and not table_loaded() else state
    until = paused_until()
    if until:
        info["paused_until"] = until
    seen = exit_ip_record()
    if seen.get("ip"):
        info["exit_ip"] = seen
    return info


# ---------------------------------------------------------------- state kept between processes
def _read_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
    except (OSError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def _write_json(path: str, value) -> None:
    """Write `value` to `path` atomically, readable by its owner only."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f)
    os.replace(tmp, path)


def pause_file() -> str:
    return _state_file("killswitch-pause.json")


def pause_record() -> dict:
    """The pause as it was set: {"since", "until", "minutes"}, also after it has ended; {} when
    there is none."""
    return _read_json(pause_file(), {})


def paused_until(now: float | None = None):
    """The epoch time at which the pause ends, or None when the kill switch is not paused."""
    try:
        until = float(pause_record().get("until"))
    except (TypeError, ValueError):
        return None
    return until if until > (time.time() if now is None else now) else None


def set_pause(minutes: int, now: float | None = None) -> float:
    """Record a pause of `minutes` that starts at `now` (the current time by default); returns
    the time it ends."""
    now = time.time() if now is None else now
    until = now + 60 * minutes
    _write_json(pause_file(), {"since": now, "until": until, "minutes": minutes})
    return until


def clear_pause() -> None:
    try:
        os.remove(pause_file())
    except OSError:
        pass


def history_file() -> str:
    return _state_file("killswitch-history.json")


def history() -> list:
    """The gate's changes, oldest first: {"time", "from", "to", "reason"}, where from and to are
    open, blocked, paused or unknown."""
    return [e for e in _read_json(history_file(), []) if isinstance(e, dict)]


def record_gate(old: str, new: str, reason: str, now: float | None = None) -> None:
    """Add a change of the gate to the history, which keeps the last HISTORY_SIZE of them."""
    entries = history() + [{"time": round(time.time() if now is None else now), "from": old,
                            "to": new, "reason": reason}]
    try:
        _write_json(history_file(), entries[-HISTORY_SIZE:])
    except OSError:
        pass


def exit_ip_file() -> str:
    return _state_file("exit-ip.json")


def exit_ip_record() -> dict:
    """The exit IP the watchdog saw last: {"ip", "checked", "since"}; {} before the first lookup."""
    return _read_json(exit_ip_file(), {})


def save_exit_ip(ip: str, now: float | None = None) -> str:
    """Record `ip` as the exit IP seen at `now` (the current time by default); returns the one
    recorded before ("" for none)."""
    now = time.time() if now is None else now
    before = exit_ip_record()
    previous = str(before.get("ip") or "")
    since = before.get("since") if previous == ip else now
    try:
        _write_json(exit_ip_file(), {"ip": ip, "checked": now, "since": since})
    except OSError:
        pass
    return previous
