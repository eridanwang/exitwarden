"""What can be observed about a deployment: conflicts with other software on the host, the exit
IP, and the self-test.
"""

from __future__ import annotations

import os
import stat
import urllib.request

from . import controller, host, killswitch, mihomo, net, paths
from .log import get_logger

_log = get_logger("health")


def dns_conflict_warning(settings: dict | None = None) -> str:
    """A warning when the TUN device hijacks DNS broadly (any:53) while a service that uses port
    53 runs on this host (systemd-resolved, dnsmasq or Pi-hole); '' otherwise.

    With tun_dns_hijack limited to the TUN interface, or empty, port 53 is not taken over and
    there is no warning."""
    hijack = (settings or {}).get("tun_dns_hijack", ["any:53"])
    if not isinstance(hijack, list):
        hijack = ["any:53"]
    if not any(str(h).strip().lower() == "any:53" for h in hijack):
        return ""                                  # :53 is not hijacked broadly: no conflict
    for svc, label in (("systemd-resolved", "systemd-resolved"),
                       ("dnsmasq", "dnsmasq"),
                       ("pihole-FTL", "Pi-hole")):
        if host.run(["systemctl", "is-active", svc]).stdout.strip() == "active":
            return (f"{label} is running on this host and uses port 53. The TUN setting "
                    "dns-hijack=any:53 takes over the DNS queries of this host and of the LAN, "
                    "which can keep that service from working (Pi-hole would stop blocking ads, "
                    "for example). To keep both, change the TUN DNS hijack setting to the TUN "
                    "interface only, or clear it.")
    return ""


def vpn_conflict_warning() -> str:
    """A warning when this host has a WireGuard or Tailscale tunnel interface; '' otherwise.
    Next to exitwarden's auto-route TUN device such a tunnel can compete for the default route or
    end in a black hole. Only wg* and tailscale* are matched: those are never mihomo's own TUN
    device, so exitwarden's interface cannot set off the warning."""
    r = host.run(["ip", "-o", "link"], timeout=5)
    if r.returncode != 0:
        return ""
    hits = set()
    for ln in r.stdout.splitlines():
        parts = ln.split(":", 2)              # a line looks like "3: wg0: <...>"
        if len(parts) < 2:
            continue
        name = parts[1].strip().split("@")[0]
        if name.startswith(("wg", "tailscale")):
            hits.add(name)
    if hits:
        return ("This host already has the tunnel interface(s) " + ", ".join(sorted(hits)) +
                ". The TUN device of exitwarden uses auto-route and takes over the default route, "
                "which can interfere with the existing VPN or black-hole traffic. If something "
                "goes wrong, switch off auto-redirect in the settings, or stop the other tunnel "
                "first.")
    return ""


def host_conflict_warnings(settings: dict | None = None) -> list:
    """The warnings about what may conflict with this host's existing setup (a DNS service on
    port 53, another VPN tunnel). apply_config logs them and /api/status returns them, so that a
    conflict found during an unattended apply by the timer also shows in the panel."""
    return [w for w in (dns_conflict_warning(settings), vpn_conflict_warning()) if w]


def current_ip(timeout: int = 8, retries: int = 3) -> str:
    """Look up the exit IP, the public address this host's traffic comes from. Right after mihomo
    has started its connections are not up yet, so the lookup is retried with a growing pause."""
    import time
    last = ""
    for i in range(max(1, retries)):
        try:
            req = urllib.request.Request("https://api.ipify.org",
                                         headers={"User-Agent": net.USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode().strip()
        except Exception as e:
            last = str(e)
            if i + 1 < retries:
                time.sleep(2 * (i + 1))
    _log.warning("Exit IP lookup failed after %s attempt(s): %s", retries, last)
    return f"(lookup failed: {last})"


def self_test(store, probe_ip: bool = True) -> dict:
    """The self-test: checks this deployment item by item (mihomo installed and runnable, the TUN
    device, whether the config passes mihomo's check, nodes, services, the controller, the exit
    IP, host conflicts, UDP leaks, the kill switch, geodata, state file permissions, the log) and
    returns the result in a structured form for the CLI and the panel.

    Neither the state nor the config is changed. The offline regression suite is the counterpart
    for development (parsing and rendering); this function examines whether the deployment on
    this host is installed, running and validly configured at this moment.
    Each probe catches its own errors, so one that fails does not take the others down.
    probe_ip=False skips the exit IP lookup, which is the slow one.
    Returns {ok, checks: [{key, label, status, detail}], summary: {ok, warn, fail, skip}}; status
    is one of ok, warn, fail and skip, and ok is True only when nothing failed."""
    from . import apply
    checks = []

    def add(key, label, status, detail=""):
        checks.append({"key": key, "label": label, "status": status, "detail": str(detail)})

    add("root", "Root privileges", "ok" if host.is_root() else "warn",
        "" if host.is_root() else "Not running as root, so some system checks may be inaccurate")

    installed = os.path.exists(paths.MIHOMO_BIN)
    add("binary_installed", "mihomo is installed", "ok" if installed else "fail",
        paths.MIHOMO_BIN if installed
        else f"{paths.MIHOMO_BIN} does not exist; run the deployment wizard again: exitwarden install")
    bin_ok = False
    if installed:
        try:
            bin_ok = mihomo.binary_ok(paths.MIHOMO_BIN)
        except Exception as e:                       # a failing probe must not end the self-test
            bin_ok = False
            add("binary_runnable", "mihomo binary runs", "fail", f"The probe raised an error: {e}")
        else:
            add("binary_runnable", "mihomo binary runs", "ok" if bin_ok else "fail",
                "" if bin_ok else "The binary fails to run `-v` (it may be damaged or built for "
                                  "another architecture). Consider setting a download mirror in "
                                  "the settings and installing it again.")
    else:
        add("binary_runnable", "mihomo binary runs", "skip", "Not installed")
    if bin_ok:
        version = mihomo.version_of(paths.MIHOMO_BIN)
        add("binary_version", "mihomo version", "ok" if version == mihomo.PINNED_VERSION else "warn",
            version if version == mihomo.PINNED_VERSION else
            f"{version or 'An unknown version'} is installed; exitwarden is tested with "
            f"{mihomo.PINNED_VERSION}, which `exitwarden update` installs")

    tun = os.path.exists(paths.TUN_DEVICE_NODE)
    add("tun", "TUN device", "ok" if tun else "warn",
        paths.TUN_DEVICE_NODE if tun else f"{paths.TUN_DEVICE_NODE} was not found (a container or "
                                          "a minimal kernel may not support transparent proxying)")

    if installed and bin_ok:
        skipped = []
        try:
            ok_cfg, _text, skipped, out = apply.validated_render(store)
        except Exception as e:
            ok_cfg, out = False, f"Rendering or checking raised an error: {e}"
        if ok_cfg and skipped:
            add("config", "Config passes mihomo's check", "warn",
                "mihomo -t passed" + apply.skipped_note(skipped))
        else:
            add("config", "Config passes mihomo's check", "ok" if ok_cfg else "fail",
                "mihomo -t passed" if ok_cfg else (out or "mihomo -t failed")[-400:])
    else:
        add("config", "Config passes mihomo's check", "skip", "Skipped: mihomo is not usable")

    n = len(store.data.get("nodes", []))
    add("nodes", "Configured nodes", "ok" if n else "warn",
        f"{n} node(s)" if n
        else "No nodes yet; add one in the panel or the wizard before anything can be proxied")
    act = store.active_node()
    add("active", "Selected exit", "ok" if act else "warn",
        (act or {}).get("name", "") if act else "No exit selected")

    mst = host.service_status("mihomo")
    running = mst.get("active") == "active"
    add("service_active", "mihomo service is running", "ok" if running else "fail",
        f"active={mst.get('active') or 'unknown'}")
    add("service_enabled", "mihomo starts at boot",
        "ok" if mst.get("enabled") == "enabled" else "warn",
        f"enabled={mst.get('enabled') or 'unknown'}")
    wst = host.service_status("exitwarden-web")
    add("web_service", "Panel service", "ok" if wst.get("active") == "active" else "warn",
        f"active={wst.get('active') or 'unknown'}, enabled={wst.get('enabled') or 'unknown'}")

    settings = store.data.get("settings", {})
    if running:
        try:
            reachable = controller.connections(settings) is not None
        except Exception:
            reachable = False
        add("clash_api", "mihomo controller is reachable", "ok" if reachable else "warn",
            "" if reachable else "Live switching, delay tests and traffic figures in the panel "
                                 "will not work; check external_controller and secret")
    else:
        add("clash_api", "mihomo controller is reachable", "skip", "mihomo is not running")

    try:
        warns = host_conflict_warnings(settings)
    except Exception:
        warns = []
    add("conflicts", "No host conflicts", "warn" if warns else "ok",
        " ".join(warns) if warns else "No DNS or VPN conflict found")

    if running and probe_ip:
        ip = current_ip(timeout=5, retries=1)
        good = bool(ip) and not ip.startswith("(")    # a failure reads "(lookup failed: ...)"
        add("egress", "Exit IP lookup", "ok" if good else "warn",
            ip if good else (ip or "The exit IP could not be determined"))
    else:
        add("egress", "Exit IP lookup", "skip",
            "mihomo is not running" if not running else "Skipped as requested")

    # UDP leak protection. When any exit cannot carry UDP (a chained http or socks5 exit, or
    # udp: false from disable_proxy_udp or the node's own setting), the config must hold the
    # NETWORK,udp fallback rule: without it UDP falls through to DIRECT and exposes the real public
    # IP (mihomo issues #2426 and #1573). The udp field of the selected exit alone does not tell,
    # since an http exit has no such field, so the check tests this invariant on the config on
    # disk, which is what mihomo runs, and not on a fresh render of the state.
    if running:
        from . import proxies, yaml_lite
        _uerr = ""
        try:
            with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
                _ucfg = yaml_lite.load(f.read())
            if not isinstance(_ucfg, dict):
                raise ValueError("it holds no mapping")
        except (OSError, ValueError) as e:            # yaml_lite.YamlError is a ValueError
            _ucfg = {}
            _uerr = str(e)
        _incapable = [p.get("name", "?") for p in _ucfg.get("proxies") or []
                      if isinstance(p, dict) and proxies.proxy_udp_incapable(p)]
        _netudp = [r for r in _ucfg.get("rules") or []
                   if isinstance(r, str) and r.startswith("NETWORK,udp,")]
        if not _ucfg:
            add("udp_guard", "UDP leak protection", "warn",
                f"The config on disk {paths.MIHOMO_CONFIG} could not be read, so this could not be "
                f"checked: {_uerr}")
        elif not _incapable:
            add("udp_guard", "UDP leak protection", "ok",
                "Every exit carries UDP, so UDP goes through the proxy and the real IP is not "
                "exposed")
        elif _netudp:
            _t = _netudp[0].split(",", 2)[2]
            add("udp_guard", "UDP leak protection", "ok",
                (f"{len(_incapable)} exit(s) cannot carry UDP; the NETWORK,udp rule sends UDP to "
                 f"{_t}, so it does not go direct and expose the real IP"))
        else:
            add("udp_guard", "UDP leak protection", "warn",
                "Some exits cannot carry UDP and the NETWORK,udp fallback rule is missing: UDP may "
                "go direct and expose the real IP (apply the config to generate the rule)")
    else:
        add("udp_guard", "UDP leak protection", "skip", "mihomo is not running")

    # Kill switch: the selector position, the watchdog that steers it, and the firewall layer.
    try:
        ks = killswitch.status(settings)
    except Exception as e:
        ks = {"enabled": True, "gate": "unknown", "watchdog": f"error: {e}"}
    if not ks["enabled"]:
        add("kill_switch", "Kill switch", "skip", "Off")
    else:
        parts = [f"Gate {ks['gate']}", f"watchdog {ks['watchdog']}"]
        if "firewall" in ks:
            parts.append(f"firewall {ks['firewall']}")
        healthy = (ks["gate"] == "open" and ks["watchdog"] == "active"
                   and ks.get("firewall", "active") == "active")
        add("kill_switch", "Kill switch", "ok" if healthy else "warn",
            ", ".join(parts) + ("" if ks["gate"] != "blocked"
                                else " — the exit node does not answer, non-LAN traffic is blocked"))

    # Geodata is needed only when GEOIP or GEOSITE rules are in use. mihomo downloads it by itself
    # while it runs (through the proxy), so it can be missing before the first deployment.
    try:
        uses_geo = ("GEOIP," in store.render_config() or "GEOSITE," in store.render_config())
        geo_files = [f for f in ("geoip.metadb", "geosite.dat", "GeoIP.dat", "GeoSite.dat", "country.mmdb")
                     if os.path.exists(os.path.join(paths.MIHOMO_DIR, f))]
        if not uses_geo:
            add("geodata", "Geodata", "skip",
                "No GEOIP or GEOSITE rule is in use, so no geodata is needed")
        elif geo_files:
            add("geodata", "Geodata", "ok", "Present: " + ", ".join(geo_files))
        elif running:
            add("geodata", "Geodata", "ok",
                "mihomo is running and downloads the geodata by itself (through the proxy)")
        else:
            add("geodata", "Geodata", "warn",
                "GEOIP or GEOSITE rules are in use, but the geodata has not been downloaded and "
                "mihomo is not running. On a first deployment, leave such rules out and add them "
                "once the proxy works.")
    except Exception as e:
        add("geodata", "Geodata", "skip", str(e))

    from .store import STATE_FILE
    try:
        if os.path.exists(STATE_FILE):
            mode = stat.S_IMODE(os.stat(STATE_FILE).st_mode)
            tight = (mode & 0o077) == 0               # no permission at all for group and others
            add("state_perm", "State file permissions", "ok" if tight else "warn",
                f"{STATE_FILE} {oct(mode)}"
                + ("" if tight else "; it holds node passwords and the controller secret in plain "
                                    "text, chmod 600 is recommended"))
        else:
            add("state_perm", "State file permissions", "skip", "The state file does not exist yet")
    except OSError as e:
        add("state_perm", "State file permissions", "skip", str(e))

    # The log file: whether it is in place and whether it holds ERROR lines (every unexpected
    # error is logged there, so that it can be traced).
    try:
        from .log import current_log_file, read_logs
        log_path = current_log_file()
        if log_path and os.path.exists(log_path):
            errs = [ln for ln in read_logs(500, "ERROR") if "Cannot read the log file" not in ln]
            add("logs", "Log file", "warn" if errs else "ok",
                f"{log_path} holds {len(errs)} ERROR line(s) (at most 500 are counted)" if errs
                else f"{log_path} holds no ERROR lines")
        else:
            add("logs", "Log file", "warn",
                "The log file is not in place; when not running as root it may not be writable")
    except OSError as e:
        add("logs", "Log file", "skip", str(e))

    summary = {"ok": 0, "warn": 0, "fail": 0, "skip": 0}
    for c in checks:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    return {"ok": summary["fail"] == 0, "checks": checks, "summary": summary}
