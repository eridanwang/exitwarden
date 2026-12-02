"""What can be observed about a deployment: conflicts with other software on the host, the exit
IP over TCP and over UDP, the self-test and the leak self-test.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import struct
import time
import urllib.parse

from . import config_gen, controller, host, killswitch, mihomo, net, paths, rules, values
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


def cloudflared_warning(settings: dict | None = None) -> str:
    """A warning when cloudflared runs on this host (as a service or a process) while Cloudflare
    Tunnel coexistence is off; '' otherwise."""
    if (settings or {}).get("cloudflared_coexist"):
        return ""
    if (host.run(["systemctl", "is-active", "cloudflared"]).stdout.strip() != "active"
            and host.run(["pgrep", "-x", "cloudflared"], timeout=5).returncode != 0):
        return ""
    return ("cloudflared is running on this host, but Cloudflare Tunnel coexistence is off. The "
            "tunnel's connections to the Cloudflare edge then go through the proxy, where they are "
            "unreliable, and the kill switch cuts them while it blocks. Switch on Cloudflare Tunnel "
            "coexistence in the settings to keep the tunnel working next to the TUN device.")


def host_conflict_warnings(settings: dict | None = None) -> list:
    """The warnings about what may conflict with this host's existing setup (a DNS service on
    port 53, another VPN tunnel, cloudflared without coexistence). apply_config logs them and
    /api/status returns them, so that a conflict found during an unattended apply by the timer
    also shows in the panel."""
    return [w for w in (dns_conflict_warning(settings), vpn_conflict_warning(),
                        cloudflared_warning(settings)) if w]


def _fetch_through_proxy(url: str, port: int, timeout: float) -> str:
    """The body of `url`, fetched through mihomo's mixed proxy port on loopback: an https URL with
    CONNECT, an http one with the URL in the request line. The name is never resolved here, and
    no proxy from the environment is used."""
    parts = urllib.parse.urlsplit(url)
    scheme, name = parts.scheme.lower(), parts.hostname or ""
    target_port = parts.port or (443 if scheme == "https" else 80)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if scheme == "https":
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout,
                                           context=ssl.create_default_context())
        conn.set_tunnel(name, target_port)
        target = path
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        target = url
    try:
        conn.request("GET", target, headers={"Host": net.host_header(name, target_port, scheme),
                                             "User-Agent": net.USER_AGENT})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError(f"the exit IP service answered with HTTP {response.status}")
        return response.read(4096).decode("utf-8", "replace")
    finally:
        conn.close()


def exit_ip(settings: dict, timeout: float = 10) -> tuple[str, str]:
    """The exit IP, looked up at `exit_ip_url` through mihomo's mixed proxy port. The request
    follows mihomo's rules like any other, and never leaves this host directly: while mihomo is
    not running the port is closed. The service may answer with the address as plain text or as a
    JSON object with an "ip" field. Returns (address, "") or ("", why the lookup failed)."""
    url = config_gen.exit_ip_url(settings)
    port = values.safe_int(settings.get("mixed_port"), 7890)
    try:
        body = _fetch_through_proxy(url, port, timeout).strip()
    except Exception as e:
        return "", f"{url} could not be reached through the proxy ({e or type(e).__name__})"
    try:
        found = json.loads(body).get("ip", "") if body.startswith("{") else body
        return str(ipaddress.ip_address(str(found).strip())), ""
    except (ValueError, AttributeError):
        return "", f"{url} did not answer with an address"


def address_in(address: str, network) -> bool:
    """Whether `address` lies in `network` (an ip_network)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == network.version and ip in network


def current_ip(timeout: int = 8, retries: int = 3, settings: dict | None = None) -> str:
    """Look up the exit IP, the public address this host's traffic comes from, through the proxy
    (see exit_ip). Right after mihomo has started its connections are not up yet, so the lookup
    is retried with a growing pause."""
    if settings is None:
        from .store import Store
        settings = Store().data["settings"]
    last = ""
    for i in range(max(1, retries)):
        found, last = exit_ip(settings, timeout)
        if found:
            return found
        if i + 1 < retries:
            time.sleep(2 * (i + 1))
    _log.warning("Exit IP lookup failed after %s attempt(s): %s", retries, last)
    return f"(lookup failed: {last})"


_STUN_COOKIE = 0x2112A442


def _stun_address(reply: bytes, transaction: bytes) -> str:
    """The mapped address in a STUN binding response (RFC 5389) to `transaction`, or ""."""
    if len(reply) < 20:
        return ""
    kind, length, cookie = struct.unpack("!HHI", reply[:8])
    if kind != 0x0101 or cookie != _STUN_COOKIE or reply[8:20] != transaction:
        return ""
    at, end, plain = 20, min(len(reply), 20 + length), ""
    while at + 4 <= end:
        attribute, size = struct.unpack("!HH", reply[at:at + 4])
        value = reply[at + 4:at + 4 + size]
        if attribute in (0x0001, 0x0020) and len(value) >= 8:
            # MAPPED-ADDRESS carries the address as it is; XOR-MAPPED-ADDRESS xors it with the
            # magic cookie (and, for IPv6, the transaction id).
            family, raw = (socket.AF_INET, value[4:8]) if value[1] == 1 else (socket.AF_INET6, value[4:20])
            if attribute == 0x0020:
                mask = struct.pack("!I", _STUN_COOKIE) + transaction
                raw = bytes(b ^ m for b, m in zip(raw, mask))
            if len(raw) in (4, 16):
                address = socket.inet_ntop(family, raw)
                if attribute == 0x0020:
                    return address
                plain = plain or address
        at += 4 + size + (-size % 4)
    return plain


def stun_exit_ip(server: str, timeout: float = 2.0, attempts: int = 3) -> tuple[str, str]:
    """The address a STUN server (host:port) sees this host's UDP come from, asked with a binding
    request from an ordinary socket, so that it takes the way the UDP of any program takes.
    Returns (address, "") or ("", why there is none)."""
    try:
        parts = urllib.parse.urlsplit("//" + server)
        name, port = parts.hostname or "", parts.port or 3478
        family, _, _, _, address = socket.getaddrinfo(name, port, 0, socket.SOCK_DGRAM)[0]
    except (OSError, ValueError) as e:
        return "", f"the STUN server {server} cannot be resolved ({e})"
    transaction = os.urandom(12)
    request = struct.pack("!HHI", 0x0001, 0, _STUN_COOKIE) + transaction
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            for _ in range(attempts):
                s.sendto(request, address)
                try:
                    while True:
                        found = _stun_address(s.recvfrom(2048)[0], transaction)
                        if found:
                            return found, ""
                except socket.timeout:
                    continue
    except OSError as e:
        return "", f"UDP to the STUN server {server} failed ({e})"
    return "", f"no answer from the STUN server {server}"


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
        " ".join(warns) if warns else "No DNS, VPN or Cloudflare Tunnel conflict found")

    if running and probe_ip:
        ip = current_ip(timeout=5, retries=1, settings=settings)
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
        if "paused_until" in ks:
            parts.append(time.strftime("paused until %H:%M", time.localtime(ks["paused_until"])))
        healthy = (ks["gate"] == "open" and ks["watchdog"] == "active"
                   and ks.get("firewall", "active") == "active" and "paused_until" not in ks)
        add("kill_switch", "Kill switch", "ok" if healthy else "warn",
            ", ".join(parts) + ("" if ks["gate"] != "blocked"
                                else " — the exit node does not answer, non-LAN traffic is blocked"))

    # Geodata is needed only when GEOIP or GEOSITE rules are in use. mihomo downloads it by itself
    # while it runs (through the proxy), so it can be missing before the first deployment.
    try:
        rendered = store.render_config()
        uses_geo = "GEOIP," in rendered or "GEOSITE," in rendered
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


# ---------------------------------------------------------------- the leak self-test
# Public addresses whose route is looked up; no packet is sent to them.
PUBLIC_V4, PUBLIC_V6 = "1.1.1.1", "2606:4700:4700::1111"
_PART_NAMES = {"kill_switch": "kill switch", "ipv6_guard": "IPv6 guard", "gateway_guard": "gateway guard"}


def route_device(address: str) -> tuple[str, str]:
    """The device the kernel routes `address` through, as `ip route get` says: (device, "") or
    ("", why there is none), "unreachable" when there is no route. No packet is sent."""
    r = host.run(["ip", "-6" if ":" in address else "-4", "route", "get", address], timeout=5)
    if r.returncode != 0:
        text = (r.stderr or r.stdout).strip()
        return "", "unreachable" if "unreachable" in text.lower() else (text or "ip route get failed")
    found = re.search(r"\bdev (\S+)", r.stdout)
    return (found.group(1), "") if found else ("", "ip route get named no device")


def firewall_state() -> dict:
    """The firewall table as it is loaded: {"nft": the command is installed, "loaded": the table
    is there, "parts": the parts the output and forward hooks jump to, "paused": the kill switch
    part lets traffic pass until a time, "redirects_dropped": ICMP redirects are dropped}."""
    nft = shutil.which("nft")
    state = {"nft": bool(nft), "loaded": False, "parts": set(), "paused": False,
             "redirects_dropped": False}
    r = host.run([nft, "list", "table", "inet", killswitch.NFT_TABLE], timeout=10) if nft else None
    if r is None or r.returncode != 0:
        return state
    chains = dict(re.findall(r"chain (\S+) \{\n(.*?)\n\t*\}", r.stdout, re.S))
    state["loaded"] = True
    for hook in ("output", "forward"):
        state["parts"] |= set(re.findall(r"jump (\w+)", chains.get(hook, ""))) & set(_PART_NAMES)
    state["paused"] = "meta time" in chains.get("kill_switch", "")
    state["redirects_dropped"] = "icmp type redirect drop" in chains.get("output", "")
    return state


def system_lookup(name: str) -> tuple[str, str]:
    """The first IPv4 address the system resolver gives for `name`: (address, "") or ("", why
    there is none)."""
    try:
        return socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0], ""
    except OSError as e:
        return "", str(e)


def _read_number(path: str):
    try:
        with open(path, encoding="ascii") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _running_udp_fallback(settings: dict) -> dict:
    """What the running mihomo does with UDP: {"exit": the PROXY selector's choice, "carries":
    whether it carries UDP (None when unknown), "target": the NETWORK,udp rule's target in the
    config on disk ("" for none), "servers": node name -> server address in that config}."""
    try:
        group = controller.request("GET", "/proxies/PROXY", settings, timeout=5)
    except Exception:
        group = {}
    found = {"exit": group.get("now") or "", "carries": group.get("udp"), "target": "", "servers": {}}
    try:
        from . import yaml_lite
        with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
            doc = yaml_lite.load(f.read())
    except (OSError, ValueError):
        return found
    found["target"] = next((str(r).split(",")[2] for r in doc.get("rules") or []
                            if str(r).startswith("NETWORK,udp,")), "")
    found["servers"] = {p.get("name"): str(p.get("server") or "") for p in doc.get("proxies") or []
                        if isinstance(p, dict)}
    return found


def _addresses_of(server: str, settings: dict) -> list:
    """The IPv4 and IPv6 addresses of a node's server: the address itself, or the real ones that
    mihomo's resolver gives for a name."""
    if rules.is_ip_or_cidr(server) is not None:
        return [server]
    found = []
    for qtype in ("A", "AAAA"):
        try:
            reply = controller.request("GET", f"/dns/query?name={urllib.parse.quote(server, safe='')}"
                                              f"&type={qtype}", settings, timeout=8)
        except Exception:
            continue
        found += [str(a.get("data")) for a in reply.get("Answer") or [] if isinstance(a, dict)]
    return found


def _exit_check(settings: dict) -> tuple[str, str]:
    """(status, detail) of the comparison of the exit IP over TCP and over UDP."""
    tcp, tcp_error = exit_ip(settings)
    udp, udp_error = stun_exit_ip(str(settings.get("stun_server") or ""))
    if tcp and tcp == udp:
        return "ok", f"TCP and UDP leave from {tcp}"
    fallback = str(settings.get("udp_fallback") or "front")
    running = _running_udp_fallback(settings)
    cannot = running.get("carries") is False
    if tcp and udp:
        target = running.get("target", "")
        if fallback == "front" and cannot and target and target != "REJECT":
            why = (f"UDP leaves from {udp} through {target}, because the exit {running['exit']} "
                   f"cannot carry UDP (udp_fallback=front); TCP leaves from {tcp}")
            if udp in _addresses_of(running["servers"].get(target, ""), settings):
                return "ok", why
            return "warn", why + f". Check that {udp} is the exit of {target}"
        return "fail", f"UDP leaves from {udp} and TCP from {tcp}: UDP does not take the exit that TCP takes"
    if tcp:
        if fallback == "reject" and cannot:
            return "ok", (f"TCP leaves from {tcp}; UDP is dropped, because the exit {running['exit']} "
                          "cannot carry it (udp_fallback=reject)")
        return "warn", f"TCP leaves from {tcp}; the exit over UDP could not be seen: {udp_error}"
    if udp:
        return "warn", f"UDP leaves from {udp}; the exit over TCP could not be seen: {tcp_error}"
    return "warn", f"Neither lookup answered: {tcp_error}; {udp_error}"


def leak_test(store) -> dict:
    """The leak self-test: whether traffic of this host, and of the devices that use it as their
    gateway, can leave outside the proxy at this moment. The checks:
      * IPv4 to a public address routes into the TUN device;
      * IPv6 is routed into the TUN device or rejected by the IPv6 guard;
      * the system resolver answers a public name with a fake-ip address;
      * the firewall parts that the settings want are loaded;
      * in gateway mode: IP forwarding, the gateway guard and no ICMP redirects;
      * the exit IP over TCP and over UDP (a STUN binding request) is the same, or differs only
        in the way udp_fallback=front explains.
    The routes and the firewall are only looked at. The last check sends its two probes through
    the TUN device and the proxy; it is skipped when they would leave directly.
    Returns {ok, checks: [{key, label, status, detail}], summary} like self_test; a check that
    finds a way out of the proxy fails."""
    settings = store.data.get("settings", {})
    checks = []

    def add(key, label, status, detail=""):
        checks.append({"key": key, "label": label, "status": status, "detail": str(detail)})

    running = host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active"
    fw = firewall_state()
    blocks = "kill_switch" in fw["parts"] and not fw["paused"]
    tun = config_gen.TUN_DEVICE
    not_running = "" if running else " (mihomo is not running)"

    device, error = route_device(PUBLIC_V4)
    if device == tun:
        add("ipv4", "IPv4 goes into the TUN device", "ok", f"IPv4 to {PUBLIC_V4} goes into {tun}")
    elif device:
        add("ipv4", "IPv4 goes into the TUN device", "warn" if blocks else "fail",
            f"IPv4 to {PUBLIC_V4} goes out through {device}{not_running}"
            + (", and the kill switch's firewall rejects it" if blocks else ", and nothing rejects it"))
    else:
        add("ipv4", "IPv4 goes into the TUN device", "warn",
            "This host has no IPv4 route to the internet" if error == "unreachable"
            else f"The route could not be looked up: {error}")
    ipv4_out = device not in ("", tun) and not blocks

    device, error = route_device(PUBLIC_V6)
    if settings.get("ipv6"):
        label = "IPv6 goes into the TUN device"
        if device == tun or error == "unreachable":
            add("ipv6", label, "ok", f"IPv6 to {PUBLIC_V6} goes into {tun}" if device
                else "This host has no IPv6 route to the internet")
        elif device:
            add("ipv6", label, "warn" if blocks else "fail",
                f"IPv6 to {PUBLIC_V6} goes out through {device}{not_running}"
                + (", and the kill switch's firewall rejects it" if blocks else ", and nothing rejects it"))
        else:
            add("ipv6", label, "warn", f"The route could not be looked up: {error}")
    else:
        label = "IPv6 is rejected while it is not proxied"
        if "ipv6_guard" in fw["parts"] or blocks:
            add("ipv6", label, "ok", "IPv6 is not proxied, and the "
                + ("IPv6 guard" if "ipv6_guard" in fw["parts"] else "kill switch's firewall")
                + " rejects IPv6 to the internet")
        elif error == "unreachable":
            add("ipv6", label, "ok", "IPv6 is not proxied, and this host has no IPv6 route to the internet")
        elif device:
            add("ipv6", label, "fail", f"IPv6 is not proxied and nothing rejects it: IPv6 to {PUBLIC_V6} "
                f"goes out through {device} with this host's own address (switch the IPv6 guard on)")
        else:
            add("ipv6", label, "warn", f"The route could not be looked up: {error}")

    name = urllib.parse.urlsplit(config_gen.exit_ip_url(settings)).hostname or ""
    if not name or rules.is_ip_or_cidr(name) is not None:
        name = "example.com"
    address, error = system_lookup(name)
    fake = rules.address_range(settings.get("fake_ip_range") or "")
    label = "Names resolve to fake-ip addresses"
    if not address:
        add("dns", label, "warn", f"{name} could not be resolved: {error}")
    elif fake is not None and address_in(address, fake):
        add("dns", label, "ok", f"The system resolver answers {name} with {address}, from mihomo's "
            "fake-ip range")
    else:
        add("dns", label, "fail", f"The system resolver answers {name} with {address}, a real address: "
            "DNS queries are answered outside mihomo (check the TUN's DNS hijack)")

    wanted = killswitch.firewall_parts(settings)
    missing = [p for p in wanted if p not in fw["parts"]]
    label = "Firewall parts are loaded"
    names = ", ".join(_PART_NAMES[p] for p in wanted)
    if missing:
        add("firewall", label, "fail", "Not loaded: " + ", ".join(_PART_NAMES[p] for p in missing)
            + ("" if fw["nft"] else " (the nft command is not installed)")
            + ("" if not fw["nft"] or not running else "; apply the config to load them"))
    elif not wanted:
        add("firewall", label, "ok", "No part is wanted: the kill switch, the IPv6 guard (with IPv6 "
            "off) and gateway mode are off")
    elif fw["paused"]:
        until = killswitch.paused_until()
        add("firewall", label, "warn", f"Loaded: {names}; the kill switch is paused"
            + (f" until {time.strftime('%H:%M', time.localtime(until))}" if until else ""))
    else:
        add("firewall", label, "ok", f"Loaded: {names}")

    if settings.get("gateway_mode"):
        conf = paths.IPV4_CONF_DIR
        forwarding = _read_number(os.path.join(os.path.dirname(conf), "ip_forward")) == 1
        try:
            interfaces = sorted(os.listdir(conf))
        except OSError:
            interfaces = []
        redirecting = [i for i in interfaces
                       if _read_number(os.path.join(conf, i, "send_redirects")) not in (0, None)]
        problems = []
        if not ("gateway_guard" in fw["parts"] or blocks):
            problems.append("the gateway guard is not loaded, so devices that use this host as their "
                            "gateway are forwarded directly while mihomo is not running")
        if redirecting and not fw["redirects_dropped"]:
            problems.append("ICMP redirects are on for " + ", ".join(redirecting)
                            + " and the firewall does not drop them")
        label = "Gateway mode forwards through the proxy only"
        if problems:
            detail = "; ".join(problems)
            add("gateway", label, "fail", detail[0].upper() + detail[1:])
        elif not forwarding:
            add("gateway", label, "warn", "IP forwarding is off, so devices that use this host as their "
                "gateway get no service; apply the config once mihomo runs")
        else:
            add("gateway", label, "ok", "IP forwarding is on, the gateway guard is loaded and ICMP "
                "redirects are " + ("dropped" if fw["redirects_dropped"] else "off"))

    label = "TCP and UDP leave through the same exit"
    if not running:
        add("exit", label, "skip", "mihomo is not running")
    elif ipv4_out:
        add("exit", label, "skip", "Skipped: IPv4 does not go into the TUN device, so the probes would "
            "leave directly")
    else:
        add("exit", label, *_exit_check(settings))

    summary = {"ok": 0, "warn": 0, "fail": 0, "skip": 0}
    for c in checks:
        summary[c["status"]] += 1
    return {"ok": summary["fail"] == 0, "checks": checks, "summary": summary}
