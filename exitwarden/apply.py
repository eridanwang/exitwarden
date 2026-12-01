"""Rendering, checking and applying a config: the state is rendered and checked by mihomo, what
mihomo rejects is left out, the config is written and mihomo restarted, and IP forwarding for
gateway mode and the kill switch are brought in line.
"""

from __future__ import annotations

import glob
import os
import re
import threading

from . import controller, health, host, killswitch, mihomo, paths
from .log import get_logger

_log = get_logger("apply")

# Serializes apply_config. Render, write and restart act on shared host resources (config.yaml,
# the mihomo service, IP forwarding) and are not atomic, so applies running at the same time
# would interfere. One lock per process covers the panel's concurrent requests; each CLI call is a
# short process of its own, where such a race is unlikely.
_APPLY_LOCK = threading.Lock()


def set_ip_forward(on: bool, log=print) -> None:
    """Set or release the kernel parameters gateway mode needs: IP forwarding, loose reverse-path
    filtering and no ICMP redirects.
    rp_filter=2 (loose) is essential for a transparent gateway: with the TUN proxy the path in
    and the path out differ, and strict filtering would drop the replies.

    ip_forward and rp_filter are global kernel parameters that Docker, Kubernetes, other VPNs and
    software routers depend on too, so they are set only when gateway mode is switched on.
    Switching it off removes exitwarden's own sysctl file and leaves the running values to the
    system and other software. Forcing them back to 0 on every apply, the subscription timer's
    included, would undo forwarding that something else had switched on and cut off containers
    and downstream devices."""
    # Only conf.all.rp_filter is set. The kernel takes max(all, interface) for each interface, so
    # all=2 makes every interface loose, including later ones such as a Docker veth or another
    # VPN. This loosens the whole host, which the asymmetric routing of a transparent gateway
    # requires.
    # No ICMP redirects. While mihomo is not running, a packet from a LAN device is forwarded
    # back out of the interface it arrived on, and the kernel would tell the device to use the
    # real router itself. Devices keep such a redirect for minutes and send that traffic past
    # this host, still after mihomo is back. An interface sends redirects if either its own
    # switch or the one for "all" is on, so every one of them is turned off.
    desired = ("net.ipv4.ip_forward=1\n"
               "net.ipv4.conf.all.rp_filter=2\n"
               "net.ipv4.conf.all.send_redirects=0\n"
               "net.ipv4.conf.default.send_redirects=0\n"
               "net.ipv4.conf.*.send_redirects=0\n")
    try:
        if on:
            cur = ""
            if os.path.exists(paths.SYSCTL_FILE):
                with open(paths.SYSCTL_FILE) as f:
                    cur = f.read()
            if cur != desired:                 # written only when it differs, not on every apply
                with open(paths.SYSCTL_FILE, "w") as f:
                    f.write(desired)
        elif os.path.exists(paths.SYSCTL_FILE):
            os.remove(paths.SYSCTL_FILE)       # only exitwarden's own file; the running values stay
    except OSError as e:
        log(f"Could not persist the kernel parameters for gateway mode: {e}")
    # The running values are set only when gateway mode is switched on. Switching it off calls no
    # sysctl -w, which would break forwarding for Docker and whatever else relies on it.
    if on:
        host.run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        host.run(["sysctl", "-w", "net.ipv4.conf.all.rp_filter=2"])
        interfaces = sorted(os.path.basename(os.path.dirname(switch)) for switch in
                            glob.glob(os.path.join(paths.IPV4_CONF_DIR, "*", "send_redirects")))
        if interfaces:
            host.run(["sysctl", "-w"] + [f"net/ipv4/conf/{name}/send_redirects=0" for name in interfaces])


def _unloaded_marker() -> str:
    """Path of the file whose presence says that the config on disk was written without a restart
    of mihomo, or that the restart failed: mihomo does not run that config."""
    return paths.MIHOMO_CONFIG + ".unloaded"


def config_loaded() -> None:
    """Record that mihomo has been started with the config on disk."""
    try:
        os.remove(_unloaded_marker())
    except OSError:
        pass


def apply_config(store, restart: bool = True, log=print) -> tuple[bool, str]:
    """Render the config, check it, write it, restart mihomo and confirm that it really runs, and
    only then touch the host's IP forwarding.
    A config that fails the check is not written, and forwarding is left as it is. A config
    identical to the one on disk is not written again, and mihomo is restarted for it only if it
    does not run that config yet: an earlier apply wrote it with restart=False, or its restart
    failed.
    _APPLY_LOCK serializes the applies of this process, so that two of them cannot interleave
    their render, write and restart.
    A node or user rule that mihomo rejects is left out and named in the returned message (see
    validated_render). The kill switch's watchdog and firewall are brought in line last."""
    with _APPLY_LOCK:
        text = store.render_config()
        current = ""
        if os.path.exists(paths.MIHOMO_CONFIG):
            try:
                with open(paths.MIHOMO_CONFIG, "r", encoding="utf-8") as f:
                    current = f.read()
            except OSError:
                pass
        gw = bool(store.data["settings"].get("gateway_mode"))
        for w in health.host_conflict_warnings(store.data["settings"]):
            log("Warning: " + w)

        def _commit_forward():
            # IP forwarding for gateway mode is switched on only once mihomo is confirmed to run.
            # Otherwise LAN traffic would be forwarded while no proxy takes it, and leave
            # unproxied or go nowhere. That matters most with restart=False, as in the wizard's
            # first apply. Switching gateway mode off (gw=False) only removes exitwarden's own
            # sysctl file, leaves the running values alone and is safe at any time.
            if not gw:
                set_ip_forward(False, log)
            elif host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active":
                set_ip_forward(True, log)
            else:
                log("Note: mihomo is not running, so IP forwarding for gateway mode is not "
                    "switched on yet. Apply again once mihomo runs.")

        settings = store.data["settings"]
        can_restart = restart and os.path.exists(paths.MIHOMO_SERVICE)
        unloaded = os.path.exists(_unloaded_marker())
        note = ""
        if text != current:
            ok, text, skipped, out = validated_render(store)
            if not ok:
                # Check failed: the config is not written and forwarding stays as it is, so that
                # forwarding is never on without the gateway config in effect.
                _log.warning("The config check failed and nothing was written:\n%s", (out or "")[-500:])
                return False, f"The config check failed and the existing config was kept:\n{out}"
            note = skipped_note(skipped)
            if skipped:
                _log.warning("mihomo rejected %d item(s), applied without them%s", len(skipped), note)
        if text == current and not (unloaded and can_restart):
            # Nothing to write, and nothing on disk that this call may load. The kernel parameters
            # for gateway mode are still brought in line. The firewall rules are loaded only if
            # mihomo runs the config on disk, because that config is what gives it their mark.
            _commit_forward()
            killswitch.sync(settings, log, load_firewall_now=not unloaded)
            return True, "The config has not changed, so mihomo was not restarted" + note
        if not killswitch.firewall_wanted(settings):
            killswitch.remove_firewall(log)  # before the restart: mihomo comes back without its firewall mark
        if text != current:
            mihomo.write_config(text)
        host.write_text(_unloaded_marker(), "")   # stays if the restart below fails or is not asked for
        if can_restart:
            r = host.service_action("mihomo", "restart", log)
            # -t binds no ports: only a real start shows a problem such as a port that is in use
            # (9090, 7890 or 1053).
            if not (r.returncode == 0 and host.wait_active("mihomo")):
                # mihomo did not come up, so forwarding is not switched on: in gateway mode the
                # traffic would have no running proxy to go through.
                _log.warning("mihomo did not become active after the restart; "
                             "the config has been written")
                return False, ("The config was written, but mihomo did not start. A common cause "
                               "is that the controller, proxy or DNS port is in use (9090, 7890 "
                               "or 1053, for example). Recent log:\n" + host.journal("mihomo", 12))
            config_loaded()
            if store.data["nodes"] and not controller.select_exit(settings):
                _log.warning("Could not confirm the selected exit with the mihomo controller")
        _commit_forward()                    # checks that mihomo runs, so restart=False is safe
        killswitch.sync(settings, log, load_firewall_now=can_restart)
        return True, "Config applied" + (" (mihomo restarted)" if can_restart else "") + note

_MAX_REJECTED = 25
_PROXY_ERROR_RE = re.compile(r"\bproxy (\d+):\s*(.*)")
_RULE_ERROR_RE = re.compile(r"\brules\[(\d+)\]\s*(.*)")


def validated_render(store) -> tuple[bool, str, list, str]:
    """Render the config and check it with mihomo. mihomo names the proxy ("proxy 3: ...") or rule
    ("rules[7] ...") it cannot accept; when that is a node, a user rule or a preset's line, the
    item is left out and the rest is checked again. One unusable entry, such as a subscription
    node with a cipher mihomo does not know, or a preset whose geodata cannot be downloaded, then
    costs only that entry instead of every later apply. A config whose left-out items would send
    traffic more directly than intended is refused instead, with the reason as the output (see
    config_gen.fallback_refusal).
    Returns (ok, config text, skipped, mihomo output). `skipped` holds one
    {"kind": "node" | "rule" | "preset", "name", "reason"} per item left out."""
    from . import config_gen
    settings = store.data["settings"]
    nodes = store.nodes_active_first()
    rules = list(store.data["rules"])
    drop_nodes, drop_rules, drop_lines, skipped = set(), set(), set(), []
    while True:
        use_nodes = [n for n in nodes if n.get("id") not in drop_nodes]
        rule_index = [i for i in range(len(rules)) if i not in drop_rules]
        cfg, origin = config_gen.build_config_with_origin(
            use_nodes, [rules[i] for i in rule_index], settings, store.auto_first(), drop_lines)
        text = config_gen.dump(cfg)
        ok, out = mihomo.test_config(text)
        if ok or len(skipped) >= _MAX_REJECTED:
            refusal = config_gen.fallback_refusal(cfg, skipped, rules) if ok else ""
            return (False, text, skipped, refusal) if refusal else (ok, text, skipped, out)
        m = _PROXY_ERROR_RE.search(out or "")
        if m and int(m.group(1)) < len(origin["proxies"]):
            node_id = origin["proxies"][int(m.group(1))]
            node = next((n for n in use_nodes if node_id and n.get("id") == node_id), None)
            if node is not None:
                drop_nodes.add(node_id)
                skipped.append({"kind": "node", "name": str(node.get("name") or node_id),
                                "reason": m.group(2).strip()[:160], "id": node_id})
                continue
        m = _RULE_ERROR_RE.search(out or "")
        at = int(m.group(1)) if m else len(origin["rules"])
        if at < len(origin["rules"]) and origin["rules"][at] is not None:
            i = rule_index[origin["rules"][at]]
            drop_rules.add(i)
            skipped.append({"kind": "rule", "name": str(rules[i].get("value")),
                            "reason": m.group(2).strip()[:160], "node": rules[i].get("node"),
                            "policy": str(rules[i].get("policy") or "PROXY").upper()})
            continue
        if at < len(origin["rules"]) and origin["presets"][at] is not None:
            line = origin["presets"][at]
            drop_lines.add(line)
            skipped.append({"kind": "preset", "name": line, "reason": m.group(2).strip()[:160],
                            "policy": line.split(",")[2]})
            continue
        return False, text, skipped, out


def skipped_note(skipped: list) -> str:
    """One line for the apply result that names what validated_render left out; "" if nothing."""
    if not skipped:
        return ""
    items = "; ".join(f"{s['kind']} '{s['name']}' ({s['reason']})" for s in skipped)
    return f" — skipped {len(skipped)} item(s) that mihomo rejected: {items}"
