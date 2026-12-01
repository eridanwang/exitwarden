"""Rendering, checking and applying a config, one apply at a time: the state is rendered and
checked by mihomo, what mihomo rejects is left out, the config is written and loaded into mihomo by
a reload or a restart, a config that mihomo does not come up with is replaced by the last good one
again, and IP forwarding for gateway mode and the kill switch are brought in line.
"""

from __future__ import annotations

import contextlib
import glob
import os
import re
import threading
import time

try:
    import fcntl                       # Unix only; without it the lock file is not used
except ImportError:                    # pragma: no cover
    fcntl = None

from . import controller, health, host, killswitch, mihomo, notify, paths, yaml_lite
from .log import get_logger

_log = get_logger("apply")

# One apply at a time: render, write and load act on shared host resources (config.yaml, the
# mihomo service, IP forwarding) and are not atomic, so two applies at once would interfere. The
# thread lock covers the panel's concurrent requests, the lock file (lock_file) the processes: the
# command line, the subscription timer and the panel.
_APPLY_LOCK = threading.Lock()
# Seconds an apply waits for another one to finish before it gives up.
LOCK_TIMEOUT = 120.0


class ApplyBusy(Exception):
    """Another apply held the apply lock for longer than the wait allowed."""


def lock_file() -> str:
    from .store import STATE_DIR
    return os.path.join(STATE_DIR, "apply.lock")


def _open_lock_file():
    """The lock file, open; None when it cannot be opened (not root, a read-only file system),
    in which case the apply runs without it, as store.state_lock does without its file."""
    if fcntl is None:
        return None
    try:
        os.makedirs(os.path.dirname(lock_file()), mode=0o700, exist_ok=True)
        return open(lock_file(), "a")
    except OSError:
        return None


@contextlib.contextmanager
def one_at_a_time(log=print, timeout: float | None = None):
    """Hold the apply lock, which an apply and whatever else writes mihomo's config or restarts
    it take, across the processes of exitwarden. When another one holds it, say so and wait for
    up to `timeout` seconds (LOCK_TIMEOUT); after that, raise ApplyBusy."""
    timeout = LOCK_TIMEOUT if timeout is None else timeout
    deadline = time.monotonic() + timeout
    said = []

    def note_wait():
        if not said:
            said.append(True)
            log(f"Another apply is running; waiting up to {int(timeout)} s for it to finish")

    busy = ApplyBusy(f"Another apply has held the lock {lock_file()} for more than {int(timeout)} s, "
                     "so this one did not start. Try again once it has finished.")
    if not _APPLY_LOCK.acquire(blocking=False):
        note_wait()
        if not _APPLY_LOCK.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise busy
    try:
        f = _open_lock_file()
        try:
            while f is not None:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    note_wait()
                    if time.monotonic() >= deadline:
                        raise busy
                    time.sleep(0.2)
                except OSError:                 # a file system without locks: go on without it
                    break
            yield
        finally:
            if f is not None:
                f.close()                      # closing the file releases the lock
    finally:
        _APPLY_LOCK.release()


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
    """Path of the file whose presence says that the config on disk was written without being
    loaded into mihomo, or that loading it failed: mihomo does not run that config."""
    return paths.MIHOMO_CONFIG + ".unloaded"


def config_loaded() -> None:
    """Record that mihomo has been started with the config on disk, or has reloaded it."""
    try:
        os.remove(_unloaded_marker())
    except OSError:
        pass


def apply_config(store, restart: bool = True, log=print) -> tuple[bool, str]:
    """Render the config, check it, write it, load it into mihomo and confirm that mihomo comes up
    with it, and only then touch the host's IP forwarding.

    A config that fails the check is not written, and forwarding is left as it is. A config
    identical to the one on disk is not written again, and is loaded only if mihomo does not run
    it yet: an earlier apply wrote it with restart=False, or loading it failed. With
    restart=False the config is written and not loaded.
    Loading is a reload through mihomo's controller where that can be done, which keeps open
    connections going, and a restart otherwise (see _load).
    The apply is a transaction: before a config is written, the one mihomo runs is kept as the
    last good config, and when mihomo does not come up with the written one, the last good one is
    put back and mihomo restarted with it (_roll_back).
    One apply runs at a time across processes (one_at_a_time). An apply that waited renders the
    state as another writer saved it meanwhile, if one did.
    A node or user rule that mihomo rejects is left out and named in the returned message (see
    validated_render). The kill switch's watchdog and firewall are brought in line last; the
    firewall goes in before mihomo loads a config, so that nothing leaves directly while mihomo
    restarts."""
    try:
        with one_at_a_time(log):
            return _apply(store, restart, log)
    except ApplyBusy as e:
        _log.warning("%s", e)
        return False, str(e)


def _read_config() -> str:
    try:
        with open(paths.MIHOMO_CONFIG, "r", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def _apply(store, restart: bool, log) -> tuple[bool, str]:
    if store.changed_on_disk():
        store.data = store.load()
    text = store.render_config()
    current = _read_config()
    settings = store.data["settings"]
    gw = bool(settings.get("gateway_mode"))
    for w in health.host_conflict_warnings(settings):
        log("Warning: " + w)

    def _commit_forward():
        # IP forwarding for gateway mode is switched on only once mihomo is confirmed to run.
        # Otherwise LAN traffic would be forwarded while no proxy takes it, and leave unproxied or
        # go nowhere. That matters most with restart=False, as in the wizard's first apply.
        # Switching gateway mode off (gw=False) only removes exitwarden's own sysctl file, leaves
        # the running values alone and is safe at any time.
        if not gw:
            set_ip_forward(False, log)
        elif host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active":
            set_ip_forward(True, log)
        else:
            log("Note: mihomo is not running, so IP forwarding for gateway mode is not "
                "switched on yet. Apply again once mihomo runs.")

    can_load = restart and os.path.exists(paths.MIHOMO_SERVICE)
    unloaded = os.path.exists(_unloaded_marker())
    note = ""
    if text != current:
        ok, text, skipped, out = validated_render(store)
        if not ok:
            # Check failed: the config is not written and forwarding stays as it is, so that
            # forwarding is never on without the gateway config in effect.
            _log.warning("The config check failed and nothing was written:\n%s", (out or "")[-500:])
            notify.notify(settings, "Apply failed",
                          "The config check failed and the existing config was kept", event="apply")
            return False, f"The config check failed and the existing config was kept:\n{out}"
        note = skipped_note(skipped)
        if skipped:
            _log.warning("mihomo rejected %d item(s), applied without them%s", len(skipped), note)
    if text == current and not (unloaded and can_load):
        # Nothing to write, and nothing on disk that this call may load. The kernel parameters
        # for gateway mode are still brought in line. The firewall rules are loaded only if
        # mihomo runs the config on disk, because that config is what gives it their mark.
        _commit_forward()
        killswitch.sync(settings, log, load_firewall_now=not unloaded)
        return True, "The config has not changed, so mihomo was not reloaded" + note
    firewall = killswitch.firewall_wanted(settings)
    if not firewall:
        killswitch.remove_firewall(log)  # before the load: mihomo comes back without its mark
    if text != current:
        _keep_last_good(current, unloaded)
        mihomo.write_config(text)
    host.write_text(_unloaded_marker(), "")   # stays if loading fails or is not asked for
    how = ""
    if can_load:
        if firewall:
            # In before mihomo loads the config, so that nothing leaves directly while it
            # restarts; a mihomo that runs a config without the mark is blocked until then.
            killswitch.load_firewall(settings, log)
        how = _load(settings, current, text, unloaded, log)
        if not how:
            summary, message = _roll_back(settings, log)
            notify.notify(settings, "Apply failed", summary, event="apply")
            return False, message
        config_loaded()
        if store.data["nodes"] and not controller.select_exit(settings):
            _log.warning("Could not confirm the selected exit with the mihomo controller")
    _commit_forward()                    # checks that mihomo runs, so restart=False is safe
    killswitch.sync(settings, log, load_firewall_now=can_load)
    return True, "Config applied" + (f" (mihomo {how})" if how else "") + note


def _keep_last_good(current: str, unloaded: bool) -> None:
    """Before a config is written: keep the config on disk as the last good one when mihomo was
    started with it. When there is none, there is no last good config either. When the config on
    disk was never loaded, the last good one stays as it is, since that is what mihomo runs."""
    if unloaded:
        return
    if current:
        mihomo.keep_last_good(current)
    else:
        mihomo.forget_last_good()


def _controller_of(text: str):
    """The address and secret of mihomo's controller in a config, or None when the config cannot
    be read."""
    try:
        doc = yaml_lite.load(text)
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    return str(doc.get("external-controller") or ""), str(doc.get("secret") or "")


def _load(settings: dict, current: str, text: str, unloaded: bool, log) -> str:
    """Load the config just written into mihomo and wait until it is up (mihomo.wait_up).

    A reload through the controller keeps the process and its open connections. It is used when
    mihomo runs the config that was on disk before, which therefore has the same controller
    address and secret that the request is made with, and the config written keeps them, since a
    reload leaves the controller as it is. mihomo is restarted when it does not run, when it runs
    a config that was never loaded, when the controller's address or secret changes, and when the
    reload fails. Returns "reloaded" or "restarted" once mihomo is up, "" when it does not come
    up."""
    running = host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active"
    before = _controller_of(current)
    if running and not unloaded and before is not None and before == _controller_of(text):
        ok, why = mihomo.reload_config(settings)
        if ok:
            return "reloaded" if mihomo.wait_up(settings) else ""
        log(f"Reloading mihomo failed ({why}); restarting it instead")
        _log.warning("Reloading mihomo failed (%s); restarting it instead", why)
    r = host.service_action("mihomo", "restart", log)
    return "restarted" if r.returncode == 0 and mihomo.wait_up(settings) else ""


def _roll_back(settings: dict, log) -> tuple[str, str]:
    """mihomo did not come up with the config just written: put the last good config back and
    restart mihomo with it. The firewall accepts mihomo's traffic by the mark that a config gives
    it, so when the config put back has none, the firewall goes. Returns (a one-line summary, the
    message of the failed apply with mihomo's log)."""
    why = host.journal("mihomo", 20)
    good = mihomo.last_good()
    if good is None:
        summary = ("mihomo did not come up with the config written, and there is no earlier config "
                   "to put back")
        _log.warning("%s", summary)
        return summary, (summary + ". The config stays written. A common cause is that the "
                         "controller, proxy or DNS port is in use (9090, 7890 or 1053, for "
                         "example). Recent log:\n" + why)
    mihomo.write_config(good)
    if "\nrouting-mark:" not in "\n" + good:
        killswitch.remove_firewall(log)
    # The config put back has a controller of its own, which may differ from the settings'.
    controller_back = _controller_of(good)
    probe = dict(settings)
    if controller_back and controller_back[0]:
        probe.update(external_controller=controller_back[0], secret=controller_back[1])
    r = host.service_action("mihomo", "restart", log)
    if r.returncode == 0 and mihomo.wait_up(probe):
        config_loaded()
        summary = ("mihomo did not come up with the config written, so the last good config was "
                   "put back and mihomo restarted with it")
        _log.warning("%s", summary)
        return summary, summary + ". Recent log of the failed start:\n" + why
    summary = ("mihomo did not come up with the config written, nor with the last good config "
               "that was put back")
    _log.error("%s", summary)
    return summary, summary + ". Recent log:\n" + host.journal("mihomo", 20)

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
