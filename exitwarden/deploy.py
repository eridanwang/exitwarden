"""What is installed on the host besides the mihomo binary and its config, and taking it away
again: the systemd units of mihomo and of the panel, the subscription timer, taking over from a
pi-hy2 installation, uninstalling, updating the mihomo binary, and putting the code of a newer
exitwarden into effect.

What exitwarden creates is recorded (see installed), and uninstalling stops, disables and
removes only that and what is named after exitwarden; a mihomo binary, directory or unit that was
there before stays.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys

from . import __version__, host, installed, killswitch, paths
from . import mihomo as _mihomo          # functions here have parameters named mihomo
from .log import get_logger

_log = get_logger("deploy")


def _is_exitwardens(unit: str) -> bool:
    """Whether the unit file is exitwarden's: its Description carries the word "exitwarden"."""
    try:
        with open(unit, encoding="utf-8", errors="ignore") as f:
            return "exitwarden" in f.read()
    except OSError:
        return False


def deployed() -> bool:
    """Whether exitwarden is deployed on this host: the mihomo unit in place is exitwarden's."""
    return _is_exitwardens(paths.MIHOMO_SERVICE)


# The capabilities mihomo keeps, as in mihomo's own service file: the TUN device, routes, firewall
# rules and socket marks (NET_ADMIN), raw sockets (NET_RAW), low ports (NET_BIND_SERVICE), the
# processes behind connections for PROCESS-NAME rules (SYS_PTRACE, DAC_READ_SEARCH,
# DAC_OVERRIDE), and the clock (SYS_TIME). The network lab runs mihomo with exactly these.
MIHOMO_CAPABILITIES = ("CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_TIME CAP_SYS_PTRACE "
                       "CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE")


def install_services(log=print, take_over: bool = False) -> None:
    """Write the systemd units of mihomo and of the panel (exitwarden-web), and reload systemd.

    A mihomo.service that is not exitwarden's (the user's, the distribution's or another tool's)
    is copied to mihomo.service.exitwarden-bak before it is overwritten, and recorded together
    with whether it was enabled and running; uninstalling puts it back that way. With
    `take_over`, as when exitwarden takes over from pi-hy2, no copy is kept and the unit counts as
    exitwarden's, so that uninstalling does not bring the other tool's unit back. The unit
    written here is told apart by the word "exitwarden", which its line
    "Description=mihomo (exitwarden)" carries."""
    if not os.path.exists(paths.MIHOMO_SERVICE):
        installed.creating(paths.MIHOMO_SERVICE)
    elif not _is_exitwardens(paths.MIHOMO_SERVICE):
        bak = paths.MIHOMO_SERVICE + ".exitwarden-bak"
        if take_over:
            installed.taking_over(paths.MIHOMO_SERVICE)
            log(f"Took over {paths.MIHOMO_SERVICE}; no copy of the unit it replaces is kept")
        elif not os.path.exists(bak):
            try:
                shutil.copy2(paths.MIHOMO_SERVICE, bak)
                state = host.service_status("mihomo")
                installed.replacing(paths.MIHOMO_SERVICE, bak, state["enabled"] == "enabled",
                                    state["active"] == "active")
                log(f"Backed up the existing mihomo.service to {bak}")
            except OSError as e:
                log(f"Could not back up the existing mihomo.service: {e}")
    host.write_text(paths.MIHOMO_SERVICE, f"""[Unit]
Description=mihomo (exitwarden)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={paths.MIHOMO_BIN} -d {paths.MIHOMO_DIR}
Restart=on-failure
RestartSec=5
LimitNOFILE=1000000
NoNewPrivileges=yes
CapabilityBoundingSet={MIHOMO_CAPABILITIES}

[Install]
WantedBy=multi-user.target
""")

    py = sys.executable or "/usr/bin/python3"
    pkg = host.package_dir()
    # No port in the unit: the web subcommand reads port and listen address from state.json, so
    # a port changed in the panel takes effect with `systemctl restart exitwarden-web`.
    # After=mihomo.service fixes the start order (routing first, then the panel). The panel is
    # reached at a private address, and private ranges always go direct, so access from the LAN
    # does not depend on the TUN device and the panel stays usable for troubleshooting while
    # mihomo is down.
    # The panel is sandboxed as host.SERVICE_HARDENING describes.
    installed.creating(paths.WEBUI_SERVICE)
    host.write_text(paths.WEBUI_SERVICE, f"""[Unit]
Description=exitwarden management panel
After=network.target mihomo.service

[Service]
Type=simple
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden web
Restart=on-failure
RestartSec=5
RestartPreventExitStatus={host.EXIT_NEWER_STATE}
{host.SERVICE_HARDENING}
[Install]
WantedBy=multi-user.target
""")
    host.run(["systemctl", "daemon-reload"])
    log("Wrote the systemd units")


def install_services_with_timer(hours: int = 12, log=print, take_over: bool = False) -> None:
    install_services(log, take_over=take_over)
    install_sub_timer(hours, log)


def install_sub_timer(hours: int = 12, log=print) -> None:
    """Write the service and the timer that update the subscriptions every `hours` hours, then
    enable and start the timer."""
    py = sys.executable or "/usr/bin/python3"
    pkg = host.package_dir()
    installed.creating(paths.SUB_SERVICE)
    host.write_text(paths.SUB_SERVICE, f"""[Unit]
Description=exitwarden subscription update
After=network-online.target mihomo.service

[Service]
Type=oneshot
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden sub update all --apply
{host.SERVICE_HARDENING}""")
    installed.creating(paths.SUB_TIMER)
    host.write_text(paths.SUB_TIMER, f"""[Unit]
Description=exitwarden scheduled subscription update

[Timer]
OnBootSec=10min
OnUnitActiveSec={max(1, int(hours))}h

[Install]
WantedBy=timers.target
""")
    host.run(["systemctl", "daemon-reload"])
    host.service_action("exitwarden-sub-update.timer", "enable", log)
    host.service_action("exitwarden-sub-update.timer", "start", log)


# The files of a pi-hy2 installation that a takeover leaves in place, and the command that removes
# them. `pihy2 uninstall` must not be used for that once exitwarden has taken over: it stops and
# disables the mihomo service, which is exitwarden's then, and with --purge it deletes the mihomo
# binary and /etc/mihomo.
PIHY2_LEFTOVERS = ("/opt/pihy2", "/usr/local/bin/pihy2", "/etc/pihy2", "/var/log/pihy2",
                   "/etc/systemd/system/pihy2-web.service",
                   "/etc/systemd/system/pihy2-sub-update.service",
                   "/etc/systemd/system/pihy2-sub-update.timer",
                   "/etc/modules-load.d/pihy2-tun.conf", "/etc/sysctl.d/99-pihy2.conf")


def retire_pihy2(log=print) -> None:
    """Stop and disable the services of a pi-hy2 installation that exitwarden takes over: its
    panel and its subscription timer. Its mihomo keeps running until exitwarden restarts the
    mihomo service with its own unit and config, so that the host is without a proxy for that one
    restart only. Its files stay where they are (PIHY2_LEFTOVERS)."""
    folder = os.path.dirname(paths.PIHY2_UNITS[0])
    for unit in [os.path.basename(p) for p in paths.PIHY2_UNITS] + ["pihy2-sub-update.service"]:
        if os.path.exists(os.path.join(folder, unit)):
            host.service_action(unit, "disable", log)
            host.service_action(unit, "stop", log)


def pihy2_leftovers_note() -> str:
    """What a takeover from pi-hy2 leaves on the host, and how to remove it."""
    return ("pi-hy2's files are left in place: " + ", ".join(PIHY2_LEFTOVERS) + ". They are no "
            "longer used. Remove them with: rm -rf " + " ".join(PIHY2_LEFTOVERS)
            + " && systemctl daemon-reload. Do not run `pihy2 uninstall`: it would stop and "
            "disable the mihomo service, which belongs to exitwarden after the takeover.")


def uninstall(purge: bool = False, log=print) -> None:
    """Take exitwarden off this host. What exitwarden installed is stopped, disabled and removed;
    a mihomo unit that it replaced is put back and enabled and started again if it was before;
    a mihomo unit that is not exitwarden's is left as it is, running or not. With `purge` the
    state, the installation directory and the command go too, and the mihomo binary and
    /etc/mihomo when exitwarden created them; ones that were there before stay, without
    exitwarden's files."""
    from . import apply
    # The kill switch goes first: a host must not stay blocked by a firewall table whose proxy is gone.
    killswitch.sync({"kill_switch": False}, log)
    mihomo_ours = _is_exitwardens(paths.MIHOMO_SERVICE)
    services = ["exitwarden-sub-update.timer", "exitwarden-web"] + (["mihomo"] if mihomo_ours else [])
    for svc in services:
        host.service_action(svc, "disable", log)
        host.service_action(svc, "stop", log)
    for path in (paths.WEBUI_SERVICE, paths.SUB_SERVICE, paths.SUB_TIMER):
        if os.path.exists(path):
            os.remove(path)
        installed.forget(path)
    restored = None
    if mihomo_ours:
        os.remove(paths.MIHOMO_SERVICE)
        bak = paths.MIHOMO_SERVICE + ".exitwarden-bak"
        if os.path.exists(bak):
            # The unit was there before exitwarden replaced it, so it is put back, with a purge as
            # well: a purge removes what exitwarden installed.
            try:
                os.replace(bak, paths.MIHOMO_SERVICE)
                restored = installed.replaced(paths.MIHOMO_SERVICE) or {}
                log(f"Restored the unit that exitwarden had replaced: {paths.MIHOMO_SERVICE}")
            except OSError as e:
                log(f"Could not restore {paths.MIHOMO_SERVICE} from {bak}: {e}")
        installed.forget(paths.MIHOMO_SERVICE)
    elif os.path.exists(paths.MIHOMO_SERVICE):
        log("mihomo.service was not written by exitwarden and is left in place, as it is")
    # The config.yaml that was backed up when exitwarden took over is put back, with a purge as
    # well; otherwise a config the user keeps by hand would still be the generated one afterwards.
    apply.config_loaded()                 # with mihomo gone, no load is pending
    _mihomo.forget_last_good()
    cfg_bak = paths.MIHOMO_CONFIG + ".exitwarden-bak"
    if os.path.exists(cfg_bak):
        try:
            os.replace(cfg_bak, paths.MIHOMO_CONFIG)
            installed.forget(paths.MIHOMO_CONFIG)
            log(f"Restored the mihomo config that exitwarden had replaced: {paths.MIHOMO_CONFIG}")
        except OSError:
            pass
    # exitwarden's own file that loads tun at boot is removed by an uninstall without purge too,
    # so that the module is not loaded at every boot on exitwarden's account.
    if os.path.exists(paths.TUN_MODULE_CONF):
        try:
            os.remove(paths.TUN_MODULE_CONF)
        except OSError:
            pass
    installed.forget(paths.TUN_MODULE_CONF)
    apply.set_ip_forward(False, log)      # only the sysctl file goes; the running values stay
    host.run(["systemctl", "daemon-reload"])
    if restored:
        # The unit that exitwarden replaced is brought back to how it was found.
        if restored.get("enabled"):
            host.service_action("mihomo", "enable", log)
        if restored.get("active"):
            host.service_action("mihomo", "start", log)
    if purge:
        _purge(log)
    log("Uninstalled"
        + (" (with the state, the installation directory and what exitwarden installed of mihomo)"
           if purge else " (the state in /etc/exitwarden is kept for a later reinstall)")
        + ". Note: the running values of net.ipv4.ip_forward and rp_filter are not changed back, "
        "so that Docker and other software are not affected. To reset them, reboot or use "
        "sysctl -w.")


def _purge(log) -> None:
    """The part of a purge after the services are gone: the mihomo binary and directory when
    exitwarden created them, exitwarden's files in a directory that was there before, the
    command, the state and the installation directory."""
    from .store import STATE_DIR
    record = installed.load()
    if paths.MIHOMO_BIN in record["created"]:
        if os.path.lexists(paths.MIHOMO_BIN):
            os.remove(paths.MIHOMO_BIN)
    elif os.path.exists(paths.MIHOMO_BIN):
        log(f"{paths.MIHOMO_BIN} was there before exitwarden and stays")
    if paths.MIHOMO_DIR in record["created"]:
        shutil.rmtree(paths.MIHOMO_DIR, ignore_errors=True)
    elif os.path.isdir(paths.MIHOMO_DIR):
        # Only exitwarden's files go: its config (one that it replaced was put back above) and
        # what an interrupted write left behind.
        if (paths.MIHOMO_CONFIG in record["created"]
                or (os.path.exists(paths.MIHOMO_CONFIG) and _is_exitwardens_config())):
            try:
                os.remove(paths.MIHOMO_CONFIG)
            except OSError:
                pass
        for name in os.listdir(paths.MIHOMO_DIR):
            if name.startswith(".config-") and name.endswith(".tmp"):
                try:
                    os.remove(os.path.join(paths.MIHOMO_DIR, name))
                except OSError:
                    pass
        log(f"{paths.MIHOMO_DIR} was there before exitwarden and stays, without exitwarden's files")
    # The CLI wrapper goes too, or the `exitwarden` command would outlive the purge and point at a
    # deleted installation. /etc/modules-load.d/tun.conf is not removed: it may be the host's own
    # or needed by another VPN, and exitwarden keeps its entry in its own file.
    if os.path.lexists(paths.CLI_WRAPPER):
        os.remove(paths.CLI_WRAPPER)
    shutil.rmtree(STATE_DIR, ignore_errors=True)  # the state in /etc/exitwarden, the record with it
    # The standard installation directory /opt/exitwarden goes as well, and last: the modules are
    # already in memory, so deleting the source does not disturb this run. Only INSTALL_DIR is
    # removed, never a git checkout that exitwarden is run from directly.
    shutil.rmtree(paths.INSTALL_DIR, ignore_errors=True)


def _is_exitwardens_config() -> bool:
    try:
        with open(paths.MIHOMO_CONFIG, encoding="utf-8", errors="ignore") as f:
            return "exitwarden" in f.read(256)
    except OSError:
        return False


def _uninstall_argv(purge: bool = False) -> list:
    """The command line of a subprocess that does what `exitwarden uninstall [--purge]` does. It
    is a function of its own so that it can be reused and tested."""
    py = sys.executable or "/usr/bin/python3"
    argv = [py, "-m", "exitwarden", "uninstall"]
    if purge:
        argv.append("--purge")
    return argv


def spawn_uninstall(purge: bool = False, delay: int = 1, log=print) -> tuple[bool, str]:
    """Start the uninstall that the panel asks for. It has to run in a process outside the cgroup
    of exitwarden-web.

    Uninstalling runs `systemctl stop exitwarden-web`. In a request thread of the panel, or in a
    direct child of it, the uninstall would be killed together with the service by systemd's
    default KillMode=control-group, half way through, leaving services and files behind. So
    `systemd-run` starts the CLI uninstall as a transient service with a cgroup and a lifetime of
    its own; `--collect` has the unit cleaned up when it ends, and the start is delayed by `delay`
    seconds so that the HTTP response reaches the browser first.
    Without systemd-run a detached background process is used. It stays in the same cgroup, where
    the default KillMode can still reach it, so it is only a fallback.
    Returns (whether the uninstall process was started, message)."""
    pkg = host.package_dir()
    argv = _uninstall_argv(purge)
    # sleep leaves time for the response to go out; exec replaces sh with python, which keeps the
    # process tree simple.
    inner = f"sleep {int(max(0, delay))}; exec " + " ".join(shlex.quote(a) for a in argv)
    sr = shutil.which("systemd-run")
    if sr:
        # No --unit: the transient unit gets a generated name, so a unit left over from an earlier
        # run cannot cause a "unit already exists" conflict.
        r = host.run([sr, "--collect", f"--setenv=PYTHONPATH={pkg}", "/bin/sh", "-c", inner],
                     timeout=20)
        if r.returncode == 0:
            return True, ("The uninstall has started in a separate background process "
                          "(systemd-run); the panel is about to go offline")
        log(f"systemd-run could not start the uninstall: {((r.stderr or r.stdout) or '').strip()}; "
            "falling back to a detached process")
    try:
        # Fallback: start_new_session detaches the process from this session. It inherits root's
        # environment, with PYTHONPATH set explicitly so that `python3 -m exitwarden` imports from
        # the installation directory, as in the unit of the web service.
        subprocess.Popen(
            ["/bin/sh", "-c", inner], cwd=pkg,
            env={**os.environ, "PYTHONPATH": pkg},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        return True, "The uninstall has started in the background; the panel is about to go offline"
    except OSError as e:
        return False, f"Could not start the uninstall process: {e}"


def update(log=print, latest: bool = False) -> tuple[bool, str]:
    """Bring the mihomo binary to the version exitwarden is tested with (mihomo.PINNED_VERSION),
    or with `latest` to the latest release, and restart mihomo with it when it runs. A working
    binary of that version is kept as it is. A downloaded binary is verified and must accept the
    config on disk before it replaces the installed one, which is kept until mihomo is up with the
    replacement and put back when it does not come up. Returns (ok, message).

    exitwarden itself is updated by running the install.sh of the version to install."""
    from . import apply
    from .store import Store
    settings = Store().data["settings"]
    current = _mihomo.version_of(paths.MIHOMO_BIN) if os.path.exists(paths.MIHOMO_BIN) else ""
    try:
        url, version, sha256 = _mihomo.release(latest)
    except Exception as e:
        _log.warning("Could not look up the mihomo release to install: %s", e)
        return False, f"Updating mihomo failed: {e}"
    if current == version:
        return True, f"mihomo {current} is installed already" + (
            "" if latest else ", the version exitwarden is tested with")
    log(f"Installed: {current or 'no working mihomo'}; installing {version}")
    try:
        new_binary = _mihomo.download(url, version, sha256,
                                      mirror=settings.get("github_mirror", ""), log=log)
    except Exception as e:
        _log.exception("Updating mihomo failed")
        return False, f"Updating mihomo failed: {e}"
    if os.path.exists(paths.MIHOMO_CONFIG):
        ok, said = _mihomo.test_config(binary=new_binary)
        if not ok:
            os.remove(new_binary)
            return False, (f"mihomo {version} does not accept the config in use, so the installed "
                           f"binary was kept:\n{said}")
    try:
        with apply.one_at_a_time(log):
            return _replace_binary(new_binary, version, current, settings, log)
    except apply.ApplyBusy as e:
        os.remove(new_binary)
        return False, str(e)


def _replace_binary(new_binary: str, version: str, current: str, settings: dict, log) -> tuple[bool, str]:
    previous = paths.MIHOMO_BIN + ".previous"
    kept = os.path.exists(paths.MIHOMO_BIN)
    if kept:
        shutil.copy2(paths.MIHOMO_BIN, previous)
    _mihomo.place(new_binary)
    if host.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active":
        if kept:
            os.remove(previous)
        return True, f"mihomo {version} is installed; it runs from the next start of mihomo"
    r = host.service_action("mihomo", "restart", log)
    if r.returncode == 0 and _mihomo.wait_up(settings):
        if kept:
            os.remove(previous)
        return True, f"mihomo {version} is installed and running"
    why = host.journal("mihomo", 20)
    if not kept:
        return False, f"mihomo {version} did not come up. Recent log:\n{why}"
    os.replace(previous, paths.MIHOMO_BIN)
    r = host.service_action("mihomo", "restart", log)
    back = r.returncode == 0 and _mihomo.wait_up(settings)
    return False, (f"mihomo {version} did not come up, so {current or 'the binary from before'} "
                   f"was put back" + (" and runs again" if back else ", which does not come up either")
                   + f". Recent log of the failed start:\n{why}")


def upgrade(store, log=print) -> tuple[bool, str]:
    """Put this version's code into effect on a host where another version of exitwarden is
    deployed, as after running the install.sh of a later one: write the units again, restart the
    services that run exitwarden's code (the panel and the kill switch's watchdog), and apply the
    config, which this version may render differently. Returns the result of the apply."""
    from . import apply
    deployed = installed.deployed_version() or "an earlier version"
    log(f"exitwarden {deployed} is deployed and this is {__version__}: putting it into effect")
    install_services_with_timer(store.data.get("sub_interval_hours", 12), log)
    host.service_action("exitwarden-web", "restart", log)
    if os.path.exists(paths.GUARD_SERVICE):
        host.service_action("exitwarden-guard", "try-restart", log)
    ok, msg = apply.apply_config(store, log=log)
    if ok:
        installed.set_deployed_version(__version__)
    return ok, msg
