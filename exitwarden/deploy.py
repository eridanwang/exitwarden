"""What is installed on the host besides the mihomo binary and its config, and taking it away
again: the systemd units of mihomo and of the panel, the subscription timer, the uninstall, and
the update of an installation.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys

from . import host, killswitch, paths
from . import mihomo as _mihomo          # update() has a parameter named mihomo
from .log import get_logger

_log = get_logger("deploy")


def install_services(log=print) -> None:
    """Write the systemd units of mihomo and of the panel (exitwarden-web), and reload systemd."""
    # A mihomo.service that is not exitwarden's (the user's or the distribution's) is copied to
    # mihomo.service.exitwarden-bak before it is overwritten; uninstall removes only the unit
    # written here and, unless it purges, puts that copy back. The unit written here is told
    # apart by the word "exitwarden", which its line "Description=mihomo (exitwarden)" carries.
    if os.path.exists(paths.MIHOMO_SERVICE):
        try:
            with open(paths.MIHOMO_SERVICE, encoding="utf-8", errors="ignore") as f:
                existing = f.read()
            bak = paths.MIHOMO_SERVICE + ".exitwarden-bak"
            if "exitwarden" not in existing and not os.path.exists(bak):
                shutil.copy2(paths.MIHOMO_SERVICE, bak)
                log(f"Backed up the existing mihomo.service to {bak}")
        except OSError:
            pass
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
    # Hardening is moderate. The panel runs as root and is exposed to the LAN, but it has to call
    # systemctl and sysctl and write under /etc, so only options that leave those alone are set:
    # NoNewPrivileges (no gaining of privileges) and PrivateTmp (temporary files of its own).
    # ProtectHome would block a development deployment run from /home, and
    # ProtectKernelTunables would make sysctl -w fail.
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
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
""")
    host.run(["systemctl", "daemon-reload"])
    log("Wrote the systemd units")


def install_services_with_timer(hours: int = 12, log=print) -> None:
    install_services(log)
    install_sub_timer(hours, log)


def install_sub_timer(hours: int = 12, log=print) -> None:
    """Write the service and the timer that update the subscriptions every `hours` hours, then
    enable and start the timer."""
    py = sys.executable or "/usr/bin/python3"
    pkg = host.package_dir()
    host.write_text(paths.SUB_SERVICE, f"""[Unit]
Description=exitwarden subscription update
After=network-online.target mihomo.service

[Service]
Type=oneshot
WorkingDirectory={pkg}
Environment=PYTHONPATH={pkg}
ExecStart={py} -m exitwarden sub update all --apply
""")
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


def uninstall(purge: bool = False, log=print) -> None:
    from . import apply
    # The kill switch goes first: a host must not stay blocked by a firewall table whose proxy is gone.
    killswitch.sync({"kill_switch": False}, log)
    for svc in ("exitwarden-sub-update.timer", "exitwarden-web", "mihomo"):
        host.service_action(svc, "disable", log)
        host.service_action(svc, "stop", log)
    for path in (paths.MIHOMO_SERVICE, paths.WEBUI_SERVICE, paths.SUB_SERVICE, paths.SUB_TIMER):
        if not os.path.exists(path):
            continue
        # mihomo.service is removed only if exitwarden wrote it; a unit that is the user's or the
        # distribution's stays in place.
        if path == paths.MIHOMO_SERVICE:
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    is_ours = "exitwarden" in f.read()
            except OSError:
                is_ours = True
            if not is_ours:
                log("mihomo.service was not written by exitwarden and is left in place")
                continue
        os.remove(path)
        bak = path + ".exitwarden-bak"
        if os.path.exists(bak):
            if purge:
                # A purge deletes everything, so the user's own unit is not put back: the binary
                # and config its ExecStart points to are deleted further down, and the unit would
                # only be left dangling and failed. Its backup is deleted.
                try:
                    os.remove(bak)
                except OSError:
                    pass
            else:
                try:                         # without purge the user's own unit is put back
                    os.replace(bak, path)
                    log(f"Restored the unit that exitwarden had replaced: {path}")
                except OSError:
                    pass
    # Without purge the config.yaml that was backed up when exitwarden took over is put back;
    # otherwise a config the user keeps by hand would still be the generated one afterwards.
    apply.config_loaded()                 # there is no pending restart to remember any more
    cfg_bak = paths.MIHOMO_CONFIG + ".exitwarden-bak"
    if not purge and os.path.exists(cfg_bak):
        try:
            os.replace(cfg_bak, paths.MIHOMO_CONFIG)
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
    apply.set_ip_forward(False, log)      # only the sysctl file goes; the running values stay
    host.run(["systemctl", "daemon-reload"])
    if purge:
        from .store import STATE_DIR
        # The CLI wrapper goes too, or the `exitwarden` command would outlive the purge and point
        # at a deleted installation. /etc/modules-load.d/tun.conf is not removed: it may be the
        # host's own or needed by another VPN, and exitwarden keeps its entry in its own file.
        for path in (paths.MIHOMO_BIN, paths.CLI_WRAPPER):
            if os.path.exists(path):
                os.remove(path)
        shutil.rmtree(paths.MIHOMO_DIR, ignore_errors=True)
        shutil.rmtree(STATE_DIR, ignore_errors=True)  # the state in /etc/exitwarden
        # The standard installation directory /opt/exitwarden goes as well, and last: the modules
        # are already in memory, so deleting the source does not disturb this run. Only
        # INSTALL_DIR is removed, never a git checkout that exitwarden is run from directly.
        shutil.rmtree(paths.INSTALL_DIR, ignore_errors=True)
    log("Uninstalled"
        + (" (with the binary, the config, the state and the installation directory)" if purge
           else " (the state in /etc/exitwarden is kept for a later reinstall)")
        + ". Note: the running values of net.ipv4.ip_forward and rp_filter are not changed back, "
        "so that Docker and other software are not affected. To reset them, reboot or use "
        "sysctl -w.")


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


def update(log=print, mihomo: bool = True, code: bool = False) -> tuple[bool, str]:
    """Update the installation. With `mihomo`, run mihomo.install, which keeps a binary that works
    and installs one otherwise. With `code`, and only if INSTALL_DIR is a git repository, copy it
    to INSTALL_DIR + ".bak" and then run `git pull --ff-only`. Returns (ok, message).

    Updating its own code is risky for a tool that runs as root and manages the host's network,
    so it is done only in a git repository and only after the copy that allows going back."""
    if mihomo:
        try:
            ver = _mihomo.install(log=log)  # keeps a working binary; else download, verify, install
            log(f"mihomo: {ver}")
        except Exception as e:
            _log.exception("Updating mihomo failed")
            return False, f"Updating mihomo failed: {e}"
    if code:
        if not os.path.isdir(os.path.join(paths.INSTALL_DIR, ".git")):
            return True, ("Code update skipped: the installation directory is not a git "
                          "repository. To update the code, run install.sh from the version "
                          "you want.")
        bak = paths.INSTALL_DIR + ".bak"
        try:
            shutil.rmtree(bak, ignore_errors=True)
            shutil.copytree(paths.INSTALL_DIR, bak)  # the copy to go back to if the pull goes wrong
            try:
                # Root only: fixtures or credentials that someone put in the code directory must
                # not become readable by everyone through the copy.
                os.chmod(bak, 0o700)
            except OSError:
                pass
        except OSError as e:
            return False, f"Could not back up the installation directory for the code update: {e}"
        r = host.run(["git", "-C", paths.INSTALL_DIR, "pull", "--ff-only"], timeout=120)
        if r.returncode != 0:
            return False, f"The code update failed in git pull: {(r.stderr or r.stdout).strip()}"
        log("Code updated; restart the services to put it into effect: "
            "systemctl restart exitwarden-web mihomo")
    return True, "Update complete"
