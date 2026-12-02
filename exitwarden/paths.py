"""The fixed locations exitwarden uses on the host: mihomo's binary, directory and unit,
exitwarden's own units and system files, the installation directory, the state file and units of a
pi-hy2 installation, and the places of the kernel it looks at: the IPv4 settings of the
interfaces, the IPv4 routing table and the TUN device.

Other modules read them as attributes of this module at the time of use (`paths.MIHOMO_BIN`),
never through a default argument or a constant of their own, so that the regression suite and the
network lab can point them somewhere else.
"""

from __future__ import annotations

import os


MIHOMO_BIN = "/usr/local/bin/mihomo"
MIHOMO_DIR = "/etc/mihomo"
MIHOMO_CONFIG = os.path.join(MIHOMO_DIR, "config.yaml")
MIHOMO_SERVICE = "/etc/systemd/system/mihomo.service"
WEBUI_SERVICE = "/etc/systemd/system/exitwarden-web.service"
INSTALL_DIR = "/opt/exitwarden"
CLI_WRAPPER = "/usr/local/bin/exitwarden"      # the `exitwarden` command, written by install.sh
# exitwarden's own file for loading the tun module at boot. Its name never collides with the
# host's /etc/modules-load.d/tun.conf, so uninstalling removes only this file and not a tun entry
# that another VPN depends on.
TUN_MODULE_CONF = "/etc/modules-load.d/exitwarden-tun.conf"

SYSCTL_FILE = "/etc/sysctl.d/99-exitwarden.conf"
# The kernel's IPv4 settings: a directory for each interface, and `all` and `default`. Gateway mode
# turns ICMP redirects off in every one of them; next to them is the switch of IP forwarding.
IPV4_CONF_DIR = "/proc/sys/net/ipv4/conf"
# The kernel's main IPv4 routing table, where the default gateway is found.
IPV4_ROUTES = "/proc/net/route"
# The device node of the kernel's TUN driver, without which mihomo cannot make its TUN device.
TUN_DEVICE_NODE = "/dev/net/tun"
SUB_SERVICE = "/etc/systemd/system/exitwarden-sub-update.service"
SUB_TIMER = "/etc/systemd/system/exitwarden-sub-update.timer"
GUARD_SERVICE = "/etc/systemd/system/exitwarden-guard.service"
FIREWALL_SERVICE = "/etc/systemd/system/exitwarden-firewall.service"
# The firewall's unit as exitwarden 0.4.0 and earlier named it, after the kill switch. A host that
# such a version deployed has it; loading or removing the firewall takes it away.
KILLSWITCH_SERVICE = "/etc/systemd/system/exitwarden-killswitch.service"

# pi-hy2 is the tool exitwarden is derived from. Its state file has the layout that
# migrate_state reads, so an installation can be carried over. Both tools manage the one mihomo
# service of a host, which is why they cannot be deployed side by side.
PIHY2_STATE = "/etc/pihy2/state.json"
PIHY2_UNITS = ("/etc/systemd/system/pihy2-web.service",
               "/etc/systemd/system/pihy2-sub-update.timer")
