#!/usr/bin/env python3
"""Give a lab machine the system directories of an installed host, as its own.

    hostfs.py MACHINE_DIR NAMESERVER

Run inside the machine's mount namespace. Afterwards /etc, /usr/local, /opt, /var/log, /root and
/run are private to the machine and writable, so software under test installs to its real paths
(/etc/exitwarden, /etc/systemd/system, /usr/local/bin, /opt, ...) without the host seeing any of it.

/etc becomes a tmpfs that shows the host's entries (bound read-only by the sandbox) except the
ones a machine has to own: its name, its resolver, its units, and the directories of the software
under test. Those start out as on a freshly installed system.
"""

import ctypes
import os
import sys

MS_BIND, MS_REC = 4096, 16384
OWN = {"mihomo", "exitwarden", "pihy2", "systemd", "modules-load.d", "sysctl.d", "resolv.conf", "hosts",
       "hostname", "nsswitch.conf"}

_libc = ctypes.CDLL(None, use_errno=True)


def mount(source: str, target: str, kind=None, flags: int = 0, data=None) -> None:
    code = _libc.mount(source.encode(), target.encode(), kind.encode() if kind else None,
                       ctypes.c_ulong(flags), data.encode() if data else None)
    if code != 0:
        number = ctypes.get_errno()
        raise OSError(number, f"mount {source} on {target}: {os.strerror(number)}")


def write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def main(machine_dir: str, nameserver: str) -> None:
    host_etc = os.path.join(machine_dir, "host-etc")
    os.makedirs(host_etc)
    mount("/etc", host_etc, flags=MS_BIND | MS_REC)
    mount("tmpfs", "/etc", "tmpfs", data="mode=755")
    for name in sorted(os.listdir(host_etc)):
        if name in OWN:
            continue
        source, target = os.path.join(host_etc, name), os.path.join("/etc", name)
        if os.path.islink(source):
            os.symlink(os.path.normpath(os.path.join("/etc", os.readlink(source))), target)
        elif os.path.isdir(source):
            os.mkdir(target)
            mount(source, target, flags=MS_BIND | MS_REC)
        else:
            open(target, "w").close()
            mount(source, target, flags=MS_BIND)
    for directory in ("systemd/system", "modules-load.d", "sysctl.d"):
        os.makedirs(os.path.join("/etc", directory))
    write("/etc/hostname", os.path.basename(machine_dir) + "\n")
    write("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n")
    write("/etc/resolv.conf", f"nameserver {nameserver}\n")
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files dns\nservices: files\n"
                                "protocols: files\nnetworks: files\n")
    for directory in ("/usr/local", "/opt", "/var/log", "/root", "/run"):
        mount("tmpfs", directory, "tmpfs", data="mode=755")
    for directory in ("/usr/local/bin", "/usr/local/sbin"):
        os.mkdir(directory)
    try:
        mount("sysfs", "/sys", "sysfs")          # so that /sys/class/net lists this machine's interfaces
    except OSError:
        pass


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
