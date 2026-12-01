#!/usr/bin/env python3
"""Give a lab machine the system directories of an installed host, as its own.

    hostfs.py MACHINE_DIR NAMESERVER CA_FILE

Run inside the machine's mount namespace. Afterwards /etc, /usr/local, /opt, /var/log, /root and
/run are private to the machine and writable, so software under test installs to its real paths
(/etc/exitwarden, /etc/systemd/system, /usr/local/bin, /opt, ...) without the host seeing any of it.

/etc becomes a tmpfs that shows the host's entries (bound read-only by the sandbox) except the
ones a machine has to own: its name, its resolver, its units, the directories of the software
under test, and /etc/ssl. Those start out as on a freshly installed system. /etc/ssl is a copy of
the host's, whose certs/ca-certificates.crt holds the host's trusted certificates followed by the
certificate in CA_FILE: Python, curl and Go programs such as mihomo read that file, so they trust
what the lab serves over HTTPS.
"""

import ctypes
import os
import shutil
import sys

MS_BIND, MS_REC = 4096, 16384
OWN = {"mihomo", "exitwarden", "pihy2", "systemd", "modules-load.d", "sysctl.d", "resolv.conf", "hosts",
       "hostname", "nsswitch.conf", "ssl"}
BUNDLE = "certs/ca-certificates.crt"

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


def copy_tree(source: str, target: str) -> None:
    """Copy a directory with its links as links. A directory this process may not read, such as
    /etc/ssl/private, is made empty and readable by its owner only."""
    readable = os.access(source, os.R_OK | os.X_OK)
    os.mkdir(target, 0o755 if readable else 0o700)
    for name in sorted(os.listdir(source)) if readable else []:
        old, new = os.path.join(source, name), os.path.join(target, name)
        if os.path.islink(old):
            os.symlink(os.readlink(old), new)
        elif os.path.isdir(old):
            copy_tree(old, new)
        elif os.access(old, os.R_OK):
            shutil.copyfile(old, new)


def own_ssl(host_ssl: str, ca_file: str) -> None:
    """/etc/ssl as a copy of the host's, with the lab's CA added to the bundle of trusted
    certificates."""
    bundle = os.path.join("/etc/ssl", BUNDLE)
    if os.path.isdir(host_ssl):
        copy_tree(host_ssl, "/etc/ssl")
    os.makedirs(os.path.dirname(bundle), exist_ok=True)
    trusted = ""
    if os.path.isfile(os.path.join(host_ssl, BUNDLE)):
        with open(os.path.join(host_ssl, BUNDLE), encoding="utf-8") as f:
            trusted = f.read()
    if trusted and not trusted.endswith("\n"):
        trusted += "\n"
    with open(ca_file, encoding="utf-8") as f:
        lab_ca = f.read()
    if os.path.lexists(bundle):
        os.remove(bundle)
    write(bundle, trusted + lab_ca)


def main(machine_dir: str, nameserver: str, ca_file: str) -> None:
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
    own_ssl(os.path.join(host_etc, "ssl"), ca_file)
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
    main(sys.argv[1], sys.argv[2], sys.argv[3])
