"""The harness of the tests: it keeps the package under test away from the machine it runs on.

Test modules import this module before they import anything from `exitwarden`. Importing it sets
up, once for the run:

* a private scratch directory, removed at exit. Its `tmp` has mode 1777, like /tmp, and is where
  `tempfile` creates its files, so a mode change by the code under test shows;
* EXITWARDEN_DIR and EXITWARDEN_LOG_DIR pointing into the scratch directory before the package is
  imported, because `store` and `log` read them at import;
* every location in `exitwarden.paths` redirected into the scratch directory, the kernel's IPv4
  settings to a `conf` directory that holds `all`, `default`, `lo` and `eth0`, and the IPv4
  routing table and the TUN device node to files that do not exist;
* `host.run` answering commands instead of running them: a command is recorded in HOST_CALLS and
  gets the answer "not available". That covers systemctl, journalctl, ip, sysctl, modprobe, git,
  nft and systemd-run, and any other program of the host; only a program that is named by its
  absolute path inside the scratch directory is run;
* `controller.request` raising, until a test installs a fake controller;
* `controller.select_exit` asking the controller once, without a pause;
* the requests that health sends through mihomo's proxy port (`health._fetch_through_proxy`)
  failing, and the system resolver (`health.system_lookup`) and the STUN lookup
  (`health.stun_exit_ip`) answering nothing, until a test installs a stand-in: the host may run
  a proxy of its own on that port;
* `deploy.spawn_uninstall` refusing, until a test installs a stand-in: it starts a process, and
  that process would uninstall from the real locations of the host.

TestCase is the base class of the tests. Every test starts with the scratch directories for the
host's files empty, apart from that `conf` directory, and with HOST_CALLS empty. After every test, whatever the test replaced is put
back, and the test fails if a module of the package, the package's logger or the mode of the
scratch `tmp` is not as it was before the test.
"""

import atexit
import copy
import itertools
import logging
import os
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

try:
    import yaml as pyyaml
except ImportError:
    pyyaml = None

REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

ROOT = os.path.realpath(tempfile.mkdtemp(prefix="exitwarden-test-"))
atexit.register(shutil.rmtree, ROOT, True)
# The directories that stand in for those of the host: /etc/exitwarden, /var/log/exitwarden,
# /etc/mihomo, /etc/systemd/system, /opt, /proc/sys/net/ipv4, and one for single files such as
# /usr/local/bin/mihomo.
_HOST_DIRS = ("state", "log", "mihomo", "systemd", "opt", "ipv4", "misc")
for _name in _HOST_DIRS + ("tmp",):
    os.mkdir(os.path.join(ROOT, _name))
TMP = os.path.join(ROOT, "tmp")
os.chmod(TMP, 0o1777)
os.environ["EXITWARDEN_DIR"] = os.path.join(ROOT, "state")
os.environ["EXITWARDEN_LOG_DIR"] = os.path.join(ROOT, "log")
tempfile.tempdir = TMP

from exitwarden import controller, deploy, health, host, log, paths, store  # noqa: E402
from exitwarden import settings as settings_table  # noqa: E402

if os.path.dirname(os.path.dirname(os.path.realpath(store.__file__))) != REPO:
    raise RuntimeError("the exitwarden package that was imported is %s, not the one next to the tests"
                       % os.path.dirname(store.__file__))
if store.STATE_DIR != os.environ["EXITWARDEN_DIR"] or log.DEFAULT_LOG_DIR != os.environ["EXITWARDEN_LOG_DIR"]:
    raise RuntimeError("exitwarden was imported before tests.support, so its state and log directories are "
                       "not the scratch ones; import tests.support first")


def inside_scratch(path):
    """Whether `path` is inside the scratch directory, with symbolic links followed."""
    return os.path.realpath(str(path)).startswith(ROOT + os.sep)


paths.MIHOMO_BIN = os.path.join(ROOT, "misc", "mihomo")            # absent: mihomo is "not installed"
paths.MIHOMO_DIR = os.path.join(ROOT, "mihomo")
paths.MIHOMO_CONFIG = os.path.join(paths.MIHOMO_DIR, "config.yaml")
paths.MIHOMO_SERVICE = os.path.join(ROOT, "systemd", "mihomo.service")
paths.WEBUI_SERVICE = os.path.join(ROOT, "systemd", "exitwarden-web.service")
paths.SUB_SERVICE = os.path.join(ROOT, "systemd", "exitwarden-sub-update.service")
paths.SUB_TIMER = os.path.join(ROOT, "systemd", "exitwarden-sub-update.timer")
paths.GUARD_SERVICE = os.path.join(ROOT, "systemd", "exitwarden-guard.service")
paths.FIREWALL_SERVICE = os.path.join(ROOT, "systemd", "exitwarden-firewall.service")
paths.KILLSWITCH_SERVICE = os.path.join(ROOT, "systemd", "exitwarden-killswitch.service")
paths.INSTALL_DIR = os.path.join(ROOT, "opt", "exitwarden")
paths.CLI_WRAPPER = os.path.join(ROOT, "misc", "exitwarden")
paths.TUN_MODULE_CONF = os.path.join(ROOT, "misc", "exitwarden-tun.conf")
paths.SYSCTL_FILE = os.path.join(ROOT, "misc", "99-exitwarden.conf")
paths.PIHY2_STATE = os.path.join(ROOT, "misc", "pihy2-state.json")
paths.PIHY2_UNITS = (os.path.join(ROOT, "systemd", "pihy2-web.service"),
                     os.path.join(ROOT, "systemd", "pihy2-sub-update.timer"))
paths.IPV4_CONF_DIR = os.path.join(ROOT, "ipv4", "conf")         # see _make_ipv4_conf
paths.IPV4_ROUTES = os.path.join(ROOT, "ipv4", "route")           # absent: no default gateway
paths.TUN_DEVICE_NODE = os.path.join(ROOT, "misc", "tun")         # absent: the host has no TUN device

INTERFACES = ("all", "default", "eth0", "lo")


def _make_ipv4_conf():
    """The kernel's IPv4 settings of a host with the interfaces lo and eth0, as far as exitwarden
    reads them: a directory for each interface and for `all` and `default`, each with the switch
    of ICMP redirects on."""
    for name in INTERFACES:
        os.makedirs(os.path.join(paths.IPV4_CONF_DIR, name))
        with open(os.path.join(paths.IPV4_CONF_DIR, name, "send_redirects"), "w") as f:
            f.write("1\n")

# A location that is added to `paths` and not redirected above stops the run here, before any test.
_PATHS = {name: value for name, value in vars(paths).items() if name.isupper()}
for _name, _value in _PATHS.items():
    for _path in _value if isinstance(_value, tuple) else (_value,):
        if not isinstance(_path, str) or not inside_scratch(_path):
            raise RuntimeError("exitwarden.paths.%s is not redirected into the scratch directory" % _name)

HOST_CALLS = []          # the commands of the current test that were answered instead of run
_real_run = host.run


def _run(cmd, check=False, timeout=60):
    # A name without a directory is looked up on PATH and a relative path depends on the current
    # directory, so only an absolute path can name a program of the scratch directory.
    program = str(cmd[0]) if cmd else ""
    if os.path.isabs(program) and inside_scratch(program):
        return _real_run(cmd, check=check, timeout=timeout)
    HOST_CALLS.append(list(cmd))
    return subprocess.CompletedProcess(cmd, 1, "", "not available in the test run")


def _no_controller(*args, **kwargs):
    raise OSError("no mihomo controller in the test run")


_select_exit = controller.select_exit


def _select_exit_once(settings, attempts=1, pause=0):
    return _select_exit(settings, attempts, pause)


def _no_spawn_uninstall(*args, **kwargs):
    raise AssertionError("deploy.spawn_uninstall starts a process on the host; a test that needs it "
                         "installs a stand-in")


def _no_proxy_port(*args, **kwargs):
    raise OSError("no mihomo proxy port in the test run")


def _no_lookup(*args, **kwargs):
    return "", "no resolver in the test run"


_STAND_INS = ((host, "run", _run), (controller, "request", _no_controller),
              (controller, "select_exit", _select_exit_once), (deploy, "spawn_uninstall", _no_spawn_uninstall),
              (health, "_fetch_through_proxy", _no_proxy_port), (health, "system_lookup", _no_lookup),
              (health, "stun_exit_ip", _no_lookup))
# The functions the stand-ins replace, by "module.name", for a test that runs one against a server
# of its own on a loopback port.
REAL = {}
for _module, _name, _stand_in in _STAND_INS:
    REAL[f"{_module.__name__}.{_name}"] = getattr(_module, _name)
    setattr(_module, _name, _stand_in)


def _protection_gaps():
    """The names of what is not as set up above."""
    gaps = ["%s.%s" % (module.__name__, name) for module, name, stand_in in _STAND_INS
            if getattr(module, name) is not stand_in]
    gaps += ["exitwarden.paths.%s" % name for name, value in _PATHS.items() if getattr(paths, name) != value]
    if tempfile.tempdir != TMP:
        gaps.append("tempfile.tempdir")
    return gaps


# ---------------------------------------------------------------- what the tests share
needs_pyyaml = unittest.skipUnless(pyyaml, "PyYAML is not installed")

_serial = itertools.count()
_which = shutil.which


def tmp_path(suffix=""):
    """A fresh file path in the scratch `tmp`; nothing is created."""
    return os.path.join(TMP, "f%d%s" % (next(_serial), suffix))


def settings(**changes):
    """The default settings with a controller secret, and with `changes` applied."""
    result = dict(settings_table.defaults(), secret="x")
    result.update(changes)
    return result


def node(**changes):
    """A hysteria2 node, with `changes` applied. Its name holds a comma, which cannot appear in
    the comma-separated rule lines of the generated config."""
    result = {"id": "f1", "type": "hysteria2", "name": "US, Los Angeles 01", "server": "f.example.com",
              "port": 443, "password": "p"}
    result.update(changes)
    return result


def two_nodes():
    """Two nodes, the smallest set for which the generated config has an AUTO group."""
    return [node(id="a1", name="one"), node(id="a2", name="two", server="g.example.com")]


def pihy2_state():
    """The state of a pi-hy2 installation: a node, an exit chained to it, a subscription, a rule
    for the exit, settings that differ from the defaults, and a panel password in plain text."""
    return {
        "version": 1,
        "nodes": [{"id": "n1", "type": "hysteria2", "name": "tokyo", "server": "jp.example.com", "port": 443,
                   "password": "node-pass"},
                  {"id": "n2", "type": "socks5", "name": "home", "server": "res.example.com", "port": 1080,
                   "dialer_proxy": "n1"}],
        "subscriptions": [{"id": "s1", "name": "sub", "url": "https://sub.example.com/x", "count": 0,
                           "updated": ""}],
        "rules": [{"value": "example.org", "type": "auto", "policy": "NODE", "node": "n2"}],
        "settings": {"mixed_port": 7891, "gateway_mode": True, "final": "DIRECT", "default_up": "50 Mbps",
                     "secret": "pihy2-secret"},
        "webui": {"port": 9090, "bind": "0.0.0.0", "password": "plain-pass"},
        "active": "n2", "sub_interval_hours": 6, "_seq": 2, "_subseq": 1,
    }


def which_with_nft(name, *args, **kwargs):
    """A stand-in for shutil.which on a host that has nft installed as /usr/sbin/nft."""
    return "/usr/sbin/nft" if name == "nft" else _which(name, *args, **kwargs)


# ---------------------------------------------------------------- the base class
_MISSING = object()


class _LoopbackServer(ThreadingHTTPServer):

    def server_bind(self):
        # HTTPServer.server_bind also looks up the host name of its address, and that lookup asks
        # the name service of the machine.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def _empty(directory):
    os.makedirs(directory, exist_ok=True)
    with os.scandir(directory) as entries:
        for entry in list(entries):
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            else:
                os.remove(entry.path)


def _contents(value):
    try:
        return copy.deepcopy(value)
    except Exception:                     # something in it cannot be copied: its own entries will do
        return copy.copy(value)


def _package_state():
    """Every attribute of the imported modules of the package; a dict, list or set comes with a
    copy of its contents."""
    state = {}
    for name, module in list(sys.modules.items()):
        if module is None or not (name == "exitwarden" or name.startswith("exitwarden.")):
            continue
        for attribute, value in list(vars(module).items()):
            if not attribute.startswith("__"):
                state[module, attribute] = (value, _contents(value) if isinstance(value, (dict, list, set))
                                            else None)
    return state


def _put_back(before):
    """Undo what has changed on the package's modules since `before`; returns the names of what
    had changed."""
    changed = []
    for (module, attribute), (value, contents) in before.items():
        if vars(module).get(attribute, _MISSING) is not value:
            setattr(module, attribute, value)
            changed.append("%s.%s" % (module.__name__, attribute))
        elif contents is not None and value != contents:
            value.clear()
            if isinstance(value, list):
                value.extend(contents)
            else:
                value.update(contents)
            changed.append("contents of %s.%s" % (module.__name__, attribute))
    return changed


class TestCase(unittest.TestCase):
    """Base class of the tests; the module docstring says what it guarantees."""

    def setUp(self):
        super().setUp()
        gaps = _protection_gaps()
        if gaps:
            self.fail("the harness is not in place: " + ", ".join(gaps))
        for name in _HOST_DIRS:
            _empty(os.path.join(ROOT, name))
        _make_ipv4_conf()
        del HOST_CALLS[:]
        logger = logging.getLogger("exitwarden")
        # Cleanups run last-added first, so this one runs when every replacement that the test
        # made with patch() has been undone, and it runs also when the setUp of a subclass fails.
        self.addCleanup(self._put_back_what_is_left, _package_state(), list(logger.handlers), logger.level)

    def _put_back_what_is_left(self, package_state, handlers, level):
        left = _put_back(package_state)
        logger = logging.getLogger("exitwarden")
        if (logger.handlers, logger.level) != (handlers, level):
            for handler in [h for h in logger.handlers if h not in handlers]:
                handler.close()
            logger.handlers[:] = handlers
            logger.setLevel(level)
            left.append("handlers or level of the exitwarden logger")
        mode = stat.S_IMODE(os.stat(TMP).st_mode)
        if mode != 0o1777:
            os.chmod(TMP, 0o1777)
            left.append("mode %o on the shared temporary directory" % mode)
        if left:
            self.fail("the test changed and did not restore: " + ", ".join(left))

    def check(self, name, condition, detail=""):
        """Assert `condition` as the sub-test `name`. A check that fails is reported with `detail`,
        and the checks after it still run."""
        with self.subTest(name):
            self.assertTrue(condition, detail or None)

    def patch(self, target, name, value):
        """Replace the attribute `name` of `target` by `value` until the test ends."""
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def patch_dict(self, target, values=()):
        """Put `values` into the dict `target` until the test ends; every other change the test
        makes to `target` is undone with them."""
        patcher = mock.patch.dict(target, values)
        patcher.start()
        self.addCleanup(patcher.stop)

    def serve_http(self, handler):
        """Run an HTTP server with the request handler class `handler` on a free loopback port
        until the test ends; returns the port."""
        server = _LoopbackServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        # The poll interval is how long the shutdown at the end of the test can take.
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.shutdown)
        return server.server_address[1]
