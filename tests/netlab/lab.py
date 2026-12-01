"""The lab's machines and their wiring.

    client 192.168.1.60 --+                                                      +-- node-a 11.0.1.10
                          +-- router 192.168.1.1 | 11.0.0.2 ---- 11.0.0.1 inet --+-- node-b 11.0.1.11
    pi     192.168.1.50 --+   (bridge, NAT, DNS)                (sites, DNS)     +-- exit   11.0.3.20
                                                                                 +-- remote 11.0.6.20

`pi` is the machine under test: a host on a home network, with its own system directories, where
exitwarden gets installed. `client` is another device on that network. `router` is the home
router: it switches the home network, forwards to the internet with source NAT, forwards the port
FORWARDED_PORT of its public address to the pi, and answers DNS. `inet` is the internet: the
sites, the public and the domestic resolvers, DNS over HTTPS at the addresses of exitwarden's
default DNS servers, the services that exitwarden's defaults name (SERVICES) under their names,
GitHub as far as installing mihomo needs it, a download mirror, an NTP address, a STUN server, an
office network and the Cloudflare Tunnel edge addresses, all served by services.py, which logs
every request with the address it came from. `node-a` and `node-b` are proxy nodes: mihomo with
one listener per protocol and transport (see PORTS). `exit` is a plain SOCKS5/HTTP proxy for
chained exits. `remote` is a machine on the internet that connects to the home network.

The lab has a CA of its own, made when the lab starts (make_tls), and one certificate signed by it
for every name and address that it serves over HTTPS. The pi trusts that CA through its own
/etc/ssl (see hostfs.py); no other machine does.

Seen from the internet, everything that leaves the home network directly comes from HOME, the
router's public address (or, over IPv6, from an address in HOME6). Traffic that went through a
node comes from the node's address. That difference is what the scenarios assert on.

A machine is a set of namespaces (network, mount, UTS) kept alive by a sleeping process; commands
run in it through nsenter with a clean environment and without a terminal. The machines share one
PID namespace, so a process is stopped by its PID, never by its name.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
LAB = "/tmp/lab"

ROUTER, PI, CLIENT = "192.168.1.1", "192.168.1.50", "192.168.1.60"
HOME, ISP = "11.0.0.2", "11.0.0.1"
HOME6 = "2001:db8:1:"                       # prefix of the home network's IPv6 addresses
ROUTER6, PI6, CLIENT6 = "2001:db8:1::1", "2001:db8:1::50", "2001:db8:1::60"
SITE, SITE6 = "11.0.2.50", "2001:db8:2::50"
RESOLVER = "11.0.2.53"
DOMESTIC = ("223.5.5.5", "119.29.29.29")    # the resolvers exitwarden uses for direct traffic by default
DOH = ("1.1.1.1", "8.8.8.8")                # the DNS-over-HTTPS servers of exitwarden's default settings
EDGE = ("198.41.192.167", "198.41.200.13")  # Cloudflare Tunnel edge addresses
EDGE_US = "198.41.218.10"                   # an edge address of Cloudflare's US region
OFFICE = "11.0.5.80"                        # a network that may bypass the proxy (route_exclude)
STUN_PORT = 19302                           # the port of exitwarden's default STUN server
LAN_NAME, LAN_HOST = "printer.lan", "192.168.1.77"   # a name of the home network
NODE_A, NODE_B, EXIT = "11.0.1.10", "11.0.1.11", "11.0.3.20"
REMOTE = "11.0.6.20"                        # a machine on the internet
FORWARDED_PORT = 8022                       # the router forwards this port of HOME to the same port of the pi
# Hosts that exitwarden's defaults and its installation of mihomo name, each at an address of its
# own: the test URLs of the kill switch, the exit IP service, GitHub's releases (the download, the
# object host it redirects to, the API) and a download mirror, as github_mirror names one.
OBJECT_HOST = "release-assets.githubusercontent.com"     # where GitHub redirects a release download
SERVICES = {
    "www.gstatic.com": "11.0.4.1",
    "cp.cloudflare.com": "11.0.4.2",
    "api.ipify.org": "11.0.4.3",
    "github.com": "11.0.4.10",
    OBJECT_HOST: "11.0.4.11",
    "api.github.com": "11.0.4.12",
    "mirror.test": "11.0.4.20",
}
MIRROR = "https://mirror.test/"
# What the lab's server certificate covers: every name and address that it serves over HTTPS.
TLS_NAMES = ("site.test", "sub.test", "hook.test", "hooks.test", *SERVICES)
TLS_ADDRESSES = (SITE, *DOH)
NODE_PASSWORD = "lab-secret"
NODE_UUID = "11111111-2222-3333-4444-555555555555"
NODE_NAME = "node.test"                     # the name in the certificate each node makes for itself
# The listeners of a node. The ones with TLS present a self-signed certificate, so a client has to
# skip certificate verification.
PORTS = {"ss": 8388, "vmess": 10001, "vmess-ws": 10002, "vless": 10003, "vless-ws": 10004,
         "trojan": 10005, "trojan-ws": 10006, "hysteria2": 10007, "tuic": 10008, "vmess-grpc": 10010,
         "vless-xhttp": 10011}
WS_PATH = {"vmess-ws": "/vm", "vless-ws": "/vl", "trojan-ws": "/tj"}
XHTTP_PATH = "/xh"
GRPC_SERVICE = "lab"
PANEL_PASSWORD = "lab-panel-password"
PANEL = f"http://{PI}:8088"

NAMES = {
    "default": {"A": [SITE]},
    "names": {
        "v6.test": {"A": [SITE], "AAAA": [SITE6]},
        "node-a.test": {"A": [NODE_A]},
        "node-b.test": {"A": [NODE_B]},
        "exit.test": {"A": [EXIT]},
        "argotunnel.com": {"A": list(EDGE)},
        "region1.v2.argotunnel.com": {"A": [EDGE[0]]},
        "region2.v2.argotunnel.com": {"A": [EDGE[1]]},
        LAN_NAME: {"A": [LAN_HOST]},
        **{name: {"A": [address]} for name, address in SERVICES.items()},
    },
}


class LabError(RuntimeError):
    pass


def make_tls(folder: str) -> dict:
    """The lab's CA, and a certificate for TLS_NAMES and TLS_ADDRESSES signed by it, with their
    keys, made by openssl in `folder`. The extensions are the ones that Python's strict
    verification and Go's want. Returns the paths: {"ca", "cert", "key"}."""
    os.makedirs(folder)
    path = {name: os.path.join(folder, name + ".pem") for name in ("ca", "ca-key", "cert", "key", "request")}
    config = os.path.join(folder, "openssl.cnf")
    names = [f"DNS:{name}" for name in TLS_NAMES] + [f"IP:{address}" for address in TLS_ADDRESSES]
    with open(config, "w", encoding="utf-8") as f:
        f.write("[req]\ndistinguished_name = name\n[name]\n"
                "[ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n"
                "[server]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
                "extendedKeyUsage = serverAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"
                f"subjectAltName = {','.join(names)}\n")
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for argv in (["req", "-x509", "-config", config, "-extensions", "ca", *key, "-keyout", path["ca-key"],
                  "-out", path["ca"], "-days", "2", "-subj", "/CN=exitwarden lab CA"],
                 ["req", "-new", "-config", config, *key, "-keyout", path["key"], "-out", path["request"],
                  "-subj", "/CN=lab internet"],
                 ["x509", "-req", "-in", path["request"], "-CA", path["ca"], "-CAkey", path["ca-key"],
                  "-set_serial", str(int.from_bytes(os.urandom(8), "big")), "-days", "2",
                  "-extfile", config, "-extensions", "server", "-out", path["cert"]]):
        result = subprocess.run(["openssl", *argv], capture_output=True, text=True)
        if result.returncode:
            raise LabError(f"openssl {' '.join(argv)}\n{result.stdout}{result.stderr}")
    return {"ca": path["ca"], "cert": path["cert"], "key": path["key"]}


def host(script: str) -> None:
    """Run a shell script in the sandbox's own network namespace, where the links are made."""
    result = subprocess.run(["sh", "-ec", script], capture_output=True, text=True)
    if result.returncode:
        raise LabError(f"{script}\n{result.stdout}{result.stderr}")


class Machine:
    def __init__(self, name: str):
        self.name = name
        self.dir = os.path.join(LAB, name)
        os.makedirs(self.dir)
        self.holder = subprocess.Popen(["unshare", "--net", "--mount", "--uts", "--", "sleep", "infinity"],
                                       stdin=subprocess.DEVNULL)
        self.pid = self.holder.pid
        mine, deadline = os.readlink("/proc/self/ns/net"), time.time() + 10
        while True:
            try:
                with open(f"/proc/{self.pid}/comm") as f:
                    if f.read().strip() == "sleep" and os.readlink(f"/proc/{self.pid}/ns/net") != mine:
                        break
            except OSError:
                pass
            if time.time() > deadline:
                raise LabError(f"machine {name} did not come up")
            time.sleep(0.01)
        self.environment = {
            "PATH": os.path.join(HERE, "fakeinit") + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.sh(f"hostname {name}; ip link set lo up; "
                "sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 "
                "net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0 "
                "net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")

    def command(self, argv: list, env=None) -> list:
        merged = {**self.environment, **(env or {})}
        return (["nsenter", "-t", str(self.pid), "-n", "-m", "-u", "--", "env", "-i"]
                + [f"{k}={v}" for k, v in merged.items()] + list(argv))

    def run(self, argv: list, *, input=None, timeout: float = 120, check: bool = False, env=None):
        result = subprocess.run(self.command(argv, env), input=input, capture_output=True, text=True,
                                timeout=timeout, start_new_session=True)
        if check and result.returncode:
            raise LabError(f"[{self.name}] {' '.join(argv)} -> {result.returncode}\n{result.stdout}{result.stderr}")
        return result

    def sh(self, script: str, **options):
        return self.run(["sh", "-ec", script], check=True, **options)

    def spawn(self, argv: list, log: str, env=None):
        """Start a long-running process in the machine; its output goes to `log` in the machine's directory."""
        with open(os.path.join(self.dir, log), "ab") as f:
            return subprocess.Popen(self.command(argv, env), stdin=subprocess.DEVNULL, stdout=f,
                                    stderr=subprocess.STDOUT, start_new_session=True)

    def python(self, script: str, *args, **options):
        return self.run([sys.executable, "-I", "-B", os.path.join(HERE, script), *args], **options)

    def probe(self, *args, timeout: float = 60) -> dict:
        result = self.python("probe.py", *[str(a) for a in args], timeout=timeout)
        try:
            return json.loads(result.stdout)
        except ValueError:
            return {"ok": False, "stage": "probe", "error": "no result", "detail": result.stdout + result.stderr}

    def log(self, name: str, lines: int = 40) -> str:
        try:
            with open(os.path.join(self.dir, name), encoding="utf-8", errors="replace") as f:
                return "".join(f.readlines()[-lines:])
        except OSError:
            return ""


class Lab:
    def __init__(self, mihomo: str, archive: str, verbose: bool = False):
        """`mihomo` is the pinned release unpacked, `archive` the release as GitHub serves it."""
        self.mihomo = mihomo
        self.archive = archive
        self.verbose = verbose
        self.links = 0
        self.nodes = {}
        self.tls = make_tls(os.path.join(LAB, "tls"))
        self.router, self.inet = Machine("router"), Machine("inet")
        self.node_a, self.node_b, self.exit = Machine("node-a"), Machine("node-b"), Machine("exit")
        self.remote = Machine("remote")
        self.pi, self.client = Machine("pi"), Machine("client")
        self._wire()
        self._serve()
        for machine, address in ((self.node_a, NODE_A), (self.node_b, NODE_B)):
            self.start_node(machine, address)
        self.start_exit()
        self.pi.python("hostfs.py", self.pi.dir, ROUTER, self.tls["ca"], check=True)
        self.pi.sh(f"ln -s {self.mihomo} /usr/local/bin/mihomo")

    # ------------------------------------------------------------------ wiring
    def link(self, a: Machine, a_name: str, b: Machine, b_name: str) -> None:
        self.links += 1
        x, y = f"l{self.links}a", f"l{self.links}b"
        host(f"ip link add {x} type veth peer name {y}; ip link set {x} netns {a.pid}; ip link set {y} netns {b.pid}")
        a.sh(f"ip link set {x} name {a_name}; ip link set {a_name} up")
        b.sh(f"ip link set {y} name {b_name}; ip link set {b_name} up")

    def _wire(self) -> None:
        r, i = self.router, self.inet
        r.sh("ip link add br0 type bridge; ip link set br0 up")
        for machine, port, v4, v6 in ((self.pi, "p-pi", PI, PI6), (self.client, "p-client", CLIENT, CLIENT6)):
            self.link(machine, "eth0", r, port)
            r.sh(f"ip link set {port} master br0")
            machine.sh(f"ip addr add {v4}/24 dev eth0; ip -6 addr add {v6}/64 dev eth0 nodad; "
                       f"ip route add default via {ROUTER}; ip -6 route add default via {ROUTER6}")
        self.link(r, "wan0", i, "home")
        r.sh(f"ip addr add {ROUTER}/24 dev br0; ip -6 addr add {ROUTER6}/64 dev br0 nodad; "
             f"ip addr add {HOME}/30 dev wan0; ip -6 addr add 2001:db8::2/64 dev wan0 nodad; "
             f"ip route add default via {ISP}; ip -6 route add default via 2001:db8::1; "
             "sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; "
             "nft add table ip nat; "
             "nft add chain ip nat postrouting '{ type nat hook postrouting priority 100; }'; "
             f"nft add rule ip nat postrouting oifname wan0 snat to {HOME}; "
             "nft add chain ip nat prerouting '{ type nat hook prerouting priority -100; }'; "
             f"nft add rule ip nat prerouting iifname wan0 tcp dport {FORWARDED_PORT} dnat to {PI}")
        i.sh(f"ip addr add {ISP}/30 dev home; ip -6 addr add 2001:db8::1/64 dev home nodad; "
             f"ip -6 route add {HOME6}:/64 via 2001:db8::2; "
             "sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; "
             + "; ".join(f"ip addr add {a}/32 dev lo" for a in (SITE, RESOLVER, *DOMESTIC, *DOH, *EDGE, EDGE_US,
                                                                  OFFICE, *SERVICES.values()))
             + f"; ip -6 addr add {SITE6}/128 dev lo nodad")
        for machine, port, address in ((self.node_a, "to-node-a", NODE_A), (self.node_b, "to-node-b", NODE_B),
                                       (self.exit, "to-exit", EXIT), (self.remote, "to-remote", REMOTE)):
            gateway = address.rsplit(".", 1)[0] + ".1"
            self.link(machine, "eth0", i, port)
            i.sh(f"ip addr add {gateway} peer {address} dev {port}")
            machine.sh(f"ip addr add {address} peer {gateway} dev eth0; ip route add default via {gateway}")
        # The pi starts out like a freshly installed Debian: reverse-path filtering in loose mode
        # on its interfaces, none forced for all of them, no forwarding.
        self.pi.sh("sysctl -q -w net.ipv4.conf.default.rp_filter=2 net.ipv4.conf.eth0.rp_filter=2")

    def _serve(self) -> None:
        os.makedirs(os.path.join(self.inet.dir, "www"))
        with open(os.path.join(LAB, "names.json"), "w") as f:
            json.dump(NAMES, f)
        common = ["--table", os.path.join(LAB, "names.json")]
        udp = [f"{SITE}:9000:udp", f"[{SITE6}]:9000:udp", f"{SITE}:123:ntp", f"{SITE}:443:quic",
               f"{OFFICE}:9000:office-udp"]
        tcp = []
        for edge in (*EDGE, EDGE_US):
            udp.append(f"{edge}:7844:edge")
            tcp += [f"{edge}:7844:edge", f"{edge}:8443:edge-other-port"]
        options = {"--http": [SITE, f"[{SITE6}]", OFFICE, *SERVICES.values()],
                   "--https": [SITE, *DOH, *SERVICES.values()],
                   "--dns": [RESOLVER, *DOMESTIC, *DOH], "--udp": udp, "--tcp": tcp}
        self.inet.spawn([sys.executable, "-I", "-B", os.path.join(HERE, "services.py"),
                         "--log", self.hit_log(self.inet), "--ready", os.path.join(self.inet.dir, "ready"),
                         "--www", os.path.join(self.inet.dir, "www"), *common,
                         "--cert", self.tls["cert"], "--key", self.tls["key"],
                         "--release", self.archive, "--tampered", self.tampered_flag(),
                         "--stun", f"{SITE}:{STUN_PORT}",
                         *[x for flag, items in options.items() for item in items for x in (flag, item)]],
                        "services.log")
        self.router.spawn([sys.executable, "-I", "-B", os.path.join(HERE, "services.py"),
                           "--log", self.hit_log(self.router), "--ready", os.path.join(self.router.dir, "ready"),
                           *common, "--dns", ROUTER, "--http", ROUTER], "services.log")
        for machine in (self.inet, self.router):
            self.wait(lambda m=machine: os.path.exists(os.path.join(m.dir, "ready")),
                      f"the services of {machine.name}", lambda m=machine: m.log("services.log"))

    def start_node(self, machine: Machine, address: str) -> None:
        """Start (or start again) the proxy node on a machine."""
        home = os.path.join(machine.dir, "home")
        os.makedirs(home, exist_ok=True)
        if not os.path.exists(os.path.join(home, "cert.pem")):
            # mihomo reads certificates only from below its home directory.
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-keyout", os.path.join(home, "key.pem"), "-out", os.path.join(home, "cert.pem"),
                            "-days", "2", "-subj", f"/CN={NODE_NAME}",
                            "-addext", f"subjectAltName=DNS:{NODE_NAME},IP:{address}"],
                           check=True, capture_output=True)
        uuid_users = f"    users:\n      - {{username: lab, uuid: {NODE_UUID}, alterId: 0}}\n"
        vless_users = f"    users:\n      - {{username: lab, uuid: {NODE_UUID}}}\n"
        trojan_users = f"    users:\n      - {{username: lab, password: {NODE_PASSWORD}}}\n"
        tls = "    certificate: cert.pem\n    private-key: key.pem\n"

        def listener(name: str, kind: str, body: str) -> str:
            return f"  - name: {name}\n    type: {kind}\n    listen: 0.0.0.0\n    port: {PORTS[name]}\n{body}"

        config = os.path.join(machine.dir, "config.yaml")
        with open(config, "w") as f:
            f.write(f"""mode: rule
log-level: info
ipv6: true
allow-lan: true
dns:
  enable: true
  ipv6: true
  nameserver:
    - {RESOLVER}
listeners:
""" + listener("ss", "shadowsocks", f"    cipher: aes-256-gcm\n    password: {NODE_PASSWORD}\n    udp: true\n")
                + listener("vmess", "vmess", uuid_users)
                + listener("vmess-ws", "vmess", uuid_users + f"    ws-path: {WS_PATH['vmess-ws']}\n")
                + listener("vmess-grpc", "vmess", uuid_users + f"    grpc-service-name: {GRPC_SERVICE}\n" + tls)
                + listener("vless", "vless", vless_users + tls)
                + listener("vless-ws", "vless", vless_users + f"    ws-path: {WS_PATH['vless-ws']}\n" + tls)
                + listener("vless-xhttp", "vless", vless_users + f"    xhttp-config:\n      path: {XHTTP_PATH}\n" + tls)
                + listener("trojan", "trojan", trojan_users + tls)
                + listener("trojan-ws", "trojan", trojan_users + f"    ws-path: {WS_PATH['trojan-ws']}\n" + tls)
                + listener("hysteria2", "hysteria2", f"    users:\n      lab: {NODE_PASSWORD}\n" + tls)
                + listener("tuic", "tuic", f"    users:\n      {NODE_UUID}: {NODE_PASSWORD}\n"
                                           "    congestion-controller: bbr\n    alpn:\n      - h3\n" + tls)
                + "rules:\n  - MATCH,DIRECT\n")
        self.nodes[machine.name] = machine.spawn([self.mihomo, "-d", home, "-f", config], "mihomo.log")
        self.wait(lambda: all(self.inet.probe("tcp", address, PORTS[name], "--connect-only")["ok"]
                              for name in ("ss", "vmess", "vless-ws", "trojan-ws", "vmess-grpc")),
                  f"the node on {machine.name}", lambda: machine.log("mihomo.log"))

    def restore(self) -> None:
        """Undo what a scenario may have left behind in the lab itself: nodes that are stopped,
        a client that uses the pi as its gateway, and release downloads that deliver another file."""
        for machine, address in ((self.node_a, NODE_A), (self.node_b, NODE_B)):
            if machine.name not in self.nodes or self.nodes[machine.name].poll() is not None:
                self.start_node(machine, address)
        self.client.sh(f"ip route replace default via {ROUTER}")
        self.tamper(False)

    def stop_node(self, machine: Machine) -> None:
        process = self.nodes.pop(machine.name, None)
        if process is not None:
            process.terminate()
            process.wait(timeout=10)

    def start_exit(self) -> None:
        config = os.path.join(self.exit.dir, "config.yaml")
        with open(config, "w") as f:
            f.write(f"""mode: rule
log-level: info
allow-lan: true
mixed-port: 1080
dns:
  enable: true
  nameserver:
    - {RESOLVER}
rules:
  - MATCH,DIRECT
""")
        self.exit.spawn([self.mihomo, "-d", os.path.join(self.exit.dir, "home"), "-f", config], "mihomo.log")
        self.wait(lambda: self.inet.probe("tcp", EXIT, 1080, "--connect-only")["ok"],
                  "the proxy on exit", lambda: self.exit.log("mihomo.log"))

    def tampered_flag(self) -> str:
        """The file whose presence has GitHub's object host and the mirror deliver another file in
        place of every release asset (see services.py)."""
        return os.path.join(self.inet.dir, "tampered")

    def tamper(self, on: bool) -> None:
        """Have the release downloads deliver another file (on), or the release itself (off)."""
        if on:
            open(self.tampered_flag(), "w").close()
        elif os.path.exists(self.tampered_flag()):
            os.remove(self.tampered_flag())

    # ------------------------------------------------------------------ observing
    @staticmethod
    def wait(condition, what: str, context=None, timeout: float = 20, interval: float = 0.2):
        """Wait until `condition()` is true and return its value; LabError after `timeout` seconds."""
        deadline = time.time() + timeout
        while True:
            value = condition()
            if value:
                return value
            if time.time() > deadline:
                raise LabError(f"timed out after {timeout:.0f} s waiting for {what}"
                               + (f"\n{context()}" if context else ""))
            time.sleep(interval)

    @staticmethod
    def hit_log(machine: Machine) -> str:
        return os.path.join(machine.dir, "hits.jsonl")

    def hits(self, since: float = 0.0, machine: Machine | None = None, **match) -> list:
        """Requests the lab's services received at or after `since`, on the internet by default,
        narrowed to the entries whose fields equal the keyword arguments."""
        found = []
        try:
            with open(self.hit_log(machine or self.inet), encoding="utf-8") as f:
                for line in f:
                    entry = json.loads(line)
                    if entry["t"] >= since and all(entry.get(k) == v for k, v in match.items()):
                        found.append(entry)
        except OSError:
            pass
        return found

    def direct(self, since: float = 0.0, **match) -> list:
        """Requests that reached the internet straight from the home network since `since`."""
        return [h for h in self.hits(since, **match) if h["peer"] == HOME or h["peer"].startswith(HOME6)]

    @staticmethod
    def now() -> float:
        return time.time()

    # ------------------------------------------------------------------ the pi
    def panel(self, method: str, path: str, body=None, timeout: float = 90) -> dict:
        """A request to the pi's management panel from the other device on the home network."""
        args = ["panel", PANEL, method, path]
        if body is not None:
            args.append(json.dumps(body))
        return self.client.probe(*args, "--password=" + PANEL_PASSWORD, "--timeout", timeout, timeout=timeout + 15)

    def configure(self, **settings) -> dict:
        """Save settings through the panel, then apply. Returns the body of the apply answer."""
        saved = self.panel("PUT", "/api/settings", {"settings": settings})
        if not saved.get("ok"):
            raise LabError(f"saving {settings} failed: {saved}")
        return self.panel("POST", "/api/apply").get("body") or {}

    def kill_switch(self) -> dict:
        """What the panel reports about the kill switch."""
        body = self.panel("GET", "/api/status").get("body")
        return (body or {}).get("kill_switch") or {} if isinstance(body, dict) else {}

    def gate(self) -> str:
        """The position of the kill switch's gate as the pi's mihomo has it: "open", "blocked",
        "unknown", or "" when mihomo does not answer. Asked of mihomo's controller, for the waits
        that follow the gate: the panel's status looks the exit IP up as well, which takes seconds
        while the exit does not answer."""
        return self.pi.probe("gate").get("gate", "")

    def through(self, node: str, name: str = "site.test") -> bool:
        """Whether a request from the pi to a site arrives from the given node's address."""
        return self.pi.probe("http", f"http://{name}/").get("peer") == node

    def crash_mihomo(self) -> None:
        """End the pi's mihomo the way a crash does: at once, with no chance to clean up."""
        pid = self.pi.run(["cat", "/run/fakeinit/pid/mihomo.service"]).stdout.strip()
        if pid.isdigit():
            self.pi.run(["kill", "-9", pid])

    def snapshot(self) -> str:
        """The pi's routing, firewall and mihomo log at this moment, for a failed wait or check."""
        parts = [f"probe: {self.pi.probe('http', 'http://site.test/', '--timeout', 3)}"]
        for title, argv in (("addresses", ["ip", "-br", "addr"]), ("rules", ["ip", "rule"]),
                            ("routes", ["ip", "route", "show", "table", "all"]),
                            ("firewall", ["nft", "list", "ruleset"]),
                            ("mihomo", ["journalctl", "-u", "mihomo", "-n", "25"])):
            parts.append(f"--- {title}\n{self.pi.run(argv).stdout.rstrip()}")
        return "\n".join(parts)

    def exitwarden(self, *args, input=None, timeout: float = 180):
        """The `exitwarden` command on the pi."""
        return self.pi.run(["exitwarden", *args], input=input, timeout=timeout)

    def unit_log(self, unit: str, lines: int = 40) -> str:
        return self.pi.run(["journalctl", "-u", unit, "-n", str(lines)]).stdout
