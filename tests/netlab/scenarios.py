"""The lab's scenarios. Each one is a function that receives the lab and reports checks."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
import traceback

import lab as L

LAB = L.LAB
_SCENARIOS = []


def scenario(function):
    _SCENARIOS.append(function)
    return function


def names() -> list:
    return [f.__name__ for f in _SCENARIOS]


class Report:
    def __init__(self, verbose: bool):
        self.verbose = verbose
        self.failed = []
        self.gaps = []
        self.passed = 0

    def check(self, name: str, condition, detail="") -> bool:
        if condition:
            self.passed += 1
            print(f"  ok   {name}", flush=True)
        else:
            self.failed.append(name)
            print(f"  FAIL {name}" + (f": {detail}" if detail != "" else ""), flush=True)
        return bool(condition)

    def note(self, text: str) -> None:
        print(f"       {text}", flush=True)

    def gap(self, name: str, present, detail="") -> None:
        """A weakness the lab demonstrates and the product does not close yet. It is listed, not
        counted as a failure; once it stops showing, this fails so that it becomes a check."""
        if present:
            self.gaps.append(name)
            print(f"  gap  {name}", flush=True)
        else:
            self.failed.append(name)
            print(f"  FAIL no longer shows, make it a check: {name}" + (f": {detail}" if detail != "" else ""), flush=True)


class Context:
    _lab = None

    def __init__(self, mihomo: str, report: Report):
        self.mihomo = mihomo
        self.report = report
        self.check = report.check
        self.note = report.note
        self.gap = report.gap

    @property
    def lab(self):
        """The network of machines, built when the first scenario asks for it."""
        if Context._lab is None:
            Context._lab = L.Lab(self.mihomo, self.report.verbose)
        return Context._lab


@scenario
def binary(ctx):
    """The binary under test is the pinned release and runs in the sandbox."""
    from exitwarden import mihomo
    result = subprocess.run([ctx.mihomo, "-v"], capture_output=True, text=True, timeout=30)
    ctx.check("mihomo starts", result.returncode == 0, result.stderr)
    ctx.check("it is the pinned version", mihomo.PINNED_VERSION in result.stdout, result.stdout)
    ctx.note(result.stdout.strip().splitlines()[0] if result.stdout.strip() else "(no output)")


# ------------------------------------------------------------------ configs that mihomo checks
_KEY32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"          # 32 bytes, base64url without padding
_UUID = "11111111-2222-3333-4444-555555555555"


def _vmess(**fields) -> str:
    body = {"v": "2", "ps": "vmess", "add": "vm.example.com", "port": "443", "id": _UUID, "aid": "0",
            "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "", "tls": ""}
    body.update(fields)
    return "vmess://" + base64.b64encode(json.dumps(body).encode()).decode()


LINKS = [
    "hysteria2://pw@hy.example.com:443/?sni=hy.example.com#hy2",
    "hysteria2://pw@hy.example.com:443,5000-6000/?insecure=1&obfs=salamander&obfs-password=op#hy2 hop obfs",
    "hy2://pw@203.0.113.9:8443?insecure=1&mport=20000-30000#hy2 mport",
    f"vless://{_UUID}@v.example.com:443?security=reality&pbk={_KEY32}&sid=0123abcd&sni=www.example.org"
    "&fp=chrome&flow=xtls-rprx-vision&type=tcp#vless reality",
    f"vless://{_UUID}@v.example.com:443?security=tls&sni=v.example.com&type=ws&path=%2Fws&host=v.example.com#vless ws",
    f"vless://{_UUID}@v.example.com:443?security=tls&sni=v.example.com&type=grpc&serviceName=svc#vless grpc",
    f"vless://{_UUID}@v.example.com:80?security=none&type=tcp#vless plain",
    f"vless://{_UUID}@[2001:db8::1]:8443?security=reality&pbk={_KEY32}&sid=ab&type=grpc&serviceName=g#vless v6",
    _vmess(ps="vmess tcp"),
    _vmess(ps="vmess ws tls", net="ws", path="/wp", host="vm.example.com", tls="tls", sni="vm.example.com"),
    _vmess(ps="vmess grpc", net="grpc", path="svc", tls="tls"),
    _vmess(ps="vmess httpupgrade", net="httpupgrade", path="/up", host="vm.example.com", tls="tls"),
    f"vless://{_UUID}@v.example.com:443?security=tls&sni=v.example.com&type=httpupgrade&path=%2Fup"
    "&host=v.example.com#vless httpupgrade",
    "trojan://pw@t.example.com:443?sni=t.example.com#trojan",
    "trojan://pw@t.example.com:443?type=ws&path=%2Ft&host=t.example.com&sni=t.example.com#trojan ws",
    "trojan://pw@t.example.com:443?type=grpc&serviceName=tg&sni=t.example.com#trojan grpc",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:8388#ss aes",
    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdw@s.example.com:8388#ss chacha",
    "ss://2022-blake3-aes-256-gcm:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@s.example.com:8388#ss 2022",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.example.org#ss obfs",
    "ss://YWVzLTI1Ni1nY206cHc@s.example.com:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Ds.example.com%3Bpath%3D%2Fv#ss v2ray",
    f"tuic://{_UUID}:pw@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com#tuic",
]

_serial = iter(range(1, 1 << 30))


def new_store():
    """An empty state in the lab's scratch directory."""
    from exitwarden import store
    return store.Store(os.path.join(LAB, "scratch", f"state-{next(_serial)}.json"))


def library(ctx):
    """Point mihomo's paths at the lab, for the scenarios that use exitwarden as a library to
    render and check configs without a machine around them."""
    from exitwarden import paths
    paths.MIHOMO_BIN = ctx.mihomo
    paths.MIHOMO_DIR = os.path.join(LAB, "scratch", "mihomo")


def _verdict(output: str) -> str:
    """The lines of mihomo's output that say why a config was refused."""
    lines = [line for line in output.splitlines() if "level=error" in line or "level=fatal" in line
             or "error" in line.lower()]
    return " | ".join(lines[-3:]) or output[-400:]


@scenario
def share_links(ctx):
    """A node from each kind of share link gives a config that mihomo accepts."""
    from exitwarden import mihomo, parser
    library(ctx)
    everything = new_store()
    for link in LINKS:
        nodes, errors = parser.parse_many(link)
        if not ctx.check(f"parsed: {link[:46]}", len(nodes) == 1 and not errors, errors):
            continue
        name = nodes[0]["name"]
        one = new_store()
        one.add_nodes([dict(nodes[0])])
        ok, out = mihomo.test_config(one.render_config())
        ctx.check(f"accepted: {nodes[0]['type']} / {name}", ok, _verdict(out))
        everything.add_nodes(nodes)
    ok, out = mihomo.test_config(everything.render_config())
    ctx.check(f"accepted: all {len(everything.data['nodes'])} nodes in one config", ok, _verdict(out))


def _sample_store():
    """A state with a native-UDP node, two TCP nodes and a chained exit behind the first."""
    st = new_store()
    nodes = [_node(name) for name in ("hy2", "vless ws", "trojan", "ss aes")]
    added = st.add_nodes(nodes)
    st.add_node({"type": "socks5", "name": "home exit", "server": "res.example.net", "port": 1080,
                 "username": "u", "password": "p", "dialer_proxy": added[0]["id"]})
    st.add_node({"type": "http", "name": "office exit", "server": "res2.example.net", "port": 3128,
                 "dialer_proxy": added[1]["id"]})
    return st


SETTINGS = [
    ("defaults", {}),
    ("kill switch", {"kill_switch": True}),
    ("kill switch without its firewall", {"kill_switch": True, "kill_switch_firewall": False}),
    ("gateway mode", {"gateway_mode": True}),
    ("proxy port open to the LAN", {"allow_lan": True}),
    ("IPv6", {"ipv6": True}),
    ("IPv6 with kill switch", {"ipv6": True, "kill_switch": True}),
    ("DNS follows the rules", {"dns_respect_rules": True}),
    ("TCP only", {"disable_proxy_udp": True}),
    ("Cloudflare Tunnel coexistence", {"cloudflared_coexist": True}),
    ("fallback direct", {"final": "DIRECT"}),
    ("gvisor stack", {"tun_stack": "gvisor"}),
    ("mixed stack", {"tun_stack": "mixed"}),
    ("no auto-redirect", {"tun_auto_redirect": False}),
    ("everything at once", {"kill_switch": True, "gateway_mode": True, "ipv6": True, "dns_respect_rules": True,
                            "disable_proxy_udp": True, "cloudflared_coexist": True}),
]


@scenario
def settings_matrix(ctx):
    """Each setting, alone and combined, gives a config that mihomo accepts."""
    from exitwarden import mihomo
    library(ctx)
    for label, changes in SETTINGS:
        st = _sample_store()
        unknown = set(changes) - set(st.data["settings"])
        if unknown:
            ctx.check(f"setting exists: {label}", False, f"no such setting: {sorted(unknown)}")
            continue
        st.data["settings"].update(changes)
        ok, out = mihomo.test_config(st.render_config())
        ctx.check(f"accepted: {label}", ok, _verdict(out))
    for label, mutate in (
            ("the chained exit as the selected node", lambda s: s.set_active(s.data["nodes"][4]["id"])),
            ("AUTO as the exit", lambda s: s.set_auto_select(True)),
            ("a rule that names a node", lambda s: s.data["rules"].append(
                {"value": "example.org", "type": "auto", "policy": "NODE", "node": s.data["nodes"][4]["id"]})),
            ("rules of every kind the panel offers", lambda s: s.data["rules"].extend(
                {"value": v, "type": "auto", "policy": p} for v, p in (
                    ("*.cn", "DIRECT"), ("github.com", "PROXY"), ("netflix", "PROXY"), ("ex*ple.com", "DIRECT"),
                    ("1.2.3.0/24", "DIRECT"), ("10.9.8.7", "REJECT"), ("2001:db8::/32", "PROXY")))),
            ("no nodes at all", lambda s: s.data.update(nodes=[], active="")),
            ("no nodes, kill switch on", lambda s: (s.data.update(nodes=[], active=""),
                                                     s.data["settings"].update(kill_switch=True))),
    ):
        st = _sample_store()
        mutate(st)
        ok, out = mihomo.test_config(st.render_config())
        ctx.check(f"accepted: {label}", ok, _verdict(out))


def _node(name: str) -> dict:
    """The node with this name among the nodes that LINKS parse to."""
    from exitwarden import parser
    nodes, _ = parser.parse_many("\n".join(LINKS))
    return dict(next(node for node in nodes if node["name"] == name))


@scenario
def rejected_entries(ctx):
    """A node or rule that mihomo refuses is left out by name, and the rest is kept."""
    from exitwarden import apply
    library(ctx)

    def clean(reason: str) -> bool:
        return bool(reason) and not reason.endswith('"') and "\\" not in reason and "level=" not in reason

    for label, node, expected in (
            ("ss with an unknown cipher", dict(_node("ss aes"), cipher="rc4-md5-nope"), "unknown method"),
            ("ss 2022 with a key of the wrong length", dict(_node("ss 2022"), password="c2hvcnQ="), "bad key length"),
            ("ss with an unknown obfs mode", dict(_node("ss obfs"), plugin_opts={"mode": "bogus", "host": "x"}),
             "obfs mode error"),
            ("vless with a REALITY key that is not base64", dict(_node("vless reality"), reality_pbk="not base64 !!"),
             "invalid REALITY public key"),
            ("vless with a REALITY short id that is not hex", dict(_node("vless reality"), reality_sid="xyz"),
             "invalid REALITY short ID"),
            ("vmess with an unknown cipher", dict(_node("vmess tcp"), cipher="nope"), "unsupported security type"),
            ("hysteria2 with a port list that is none", dict(_node("vless ws"), type="hysteria2", password="p",
                                                             ports="abc-def"), "invalid range"),
    ):
        st = new_store()
        st.add_nodes([_node("hy2"), node, _node("ss chacha")])
        ok, text, skipped, out = apply.validated_render(st)
        ctx.check(f"left out by name: {label}",
                  ok and [(s["kind"], s["name"]) for s in skipped] == [("node", node["name"])], f"{skipped} {out[-300:]}")
        ctx.check(f"  with mihomo's reason in plain words: {expected}",
                  bool(skipped) and expected in skipped[0]["reason"] and clean(skipped[0]["reason"]), skipped)
        ctx.check("  and the other nodes kept",
                  'name: "hy2"' in text and 'name: "ss chacha"' in text and f'name: "{node["name"]}"' not in text)
    for label, rule in (("a GEOIP rule", {"value": "CN", "type": "geoip", "policy": "DIRECT"}),
                        ("a GEOSITE rule", {"value": "netflix", "type": "geosite", "policy": "PROXY"})):
        st = new_store()
        st.add_nodes([_node("hy2")])
        st.data["rules"] = [{"value": "first.example", "type": "auto", "policy": "DIRECT"}, rule,
                            {"value": "last.example", "type": "auto", "policy": "PROXY"}]
        ok, text, skipped, out = apply.validated_render(st)
        ctx.check(f"without geodata and without a network, {label} is left out by name",
                  ok and [(s["kind"], s["name"]) for s in skipped] == [("rule", rule["value"])]
                  and clean(skipped[0]["reason"]), f"{skipped} {out[-300:]}")
        ctx.check("  and the rules around it kept", "first.example" in text and "last.example" in text)
    st = new_store()
    st.add_nodes([_node("hy2")])
    st.data["settings"]["presets"] = ["ads"]
    ok, text, skipped, out = apply.validated_render(st)
    ctx.check("a preset that needs geodata is not left out: the config is refused, with the reason",
              not ok and not skipped and "GeoSite" in out and "level=" not in out, out[-400:])


# ------------------------------------------------------------------ the network of machines
def node_link(address: str, name: str) -> str:
    """Share link of a lab node."""
    secret = base64.urlsafe_b64encode(f"aes-256-gcm:{L.NODE_PASSWORD}".encode()).decode().rstrip("=")
    return f"ss://{secret}@{address}:8388#{name}"


@scenario
def topology(ctx):
    """Before anything is installed, the pi and the client reach the internet directly."""
    lab = ctx.lab
    for machine in (lab.pi, lab.client):
        ctx.check(f"{machine.name}: a site by address answers, seen from the home address",
                  machine.probe("http", f"http://{L.SITE}/").get("peer") == L.HOME)
    ctx.check("pi: the home router resolves names", lab.pi.probe("dns", L.ROUTER, "site.test").get("answers") == [L.SITE])
    seen = lab.pi.probe("http", "http://site.test/")
    ctx.check("pi: a site by name answers through the system resolver", seen.get("peer") == L.HOME, seen)
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6)
    ctx.check("pi: a site answers over IPv6, seen from the home prefix", str(seen.get("peer", "")).startswith(L.HOME6), seen)
    ctx.check("pi: UDP is answered, seen from the home address", lab.pi.probe("udp", L.SITE, 9000).get("peer") == L.HOME)
    ctx.check("pi: the router's own web page answers", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    ctx.check("the internet logged those requests as direct", len(lab.direct(0, service="http")) >= 3)


def run_installer(lab):
    """Run install.sh on the pi and answer the wizard: one node, everything else as offered."""
    answers = ["",                                   # no subscription
               node_link(L.NODE_A, "node-a"), "",    # one share link, then the empty line that ends the paste
               "",                                   # add it
               "", "",                               # bandwidth up and down as offered
               "", "", "",                           # no custom rules, fallback through the proxy, no gateway mode
               "",                                   # panel port as offered
               L.PANEL_PASSWORD]
    return lab.pi.run(["bash", os.path.join(L.REPO, "install.sh")], input="\n".join(answers) + "\n", timeout=300)


def deployed(ctx):
    """The lab with exitwarden running on the pi; installs it when it is not there yet."""
    lab = ctx.lab
    lab.restore()
    if lab.pi.run(["test", "-x", "/usr/local/bin/exitwarden"]).returncode != 0:
        result = run_installer(lab)
        if result.returncode != 0:
            raise L.LabError("the installer failed:\n" + (result.stdout + result.stderr)[-2000:])
    return lab


def settle(lab, **settings) -> dict:
    """Apply settings on top of the lab's usual ones and wait until the pi's traffic flows through
    node-a (with the kill switch on: until the gate is open). Returns the apply answer.
    The usual ones: mihomo resolves at the lab's public resolver, since the default DNS-over-HTTPS
    servers do not exist in the lab, and the watchdog checks every 5 seconds."""
    applied = lab.configure(**{"dns_nameservers": [L.RESOLVER], "kill_switch_interval": 5, **settings})
    if applied.get("ok") is not True:
        raise L.LabError(f"applying {settings} failed: {applied}")
    if settings.get("kill_switch"):
        lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open",
                 lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    return applied


@scenario
def install(ctx):
    """install.sh and the wizard deploy exitwarden on a fresh machine."""
    lab = ctx.lab
    result = run_installer(lab)
    ctx.check("the installer and the wizard finish", result.returncode == 0, (result.stdout + result.stderr)[-1500:])
    if ctx.report.verbose:
        ctx.note(result.stdout[-3000:])
    files = lab.pi.run(["sh", "-c", "ls /opt/exitwarden /usr/local/bin /etc/systemd/system; "
                                    "stat -c '%a %n' /etc/exitwarden/state.json /etc/mihomo/config.yaml"]).stdout
    ctx.check("code, license and command are in place",
              all(word in files for word in ("exitwarden", "web", "LICENSE", "README.md")), files)
    ctx.check("the units are written",
              all(unit in files for unit in ("mihomo.service", "exitwarden-web.service", "exitwarden-sub-update.timer")), files)
    ctx.check("state and config are readable by root only",
              "600 /etc/exitwarden/state.json" in files and "600 /etc/mihomo/config.yaml" in files, files)
    version = lab.exitwarden("version")
    ctx.check("the exitwarden command works", version.stdout.startswith("exitwarden "), version.stdout + version.stderr)
    for unit in ("mihomo", "exitwarden-web"):
        state = lab.pi.run(["systemctl", "is-active", unit]).stdout.strip()
        ctx.check(f"{unit} is running", state == "active", lab.unit_log(unit))
    status = lab.panel("GET", "/api/status")
    ctx.check("the panel answers a device on the home network after login", status.get("ok") is True, status)
    refused = lab.client.probe("panel", L.PANEL, "GET", "/api/state")
    ctx.check("the panel refuses a request without login", refused.get("status") == 401, refused)


def summary(hits: list) -> str:
    """Hits in a compact form for a failed check."""
    return "; ".join(sorted({f"{h['service']} {h.get('name') or h.get('host') or ''}{h.get('path', '')} "
                             f"from {h['peer']} to {h['local']}" for h in hits})) or "none"


@scenario
def baseline(ctx):
    """With exitwarden deployed, the pi's traffic leaves through the node."""
    lab = deployed(ctx)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lambda: lab.unit_log("mihomo"), timeout=40)
    since = lab.now()
    seen = lab.pi.probe("http", "http://site.test/")
    ctx.check("a site by name is reached through the node", seen.get("peer") == L.NODE_A, seen)
    ctx.check("the pi's resolver hands out fake-ip addresses", str(seen.get("address", "")).startswith("198.18."), seen)
    seen = lab.pi.probe("http", f"http://{L.SITE}/")
    ctx.check("a site by address is reached through the node", seen.get("peer") == L.NODE_A, seen)
    seen = lab.pi.probe("udp", L.SITE, 9000)
    ctx.check("UDP is carried by the node", seen.get("peer") == L.NODE_A, seen)
    seen = lab.pi.probe("http", "http://site.cn/")
    ctx.check("a .cn name goes direct, as the default rule says", seen.get("peer") == L.HOME, seen)
    ctx.check("the home network stays reachable", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    asked = lab.hits(since, service="dns", name="site.test")
    ctx.check("the proxied name was resolved by the node, not from home",
              bool(asked) and all(h["peer"] == L.NODE_A for h in asked), summary(asked))
    direct = [h for h in lab.direct(since) if h.get("host") != "site.cn" and h.get("name") != "site.cn"]
    ctx.check("nothing else reached the internet directly", not direct, summary(direct))
    seen = lab.client.probe("http", f"http://{L.SITE}/")
    ctx.check("a device that does not use the pi as its gateway is unaffected", seen.get("peer") == L.HOME, seen)


def exercise(lab):
    """While this runs, the pi keeps requesting a site by name, by address and over UDP. Returns a
    function that stops the requests and returns what each attempt got."""
    out, stop = os.path.join(lab.pi.dir, f"watch-{next(_serial)}.jsonl"), os.path.join(lab.pi.dir, f"stop-{next(_serial)}")
    watcher = lab.pi.spawn([sys.executable, "-I", "-B", os.path.join(L.HERE, "probe.py"), "watch",
                            "--out", out, "--stop", stop, "--interval", "0.2",
                            "--http", "http://site.test/", "--http", f"http://{L.SITE}/",
                            "--udp", f"{L.SITE}:9000"], "watch.log")

    def finish() -> list:
        open(stop, "w").close()
        watcher.wait(timeout=30)
        with open(out, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    return finish


def disturb(lab) -> None:
    """Put mihomo through what interrupts it in practice: an apply that restarts it, a stop and
    start, and a crash."""
    lab.configure(log_level="info")
    time.sleep(1.5)
    lab.configure(log_level="warning")
    time.sleep(1.5)
    lab.panel("POST", "/api/service", {"action": "stop"})
    time.sleep(2)
    lab.panel("POST", "/api/service", {"action": "start"})
    time.sleep(3)
    lab.crash_mihomo()
    time.sleep(2)
    lab.pi.run(["systemctl", "start", "mihomo"])
    time.sleep(3)


@scenario
def interruptions_without_kill_switch(ctx):
    """Without the kill switch, traffic goes out directly whenever mihomo is interrupted."""
    lab = deployed(ctx)
    applied = lab.configure(kill_switch=False)
    ctx.check("the kill switch is off", applied.get("ok") is True and not lab.kill_switch().get("enabled"), applied)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", timeout=40)
    since, finish = lab.now(), exercise(lab)
    disturb(lab)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp")]
    ctx.check("the lab sees the direct traffic of an unprotected host", len(direct) > 0,
              f"{len(attempts)} attempts, none arrived directly")
    ctx.note(f"{len(attempts)} attempts; {len(direct)} of them arrived at the internet straight from home")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=40)


@scenario
def kill_switch_blocks_while_mihomo_is_down(ctx):
    """With the kill switch on, nothing goes out directly while mihomo restarts, is stopped or has crashed."""
    lab = deployed(ctx)
    applied = lab.configure(kill_switch=True, kill_switch_interval=5)
    ctx.check("applying with the kill switch on succeeds", applied.get("ok") is True, applied)
    status = lab.wait(lambda: (lambda s: s if s.get("gate") == "open" else None)(lab.kill_switch()),
                      "the gate to open", lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    ctx.check("watchdog and firewall are active",
              status.get("watchdog") == "active" and status.get("firewall") == "active", status)
    ctx.check("with the firewall loaded, traffic still flows through the node", lab.through(L.NODE_A),
              lab.pi.probe("http", "http://site.test/"))
    since, finish = lab.now(), exercise(lab)
    disturb(lab)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    through = sum(1 for a in attempts if a.get("peer") == L.NODE_A)
    failed = sum(1 for a in attempts if not a.get("ok"))
    ctx.check("the attempts covered working and interrupted moments", through > 0 and failed > 0,
              f"{through} through the node, {failed} failed, of {len(attempts)}")
    ctx.note(f"{len(attempts)} attempts: {through} through the node, {failed} refused or timed out")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=60)


@scenario
def kill_switch_firewall(ctx):
    """While mihomo is stopped, the firewall lets only local traffic and NTP out."""
    lab = deployed(ctx)
    lab.configure(kill_switch=True, kill_switch_interval=5)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open", timeout=60)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    since = lab.now()
    for label, probe in (
            ("a site by address", ("http", f"http://{L.SITE}/", "--timeout", 3)),
            ("a site by name", ("http", "http://site.test/", "--timeout", 3)),
            ("a site over IPv6", ("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)),
            ("UDP", ("udp", L.SITE, 9000)),
            ("a public resolver", ("dns", L.RESOLVER, "site.test")),
            ("the Cloudflare Tunnel edge", ("tcp", L.EDGE[0], 7844)),
    ):
        seen = lab.pi.probe(*probe)
        ctx.check(f"blocked: {label}", seen.get("ok") is False and seen.get("stage") != "dns", seen)
    ping = lab.pi.run(["ping", "-c", "1", "-W", "2", L.SITE])
    ctx.check("blocked: ping", ping.returncode != 0, ping.stdout)
    ctx.check("allowed: NTP", lab.pi.probe("udp", L.SITE, 123).get("peer") == L.HOME)
    ctx.check("allowed: the home router", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    ctx.check("allowed: names from the home router",
              lab.pi.probe("dns", L.ROUTER, "site.test").get("answers") == [L.SITE])
    ctx.check("allowed: the panel from the home network", lab.panel("GET", "/api/status").get("ok") is True)
    direct = [h for h in lab.direct(since) if h["service"] != "ntp"]
    ctx.check("apart from NTP nothing arrived at the internet", not direct, summary(direct))
    lab.panel("POST", "/api/service", {"action": "start"})
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lambda: lab.unit_log("mihomo"), timeout=60)
    ctx.check("after mihomo is started again, traffic flows through the node", True)
    ctx.check("and the watchdog runs again, started along with mihomo",
              lab.kill_switch().get("watchdog") == "active", lab.kill_switch())


@scenario
def apply_without_restart(ctx):
    """A kill switch applied without a restart takes effect at the next apply, and blocks nothing before."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    saved = lab.panel("PUT", "/api/settings", {"settings": {"kill_switch": True, "kill_switch_interval": 5}})
    ctx.check("the setting is saved", saved.get("ok") is True, saved)
    first = lab.exitwarden("apply", "--no-restart")
    ctx.check("apply --no-restart succeeds", first.returncode == 0, first.stdout + first.stderr)
    tables = lab.pi.run(["nft", "list", "tables"]).stdout
    ctx.check("the firewall table is not loaded while mihomo still runs the config before", "exitwarden" not in tables, tables)
    ctx.check("traffic keeps flowing through the node", lab.through(L.NODE_A), lab.pi.probe("http", "http://site.test/"))
    again = lab.exitwarden("apply", "--no-restart")
    ctx.check("a second apply --no-restart changes nothing about that",
              again.returncode == 0 and "exitwarden" not in lab.pi.run(["nft", "list", "tables"]).stdout
              and lab.through(L.NODE_A), again.stdout + again.stderr)
    second = lab.exitwarden("apply")
    ctx.check("the next apply restarts mihomo for the waiting config", second.returncode == 0
              and "mihomo restarted" in second.stdout, second.stdout + second.stderr)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    status = lab.kill_switch()
    ctx.check("then the firewall is loaded and the watchdog runs",
              status.get("firewall") == "active" and status.get("watchdog") == "active", status)
    ctx.check("and traffic flows through the node", lab.through(L.NODE_A), lab.pi.probe("http", "http://site.test/"))
    settle(lab, kill_switch=False)


@scenario
def kill_switch_gate(ctx):
    """A node that stops answering closes the gate; the node coming back opens it."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, webhook_url="http://hook.test/outage")
    since = lab.now()
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.kill_switch().get("gate") == "blocked", "the gate to close",
             lambda: lab.unit_log("exitwarden-guard"), timeout=90)
    took = lab.now() - since
    ctx.check("the gate closed after the node went away", True)
    ctx.note(f"closed {took:.0f} s after the node stopped (checks every 5 s, two failures needed)")
    for label, probe in (("a site by name", ("http", "http://site.test/", "--timeout", 3)),
                         ("a site by address", ("http", f"http://{L.SITE}/", "--timeout", 3)),
                         ("a name that the rules send direct", ("http", "http://site.cn/", "--timeout", 3)),
                         ("UDP", ("udp", L.SITE, 9000))):
        seen = lab.pi.probe(*probe)
        ctx.check(f"blocked: {label}", seen.get("ok") is False, seen)
    ctx.check("allowed: the home router", lab.pi.probe("http", f"http://{L.ROUTER}/").get("ok") is True)
    ctx.check("allowed: the panel from the home network", lab.panel("GET", "/api/status").get("ok") is True)
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    back = lab.now()
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open again",
             lambda: lab.unit_log("exitwarden-guard"), timeout=60)
    ctx.note(f"opened {lab.now() - back:.0f} s after the node came back")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a again", lab.snapshot, timeout=40)
    ctx.check("traffic flows through the node again", True)
    told = lab.wait(lambda: lab.hits(since, service="http", path="/outage"), "the webhook call",
                    lambda: lab.exitwarden("logs", "-n", "30").stdout, timeout=30)
    ctx.check("the webhook is called once the outage is over, through the node",
              told[0]["method"] == "POST" and told[0]["peer"] == L.NODE_A and "blocked for" in told[0].get("body", ""),
              told)
    try:
        event = json.loads(told[0].get("body") or "{}").get("event")
    except ValueError:
        event = None
    ctx.check("the webhook names the event it reports: the kill switch", event == "kill_switch", told)
    lab.configure(webhook_url="")


@scenario
def gateway_mode(ctx):
    """A device that uses the pi as its gateway is proxied, and protected by the kill switch."""
    lab = deployed(ctx)
    settle(lab, gateway_mode=True, kill_switch=False)
    lab.client.sh(f"ip route replace default via {L.PI}")
    try:
        seen = lab.client.probe("http", "http://site.test/", "--dns", L.PI)
        ctx.check("the device's request by name goes through the node", seen.get("peer") == L.NODE_A, seen)
        ctx.check("the pi answers the device's DNS with fake-ip addresses",
                  str(seen.get("address", "")).startswith("198.18."), seen)
        seen = lab.client.probe("http", f"http://{L.SITE}/")
        ctx.check("the device's request by address goes through the node", seen.get("peer") == L.NODE_A, seen)
        seen = lab.client.probe("udp", L.SITE, 9000)
        ctx.check("the device's UDP goes through the node", seen.get("peer") == L.NODE_A, seen)

        lab.panel("POST", "/api/service", {"action": "stop"})
        since = lab.now()
        seen = lab.client.probe("http", f"http://{L.SITE}/", "--timeout", 3)
        ctx.gap("gateway mode without the kill switch: while mihomo is stopped, the pi forwards the "
                "device's traffic directly", seen.get("peer") == L.HOME, seen)
        lab.panel("POST", "/api/service", {"action": "start"})

        settle(lab, gateway_mode=True, kill_switch=True)
        ctx.check("with the kill switch on, the device is still proxied",
                  lab.client.probe("http", f"http://{L.SITE}/").get("peer") == L.NODE_A)
        lab.panel("POST", "/api/service", {"action": "stop"})
        lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
        since = lab.now()
        for label, probe in (("TCP", ("http", f"http://{L.SITE}/", "--timeout", 3)), ("UDP", ("udp", L.SITE, 9000))):
            seen = lab.client.probe(*probe)
            ctx.check(f"while mihomo is stopped, the device's {label} is blocked", seen.get("ok") is False, seen)
        direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp")]
        ctx.check("nothing of the device's traffic arrived at the internet", not direct, summary(direct))
        route = lab.client.run(["ip", "route", "get", L.SITE]).stdout
        ctx.check("the pi did not tell the device to go around it", f"via {L.PI}" in route and "redirected" not in route,
                  route)
        ctx.check("the device still reaches the panel", lab.panel("GET", "/api/status").get("ok") is True)
        lab.panel("POST", "/api/service", {"action": "start"})
    finally:
        lab.client.sh(f"ip route replace default via {L.ROUTER}")
    settle(lab, gateway_mode=False, kill_switch=False)
    forwarding = lab.pi.run(["cat", "/etc/sysctl.d/99-exitwarden.conf"])
    ctx.check("switching gateway mode off removes the forwarding setting it installed", forwarding.returncode != 0,
              forwarding.stdout)


@scenario
def ipv6(ctx):
    """IPv6 while the proxy handles IPv4 only, which is the default."""
    lab = deployed(ctx)
    settle(lab, ipv6=False, kill_switch=False)
    seen = lab.pi.probe("http", "http://v6.test/", "--family", 6, "--timeout", 3)
    ctx.check("a name gets no IPv6 address from the pi's resolver", seen.get("ok") is False and seen.get("stage") == "dns", seen)
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)
    ctx.gap("IPv6 off, kill switch off: a connection to an IPv6 address leaves directly",
            str(seen.get("peer", "")).startswith(L.HOME6), seen)
    settle(lab, ipv6=False, kill_switch=True)
    since = lab.now()
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 3)
    ctx.check("with the kill switch on, that connection is blocked", seen.get("ok") is False, seen)
    ctx.check("nothing arrived over IPv6", not [h for h in lab.direct(since) if ":" in h["peer"]])
    settle(lab, ipv6=True, kill_switch=True)
    since = lab.now()
    seen = lab.pi.probe("http", f"http://[{L.SITE6}]/", "--family", 6, "--timeout", 4)
    ctx.check("with IPv6 proxied, a connection to an IPv6 address does not leave directly",
              not str(seen.get("peer", "")).startswith(L.HOME6) and not [h for h in lab.direct(since) if ":" in h["peer"]], seen)
    settle(lab, ipv6=False, kill_switch=False)


@scenario
def cloudflare_tunnel(ctx):
    """With coexistence on, the tunnel's port on the edge stays reachable in every state."""
    lab = deployed(ctx)
    edge = ("tcp", L.EDGE[0], 7844)
    settle(lab, kill_switch=True, cloudflared_coexist=False)
    seen = lab.pi.probe(*edge)
    ctx.check("coexistence off: the edge is reached like any site, through the node", seen.get("peer") == L.NODE_A, seen)
    settle(lab, kill_switch=True, cloudflared_coexist=True)
    seen = lab.pi.probe(*edge)
    ctx.check("coexistence on: the edge is reached directly", seen.get("peer") == L.HOME, seen)
    name = lab.pi.probe("dns", L.ROUTER, "region1.v2.argotunnel.com")
    ctx.check("the edge name resolves to its real address, not a fake-ip one", name.get("answers") == [L.EDGE[0]], name)
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.kill_switch().get("gate") == "blocked", "the gate to close", timeout=90)
    ctx.check("gate closed: the tunnel's port on the edge is still reached", lab.pi.probe(*edge).get("peer") == L.HOME)
    ctx.check("gate closed: a site is blocked", lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open again", timeout=60)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    ctx.check("mihomo stopped: the tunnel's port on the edge is reached, TCP",
              lab.pi.probe(*edge).get("peer") == L.HOME, lab.pi.probe(*edge))
    ctx.check("mihomo stopped: the tunnel's port on the edge is reached, UDP",
              lab.pi.probe("udp", L.EDGE[1], 7844).get("peer") == L.HOME)
    ctx.check("mihomo stopped: another port on the edge is blocked",
              lab.pi.probe("tcp", L.EDGE[0], 8443).get("ok") is False)
    ctx.check("mihomo stopped: a site is blocked", lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    lab.panel("POST", "/api/service", {"action": "start"})
    settle(lab, kill_switch=True, cloudflared_coexist=False)
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")
    ctx.check("coexistence off again, mihomo stopped: the edge is blocked", lab.pi.probe(*edge).get("ok") is False)
    lab.panel("POST", "/api/service", {"action": "start"})
    settle(lab, kill_switch=False)


@scenario
def subscription(ctx):
    """A subscription is fetched through the proxy although the pi's resolver answers with fake-ip."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    os.makedirs(os.path.join(lab.inet.dir, "www", "sub"), exist_ok=True)
    with open(os.path.join(lab.inet.dir, "www", "sub", "links"), "wb") as f:
        f.write(base64.b64encode("\n".join((node_link(L.NODE_A, "sub-a"), node_link(L.NODE_B, "sub-b"))).encode()))
    since = lab.now()
    added = lab.exitwarden("sub", "add", "http://sub.test/sub/links", "--name", "lab", "--apply")
    ctx.check("the subscription is added with its two nodes", added.returncode == 0 and "2 " in added.stdout,
              added.stdout + added.stderr)
    fetched = lab.hits(since, service="http", path="/sub/links")
    ctx.check("it was fetched through the node", bool(fetched) and all(h["peer"] == L.NODE_A for h in fetched),
              summary(fetched))
    listed = lab.exitwarden("sub", "list").stdout
    ctx.check("the subscription is listed", "lab" in listed and "sub.test" in listed, listed)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    updated = lab.exitwarden("sub", "update", "all", "--apply")
    ctx.check("updating it again succeeds", updated.returncode == 0, updated.stdout + updated.stderr)
    sid = listed.split()[0] if listed.split() else ""
    removed = lab.exitwarden("sub", "del", sid, "--apply")
    ctx.check("it can be removed with its nodes", removed.returncode == 0, removed.stdout + removed.stderr)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)


@scenario
def health(ctx):
    """The self-test and the status command agree with what the lab sees."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    test = lab.exitwarden("selftest", "--quick")
    ctx.check("the self-test passes on a working deployment", test.returncode == 0, test.stdout + test.stderr)
    ctx.check("it reports on the kill switch", "kill switch" in test.stdout.lower(), test.stdout)
    status = lab.exitwarden("status")
    ctx.check("status shows the gate, the watchdog and the firewall",
              "gate open" in status.stdout and "watchdog active" in status.stdout and "firewall active" in status.stdout,
              status.stdout)
    once = lab.exitwarden("guard", "--once")
    ctx.check("a single watchdog check reports an open gate and a node that answers",
              "gate: open" in once.stdout and "answers" in once.stdout, once.stdout + once.stderr)
    settle(lab, kill_switch=False)


@scenario
def boot(ctx):
    """At boot the firewall is loaded before the network comes up, so nothing leaves ahead of mihomo."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    unit = lab.pi.run(["cat", "/etc/systemd/system/exitwarden-killswitch.service"]).stdout
    ctx.check("the firewall unit is ordered before the network and wanted at early boot",
              "Before=network-pre.target" in unit and "DefaultDependencies=no" in unit
              and "WantedBy=sysinit.target" in unit, unit)
    enabled = {name: lab.pi.run(["systemctl", "is-enabled", name]).stdout.strip()
               for name in ("exitwarden-killswitch", "mihomo", "exitwarden-guard", "exitwarden-web")}
    ctx.check("firewall, mihomo, watchdog and panel are enabled for boot",
              set(enabled.values()) == {"enabled"}, enabled)
    # Power off: every process ends and the kernel forgets its firewall tables, routes and devices.
    lab.pi.sh("systemctl stop mihomo exitwarden-web exitwarden-killswitch; nft flush ruleset; ip link set eth0 down")
    since = lab.now()
    # Power on, in systemd's order: what is ordered before network-pre.target, then the network,
    # then the services that want the network.
    lab.pi.sh("systemctl start exitwarden-killswitch")
    lab.pi.sh(f"ip link set eth0 up; ip -6 addr replace {L.PI6}/64 dev eth0 nodad; "
              f"ip route replace default via {L.ROUTER}; ip -6 route replace default via {L.ROUTER6}")
    finish = exercise(lab)
    time.sleep(3)                                # the network is up, mihomo has not started yet
    early = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 2)
    ctx.check("network up, mihomo not started yet: a site is blocked", early.get("ok") is False, early)
    lab.pi.sh("systemctl start mihomo exitwarden-guard exitwarden-web")
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a after boot",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=90)
    attempts = finish()
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
    ctx.check("from power-on until traffic flows, nothing arrived at the internet straight from home",
              not direct, summary(direct))
    ctx.note(f"{len(attempts)} attempts during boot: {sum(1 for a in attempts if a.get('peer') == L.NODE_A)} through "
             f"the node, {sum(1 for a in attempts if not a.get('ok'))} blocked")
    settle(lab, kill_switch=False)


def node_id(lab, name: str) -> str:
    """Id of the node with this name in the pi's state."""
    nodes = lab.panel("GET", "/api/state")["body"]["nodes"]
    return next(n["id"] for n in nodes if n["name"] == name)


@scenario
def chained_exit(ctx):
    """With a chained exit selected, TCP leaves through the exit and UDP through the node in front of it."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    added = lab.panel("POST", "/api/nodes", {"node": {"type": "socks5", "name": "home exit", "server": L.EXIT,
                                                      "port": 1080, "dialer_proxy": node_id(lab, "node-a")}})
    ctx.check("the chained exit is added", added.get("ok") is True, added)
    exit_id = added["body"]["added"][0]["id"]
    lab.panel("POST", "/api/active", {"id": exit_id})
    applied = lab.panel("POST", "/api/apply").get("body") or {}
    ctx.check("selecting it applies", applied.get("ok") is True, applied)
    lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit", lab.snapshot, timeout=60)
    since = lab.now()
    ctx.check("TCP by name leaves through the exit", lab.pi.probe("http", "http://site.test/").get("peer") == L.EXIT)
    ctx.check("TCP by address leaves through the exit", lab.pi.probe("http", f"http://{L.SITE}/").get("peer") == L.EXIT)
    seen = lab.pi.probe("udp", L.SITE, 9000)
    ctx.check("UDP, which the exit cannot carry, leaves through the node in front", seen.get("peer") == L.NODE_A, seen)
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
    ctx.check("nothing arrived at the internet straight from home", not direct, summary(direct))
    lab.stop_node(lab.node_a)
    lab.wait(lambda: lab.kill_switch().get("gate") == "blocked", "the gate to close when the front node dies",
             lambda: lab.unit_log("exitwarden-guard"), timeout=90)
    ctx.check("with the front node gone, TCP is blocked",
              lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3).get("ok") is False)
    ctx.check("and UDP is blocked", lab.pi.probe("udp", L.SITE, 9000).get("ok") is False)
    lab.start_node(lab.node_a, L.NODE_A)
    lab.wait(lambda: lab.through(L.EXIT), "traffic through the exit again", lab.snapshot, timeout=60)
    lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
    lab.panel("DELETE", f"/api/nodes/{exit_id}")
    settle(lab, kill_switch=False)


def protocol_links(address: str) -> dict:
    """Share links for every protocol and transport that a lab node offers, by node name."""
    tls = f"sni={L.NODE_NAME}&allowInsecure=1"
    vless = f"vless://{L.NODE_UUID}@{address}"
    trojan = f"trojan://{L.NODE_PASSWORD}@{address}"

    def vmess(name: str, listener: str, **fields) -> str:
        return _vmess(ps=name, add=address, port=str(L.PORTS[listener]), id=L.NODE_UUID, **fields)

    return {
        "vmess tcp": vmess("vmess tcp", "vmess"),
        "vmess ws": vmess("vmess ws", "vmess-ws", net="ws", path=L.WS_PATH["vmess-ws"]),
        "vmess httpupgrade": vmess("vmess httpupgrade", "vmess-ws", net="httpupgrade", path=L.WS_PATH["vmess-ws"]),
        "vmess grpc": vmess("vmess grpc", "vmess-grpc", net="grpc", path=L.GRPC_SERVICE, tls="tls", sni=L.NODE_NAME,
                            **{"skip-cert-verify": "1"}),
        "vless tls": f"{vless}:{L.PORTS['vless']}?security=tls&{tls}&type=tcp#vless tls",
        "vless ws": f"{vless}:{L.PORTS['vless-ws']}?security=tls&{tls}&type=ws&path=%2Fvl#vless ws",
        "vless httpupgrade": f"{vless}:{L.PORTS['vless-ws']}?security=tls&{tls}&type=httpupgrade&path=%2Fvl"
                             "#vless httpupgrade",
        "trojan": f"{trojan}:{L.PORTS['trojan']}?{tls}#trojan",
        "trojan ws": f"{trojan}:{L.PORTS['trojan-ws']}?type=ws&path=%2Ftj&{tls}#trojan ws",
        "trojan httpupgrade": f"{trojan}:{L.PORTS['trojan-ws']}?type=httpupgrade&path=%2Ftj&{tls}#trojan httpupgrade",
        "hysteria2": f"hysteria2://{L.NODE_PASSWORD}@{address}:{L.PORTS['hysteria2']}/?sni={L.NODE_NAME}&insecure=1"
                     "#hysteria2",
        "tuic": f"tuic://{L.NODE_UUID}:{L.NODE_PASSWORD}@{address}:{L.PORTS['tuic']}?congestion_control=bbr&alpn=h3"
                f"&sni={L.NODE_NAME}&allow_insecure=1#tuic",
    }


@scenario
def protocols(ctx):
    """A node of every protocol and transport carries TCP and UDP once it is the selected exit."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    links = protocol_links(L.NODE_B)
    added = lab.panel("POST", "/api/nodes", {"text": "\n".join(links.values())})
    ids = {n["name"]: n["id"] for n in (added.get("body") or {}).get("added", [])}
    ctx.check("a node is added for every link", set(ids) == set(links), added)
    applied = lab.panel("POST", "/api/apply").get("body") or {}
    ctx.check("mihomo accepts all of them", applied.get("ok") is True and "skipped" not in str(applied.get("message")),
              applied)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    try:
        for name in links:
            chosen = lab.panel("POST", "/api/active", {"id": ids.get(name, "")}).get("body") or {}
            since = lab.now()
            tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
            if tcp.get("peer") != L.NODE_B:                 # the first connection through a node may need a retry
                tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
            udp = lab.pi.probe("udp", L.SITE, 9000, "--timeout", 6)
            ctx.check(f"{name}: selected without a restart, TCP arrives through the node",
                      chosen.get("live") is True and tcp.get("peer") == L.NODE_B, f"{chosen} {tcp}")
            ctx.check(f"{name}: UDP arrives through the node", udp.get("peer") == L.NODE_B, udp)
            direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
            ctx.check(f"{name}: nothing arrives straight from home", not direct, summary(direct))
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        for name in ids:
            lab.panel("DELETE", f"/api/nodes/{ids[name]}")
    settle(lab, kill_switch=False)


@scenario
def automatic_selection(ctx):
    """With AUTO as the exit, traffic moves to the other node when the one in use dies."""
    lab = deployed(ctx)
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    ctx.check("a second node is added", added.get("ok") is True and len(added["body"]["added"]) == 1, added)
    second = added["body"]["added"][0]["id"]
    chosen = lab.panel("POST", "/api/active", {"id": "AUTO"})
    ctx.check("AUTO can be selected", chosen.get("ok") is True, chosen)
    applied = lab.configure(dns_nameservers=[L.RESOLVER], kill_switch=True, kill_switch_interval=5, auto_interval=30)
    ctx.check("applying with AUTO as the exit succeeds", applied.get("ok") is True, applied)
    once = lab.exitwarden("guard", "--once").stdout
    ctx.check("after the restart mihomo uses AUTO, although it was chosen while the running config had no such group",
              "exit: AUTO" in once, once)
    nodes = {L.NODE_A: lab.node_a, L.NODE_B: lab.node_b}
    current = lab.wait(lambda: lab.pi.probe("http", "http://site.test/").get("peer") in nodes and
                       lab.pi.probe("http", "http://site.test/").get("peer"), "traffic through one of the nodes",
                       lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=90)
    other = next(address for address in nodes if address != current)
    since = lab.now()
    lab.stop_node(nodes[current])
    lab.wait(lambda: lab.through(other), "traffic through the other node",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=150)
    ctx.check("after the node in use died, traffic flows through the other one", True)
    ctx.note(f"moved over {lab.now() - since:.0f} s after the node stopped")
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
    ctx.check("nothing arrived at the internet straight from home meanwhile", not direct, summary(direct))
    lab.start_node(nodes[current], current)
    lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
    lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False)


@scenario
def geodata(ctx):
    """A preset that needs geodata: the download is attempted through the node, and a failure is reported."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    since = lab.now()
    applied = lab.configure(presets=["ads"])
    ctx.check("when the geodata cannot be had, the apply is refused and says so",
              applied.get("ok") is False and "GeoSite" in str(applied.get("message")), applied)
    attempts = lab.hits(since, service="tls")
    ctx.check("the lab saw mihomo try to download it", bool(attempts), summary(lab.hits(since)))
    ctx.check("the attempt came through the node, not straight from home",
              bool(attempts) and all(h["peer"] == L.NODE_A for h in attempts), summary(attempts))
    ctx.check("the running config was left as it was", lab.through(L.NODE_A))
    lab.configure(presets=[])
    settle(lab, kill_switch=False)


@scenario
def panel_in_browser(ctx):
    """The panel works in a real browser: login, every tab, presets, the self-test, no script errors."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    shown = "!document.getElementById('{}').classList.contains('hidden')"
    steps = [
        {"name": "login shown", "wait": shown.format("login")},
        {"name": "log in", "do": "(() => { document.getElementById('login-pw').value = %s; "
                                 "document.querySelector('#login form').requestSubmit(); return true; })()"
                                 % json.dumps(L.PANEL_PASSWORD)},
        {"name": "app shown", "wait": shown.format("app")},
        {"name": "node listed", "wait": "document.getElementById('node-list').textContent.includes('node-a')"},
        {"name": "kill switch pill shown", "wait": shown.format("st-guard"), "timeout": 20},
        {"name": "kill switch pill", "do": "document.getElementById('st-guard').textContent"},
        {"name": "mihomo pill", "do": "document.getElementById('st-mihomo').textContent"},
    ]
    for tab in ("rules", "traffic", "settings", "tools", "nodes"):
        steps += [{"name": f"open {tab}", "do": f"(switchTab('{tab}'), true)"},
                  {"name": f"{tab} shown", "wait": shown.format("tab-" + tab)}]
    steps += [
        {"name": "presets", "do": "(switchTab('rules'), document.getElementById('preset-list').textContent)"},
        {"name": "kill switch box", "do": "(switchTab('settings'), document.getElementById('set-killswitch').checked)"},
        {"name": "start self-test", "do": "(switchTab('tools'), runSelfTest(), true)"},
        {"name": "self-test finished", "timeout": 90,
         "wait": "document.getElementById('selftest-out').textContent.includes('Kill switch')"},
        {"name": "self-test", "do": "document.getElementById('selftest-out').textContent"},
    ]
    plan = os.path.join(lab.client.dir, "browser-steps.json")
    with open(plan, "w", encoding="utf-8") as f:
        json.dump(steps, f)
    home = os.path.join(lab.client.dir, "home")
    os.makedirs(home, exist_ok=True)
    done = lab.client.python("browser.py", L.PANEL + "/", plan, timeout=300,
                             env={"HOME": home, "XDG_RUNTIME_DIR": home, "TMPDIR": lab.client.dir})
    try:
        result = json.loads(done.stdout)
    except ValueError:
        result = {"ok": False, "error": (done.stdout + done.stderr)[-600:]}
    if result.get("error") == "no browser":
        ctx.note("skipped: no Chromium or Chrome is installed")
        return
    if not ctx.check("the browser loads the panel and runs the steps", result.get("ok") is True, result):
        return
    seen = result["values"]
    ctx.check("the login form appears, and the password opens the panel", seen.get("login shown") and seen.get("app shown"), seen)
    ctx.check("the node list shows the node", seen.get("node listed"), seen)
    ctx.check("the status bar shows mihomo and the open kill switch gate, in Chinese",
              "mihomo" in str(seen.get("mihomo pill")) and "断网保护" in str(seen.get("kill switch pill"))
              and "放行" in str(seen.get("kill switch pill")), seen)
    ctx.check("every tab opens", all(seen.get(f"{tab} shown") for tab in ("rules", "traffic", "settings", "tools", "nodes")),
              seen)
    ctx.check("the presets carry the panel's own Chinese labels", "广告拦截" in str(seen.get("presets")), seen.get("presets"))
    ctx.check("the settings show the kill switch as on", seen.get("kill switch box") is True, seen)
    ctx.check("the self-test runs from the panel and shows the backend's results",
              seen.get("self-test finished") and "Kill switch" in str(seen.get("self-test")), seen.get("self-test"))
    ctx.check("no script error and no console error on the way", result.get("exceptions") == [], result.get("exceptions"))
    ctx.note(f"{result.get('browser')}; requests the browser logged as failed: {len(result.get('network', []))}")
    settle(lab, kill_switch=False)


@scenario
def uninstall(ctx):
    """Uninstalling with --purge leaves the machine without a trace of the deployment."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, gateway_mode=True)
    result = lab.exitwarden("uninstall", "--purge")
    ctx.check("the uninstall finishes", result.returncode == 0, result.stdout + result.stderr)
    left = lab.pi.run(["sh", "-c", "ls -A /etc/systemd/system /usr/local/bin /etc/sysctl.d /etc/modules-load.d /opt; "
                                   "ls -d /etc/exitwarden /etc/mihomo /opt/exitwarden 2>/dev/null; "
                                   "nft list tables; ip rule; ip -br link; ls /run/fakeinit/pid 2>/dev/null"]).stdout
    ctx.check("units, command, state, config, code and kernel settings are gone",
              not any(word in left for word in ("exitwarden", "mihomo", "Meta", ".service")), left)
    ctx.check("only the kernel's own routing rules remain", left.count("lookup") == 3, left)
    seen = lab.pi.probe("http", f"http://{L.SITE}/")
    ctx.check("the machine reaches the internet directly again", seen.get("peer") == L.HOME, seen)
    lab.pi.sh(f"ln -s {lab.mihomo} /usr/local/bin/mihomo")


@scenario
def takeover_from_pihy2(ctx):
    """The wizard refuses while pi-hy2 is installed, and imports its state once it is gone."""
    lab = ctx.lab
    if lab.pi.run(["test", "-x", "/usr/local/bin/exitwarden"]).returncode == 0:
        lab.exitwarden("uninstall", "--purge")
        lab.pi.sh(f"ln -s {lab.mihomo} /usr/local/bin/mihomo")
    state = {
        "version": 1,
        "nodes": [{"id": "n1", "type": "ss", "name": "node-b", "server": L.NODE_B, "port": 8388,
                   "cipher": "aes-256-gcm", "password": L.NODE_PASSWORD}],
        "subscriptions": [], "rules": [{"value": "example.org", "type": "auto", "policy": "DIRECT"}],
        "settings": {"mixed_port": 7891, "default_up": "50 Mbps", "dns_nameservers": [L.RESOLVER], "secret": "pihy2"},
        "webui": {"port": 9099, "bind": "0.0.0.0", "password": "pihy2-panel"},
        "active": "n1", "sub_interval_hours": 6, "_seq": 1, "_subseq": 0,
    }
    lab.pi.sh("mkdir -p /etc/pihy2 && cat > /etc/pihy2/state.json && touch /etc/systemd/system/pihy2-web.service",
              input=json.dumps(state))
    before = lab.pi.run(["sha256sum", "/etc/pihy2/state.json"]).stdout
    installer = ["bash", os.path.join(L.REPO, "install.sh")]
    refused = lab.pi.run(installer, input="\n" * 14, timeout=120)
    ctx.check("while pi-hy2 is installed the wizard stops and names it",
              refused.returncode != 0 and "pi-hy2 is installed" in refused.stdout and "pihy2-web.service" in refused.stdout,
              (refused.stdout + refused.stderr)[-800:])
    ctx.check("and nothing is deployed",
              lab.pi.run(["test", "-e", "/etc/systemd/system/mihomo.service"]).returncode != 0)
    lab.pi.sh("rm /etc/systemd/system/pihy2-web.service")
    result = lab.pi.run(installer, input="\n" * 14, timeout=300)
    ctx.check("with pi-hy2 gone the wizard imports its state and deploys with Enter alone",
              result.returncode == 0 and "imported from /etc/pihy2/state.json" in result.stdout,
              (result.stdout + result.stderr)[-1500:])
    lab.wait(lambda: lab.through(L.NODE_B), "traffic through the imported node", lab.snapshot, timeout=60)
    ctx.check("traffic flows through the node from the pi-hy2 state", True)
    panel = lab.client.probe("panel", f"http://{L.PI}:9099", "GET", "/api/state", "--password", "pihy2-panel")
    settings = (panel.get("body") or {}).get("settings", {}) if isinstance(panel.get("body"), dict) else {}
    ctx.check("the panel answers on the pi-hy2 port with the pi-hy2 password", panel.get("ok") is True, panel)
    ctx.check("the imported settings went through the wizard unchanged",
              settings.get("mixed_port") == 7891 and settings.get("default_up") == "50 Mbps", settings)
    stored = json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)
    ctx.check("the panel password is stored as a hash", stored["webui"]["password"].startswith("pbkdf2_sha256$"))
    ctx.check("the pi-hy2 file is unchanged", lab.pi.run(["sha256sum", "/etc/pihy2/state.json"]).stdout == before)
    lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"rm -rf /etc/pihy2; ln -s {lab.mihomo} /usr/local/bin/mihomo")


def main(mihomo: str, options) -> int:
    os.environ["EXITWARDEN_DIR"] = os.path.join(LAB, "scratch", "state")
    os.environ["EXITWARDEN_LOG_DIR"] = os.path.join(LAB, "scratch", "log")
    report = Report(options.verbose)
    wanted = [f for f in _SCENARIOS if not options.names or f.__name__ in options.names]
    unknown = set(options.names) - set(names())
    if unknown:
        print("unknown scenario: " + ", ".join(sorted(unknown)))
        return 2
    for function in wanted:
        print(f"== {function.__name__}: {(function.__doc__ or '').strip().splitlines()[0]}", flush=True)
        try:
            function(Context(mihomo, report))
        except Exception:
            report.check("the scenario ran to its end", False, traceback.format_exc())
    print()
    if report.failed:
        print(f"FAILED ({len(report.failed)} of {report.passed + len(report.failed)}): " + "; ".join(report.failed))
        return 1
    print(f"ALL PASS ({report.passed} checks)"
          + (f", {len(report.gaps)} known gaps: " + "; ".join(report.gaps) if report.gaps else ""))
    return 0
