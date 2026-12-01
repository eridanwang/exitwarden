"""Scenarios of the deployment: the lab before anything is installed, install.sh and the wizard,
the traffic of the deployed pi, the self-test and the status command, uninstalling, and the
takeover from pi-hy2."""

from __future__ import annotations

import json
import os

import lab as L
from common import deployed, run_installer, settle, summary
from scenarios import scenario


@scenario(order=50)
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


@scenario(order=60)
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
    # The lab's init applies the unit's capability bound, as systemd does; mihomo runs within it.
    bits = {"CAP_DAC_OVERRIDE": 1, "CAP_DAC_READ_SEARCH": 2, "CAP_NET_BIND_SERVICE": 10, "CAP_NET_ADMIN": 12,
            "CAP_NET_RAW": 13, "CAP_SYS_PTRACE": 19, "CAP_SYS_TIME": 25}
    unit = lab.pi.run(["cat", "/etc/systemd/system/mihomo.service"]).stdout
    granted = next((line.split("=", 1)[1].split() for line in unit.splitlines()
                    if line.startswith("CapabilityBoundingSet=")), [])
    pid = lab.pi.run(["cat", "/run/fakeinit/pid/mihomo.service"]).stdout.strip()
    status = lab.pi.run(["cat", f"/proc/{pid}/status"]).stdout
    bound = next((int(line.split()[1], 16) for line in status.splitlines() if line.startswith("CapBnd:")), None)
    ctx.check("mihomo runs with only the capabilities its unit grants, and no new privileges",
              granted and bound == sum(1 << bits[c] for c in granted) and "NoNewPrivs:\t1" in status,
              f"{granted} {bound} {status[-300:]}")
    status = lab.panel("GET", "/api/status")
    ctx.check("the panel answers a device on the home network after login", status.get("ok") is True, status)
    refused = lab.client.probe("panel", L.PANEL, "GET", "/api/state")
    ctx.check("the panel refuses a request without login", refused.get("status") == 401, refused)


@scenario(order=70)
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


@scenario(order=170)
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
              "Gate: open" in once.stdout and "answers" in once.stdout, once.stdout + once.stderr)
    settle(lab, kill_switch=False)


@scenario(order=900)
def uninstall(ctx):
    """Uninstalling with --purge leaves the machine without a trace of the deployment."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True, gateway_mode=True)
    result = lab.exitwarden("uninstall", "--purge")
    ctx.check("the uninstall finishes", result.returncode == 0, result.stdout + result.stderr)
    left = lab.pi.run(["sh", "-c", "ls -A /etc/systemd/system /etc/sysctl.d /etc/modules-load.d /opt; "
                                   "ls -d /etc/exitwarden /etc/mihomo /opt/exitwarden 2>/dev/null; "
                                   "nft list tables; ip rule; ip -br link; ls /run/fakeinit/pid 2>/dev/null"]).stdout
    ctx.check("units, command, state, config, code and kernel settings are gone",
              not any(word in left for word in ("exitwarden", "mihomo", "Meta", ".service")), left)
    ctx.check("only the kernel's own routing rules remain", left.count("lookup") == 3, left)
    binaries = lab.pi.run(["ls", "-A", "/usr/local/bin"]).stdout.split()
    ctx.check("of /usr/local/bin only the mihomo binary that was there before the install is left",
              binaries == ["mihomo"], binaries)
    seen = lab.pi.probe("http", f"http://{L.SITE}/")
    ctx.check("the machine reaches the internet directly again", seen.get("peer") == L.HOME, seen)
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")


@scenario(order=950)
def takeover_from_pihy2(ctx):
    """The wizard stops when the takeover of pi-hy2 is declined, and imports its state once it is gone."""
    lab = ctx.lab
    if lab.pi.run(["test", "-x", "/usr/local/bin/exitwarden"]).returncode == 0:
        lab.exitwarden("uninstall", "--purge")
        lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")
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
    refused = lab.pi.run(installer, input="n\n" + "\n" * 14, timeout=120)
    ctx.check("while pi-hy2 is installed and its takeover is declined, the wizard stops and names it",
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
    panel = lab.client.probe("panel", f"http://{L.PI}:9099", "GET", "/api/state", "--password=pihy2-panel")
    settings = (panel.get("body") or {}).get("settings", {}) if isinstance(panel.get("body"), dict) else {}
    ctx.check("the panel answers on the pi-hy2 port with the pi-hy2 password", panel.get("ok") is True, panel)
    ctx.check("the imported settings went through the wizard unchanged",
              settings.get("mixed_port") == 7891 and settings.get("default_up") == "50 Mbps", settings)
    stored = json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)
    ctx.check("the panel password is stored as a hash", stored["webui"]["password"].startswith("pbkdf2_sha256$"))
    ctx.check("the pi-hy2 file is unchanged", lab.pi.run(["sha256sum", "/etc/pihy2/state.json"]).stdout == before)
    lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"rm -rf /etc/pihy2; ln -sfn {lab.mihomo} /usr/local/bin/mihomo")
