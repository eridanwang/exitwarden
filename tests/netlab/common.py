"""What the lab's scenarios share: a fresh state for scenarios that use exitwarden as a library,
the links of the lab's nodes, the deployment on the pi, settings applied until traffic flows,
requests watched while mihomo is disturbed, and a compact form of what the internet saw."""

from __future__ import annotations

import base64
import json
import os
import sys
import time

import lab as L

LAB = L.LAB


UUID = "11111111-2222-3333-4444-555555555555"


def vmess_link(**fields) -> str:
    body = {"v": "2", "ps": "vmess", "add": "vm.example.com", "port": "443", "id": UUID, "aid": "0",
            "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "", "tls": ""}
    body.update(fields)
    return "vmess://" + base64.b64encode(json.dumps(body).encode()).decode()


_serial = iter(range(1, 1 << 30))


def new_store():
    """An empty state in the lab's scratch directory."""
    from exitwarden import store
    return store.Store(os.path.join(LAB, "scratch", f"state-{next(_serial)}.json"))


def node_link(address: str, name: str) -> str:
    """Share link of a lab node."""
    secret = base64.urlsafe_b64encode(f"aes-256-gcm:{L.NODE_PASSWORD}".encode()).decode().rstrip("=")
    return f"ss://{secret}@{address}:8388#{name}"


def run_installer(lab):
    """Run install.sh on the pi and answer the wizard: one node, everything else as offered."""
    answers = ["",                                   # no subscription
               node_link(L.NODE_A, "node-a"), "",    # one share link, then the empty line that ends the paste
               "",                                   # add it
               "", "",                               # bandwidth up and down as offered
               "", "", "",                           # no custom rules, fallback through the proxy, no gateway mode
               "n",                                  # no kill switch: the scenarios switch it on themselves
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


def summary(hits: list) -> str:
    """Hits in a compact form for a failed check."""
    return "; ".join(sorted({f"{h['service']} {h.get('name') or h.get('host') or ''}{h.get('path', '')} "
                             f"from {h['peer']} to {h['local']}" for h in hits})) or "none"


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


def node_id(lab, name: str) -> str:
    """Id of the node with this name in the pi's state."""
    nodes = lab.panel("GET", "/api/state")["body"]["nodes"]
    return next(n["id"] for n in nodes if n["name"] == name)


def protocol_links(address: str) -> dict:
    """Share links for every protocol and transport that a lab node offers, by node name."""
    tls = f"sni={L.NODE_NAME}&allowInsecure=1"
    vless = f"vless://{L.NODE_UUID}@{address}"
    trojan = f"trojan://{L.NODE_PASSWORD}@{address}"

    def vmess(name: str, listener: str, **fields) -> str:
        return vmess_link(ps=name, add=address, port=str(L.PORTS[listener]), id=L.NODE_UUID, **fields)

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


def stop_mihomo(lab) -> None:
    """Stop the pi's mihomo through the panel and wait until it has stopped."""
    lab.panel("POST", "/api/service", {"action": "stop"})
    lab.wait(lambda: lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() != "active", "mihomo to stop")


def start_mihomo(lab) -> None:
    """Start the pi's mihomo through the panel and wait until traffic flows through node-a."""
    lab.panel("POST", "/api/service", {"action": "start"})
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)


def leak_checks(lab) -> dict:
    """The leak self-test as the panel runs it: (status, detail) of each check, by its key."""
    body = lab.panel("POST", "/api/selftest/leak", timeout=90).get("body") or {}
    result = body.get("result") if isinstance(body, dict) else None
    return {c["key"]: (c["status"], c["detail"]) for c in (result or {}).get("checks", [])}


def gate_history(lab) -> list:
    """The gate's history as the panel shows it, newest first."""
    body = lab.panel("GET", "/api/killswitch/history").get("body") or {}
    return body.get("history", []) if isinstance(body, dict) else []
def mihomo_pid(lab) -> str:
    """The PID of the pi's mihomo process, as the lab's init system keeps it."""
    return lab.pi.run(["cat", "/run/fakeinit/pid/mihomo.service"]).stdout.strip()


def stream(lab, url: str):
    """Start a download on the pi that lasts a while (the lab's /stream). Returns a function that
    waits for it to end and returns its progress: a line for each piece that arrived, then one
    that says whether the whole body arrived."""
    out = os.path.join(lab.pi.dir, f"stream-{next(_serial)}.jsonl")
    process = lab.pi.spawn([sys.executable, "-I", "-B", os.path.join(L.HERE, "probe.py"), "stream", url,
                            "--out", out], "stream.log")

    def finish(timeout: float = 180) -> list:
        process.wait(timeout=timeout)
        with open(out, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    return finish


def serve_subscription(lab, name: str, links: list, userinfo: str = "") -> str:
    """Put a subscription with these share links on the lab's internet, with a
    subscription-userinfo header when `userinfo` is given. Returns its URL."""
    folder = os.path.join(lab.inet.dir, "www", "sub")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name), "wb") as f:
        f.write(base64.b64encode("\n".join(links).encode()))
    headers = os.path.join(folder, name + ".headers")
    if userinfo:
        with open(headers, "w", encoding="utf-8") as f:
            json.dump({"subscription-userinfo": userinfo}, f)
    elif os.path.exists(headers):
        os.remove(headers)
    return f"http://sub.test/sub/{name}"


def without_exitwarden(lab):
    """The lab with exitwarden taken off the pi by `uninstall --purge` when it is installed, and
    the mihomo binary that the lab provides in place."""
    lab.restore()
    if lab.pi.run(["test", "-x", "/usr/local/bin/exitwarden"]).returncode == 0:
        lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")
    return lab


PIHY2_COMMIT = "3b1bb2e"                      # pi-hy2 as exitwarden started from it, in this repository


def install_pihy2(lab):
    """Install the original pi-hy2 on the pi from the git history of this repository and answer
    its wizard: the deployment menu it shows for the mihomo binary that is in place, one node,
    everything else as offered, the lab's panel password."""
    import io
    import subprocess
    import tarfile
    source = os.path.join(lab.pi.dir, "pihy2-source")
    if not os.path.exists(source):
        archive = subprocess.run(["git", "-C", L.REPO, "archive", "--format=tar", PIHY2_COMMIT],
                                 capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            try:
                tar.extractall(source, filter="data")
            except TypeError:                 # a Python without extraction filters
                tar.extractall(source)
    answers = ["1",                                  # go on with the deployment wizard
               "",                                   # no subscription
               node_link(L.NODE_A, "node-a"), "",    # one share link, then the empty line that ends the paste
               "",                                   # add it
               "", "",                               # bandwidth up and down as offered
               "", "", "",                           # no custom rules, fallback through the proxy, no gateway mode
               "",                                   # panel port as offered
               L.PANEL_PASSWORD]
    return lab.pi.run(["bash", os.path.join(source, "install.sh")], input="\n".join(answers) + "\n", timeout=300)


def remove_pihy2(lab) -> None:
    """Remove what pi-hy2 leaves on the pi once exitwarden has taken it over and gone again."""
    lab.pi.sh("rm -rf /opt/pihy2 /etc/pihy2 /var/log/pihy2 /usr/local/bin/pihy2 /etc/mihomo "
              "/etc/systemd/system/pihy2-web.service /etc/systemd/system/pihy2-sub-update.service "
              "/etc/systemd/system/pihy2-sub-update.timer /etc/modules-load.d/pihy2-tun.conf "
              "/etc/sysctl.d/99-pihy2.conf; systemctl daemon-reload")
