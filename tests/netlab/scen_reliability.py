"""Scenarios of reliability: an apply that reloads mihomo without cutting a transfer, one that is
rolled back, two applies at once, subscription edits and figures, and, on a machine without
exitwarden, the wizard's kill switch prompt and later subscription fetch, the takeover of a real
pi-hy2 in place, the deployment from a backup, and an uninstall that leaves a mihomo of the user's
own as it was."""

from __future__ import annotations

import json
import os
import sys
import time

import lab as L
from common import (deployed, exercise, install_pihy2, mihomo_pid, node_link, remove_pihy2, run_installer,
                    serve_subscription, settle, stream, summary, without_exitwarden)
from scenarios import scenario

USERINFO = "upload=1073741824; download=4294967296; total=107374182400; expire=1924948800"
PROXIED = ("http", "https", "udp", "quic")


def _stream(seconds: int) -> str:
    """A transfer of pieces of 1000 bytes, one every 0.1 s, that lasts about `seconds`."""
    return f"http://site.test/stream?chunks={10 * seconds}&size=1000&interval=0.1"


def _stalls(progress: list) -> float:
    """The longest time in seconds between two pieces of a transfer."""
    times = [p["t"] for p in progress if "done" not in p]
    return max((b - a for a, b in zip(times, times[1:])), default=0.0)


@scenario(order=700)
def reload_keeps_connections(ctx):
    """A node change, a rule change and a subscription refresh reload mihomo without cutting a transfer."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    url = serve_subscription(lab, "reload", [node_link(L.NODE_A, "sub-a")])
    added = lab.panel("POST", "/api/subs", {"url": url, "name": "reload"})
    ctx.check("a subscription is added", (added.get("body") or {}).get("count") == 1, added)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    pid = mihomo_pid(lab)
    since, watching = lab.now(), exercise(lab)
    finish = stream(lab, _stream(18))
    time.sleep(3)
    applied_at = lab.now()
    node = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    second = ((node.get("body") or {}).get("added") or [{}])[0].get("id", "")
    rules = lab.panel("GET", "/api/state")["body"]["rules"]
    lab.panel("PUT", "/api/rules", {"rules": rules + [
        {"value": "rule.test", "type": "domain-suffix", "policy": "NODE", "node": second}]})
    applied = lab.panel("POST", "/api/apply").get("body") or {}
    ctx.check("a node and a rule change are applied by a reload",
              applied.get("ok") is True and "mihomo reloaded" in str(applied.get("message")), applied)
    time.sleep(2)
    serve_subscription(lab, "reload", [node_link(L.NODE_A, "sub-a"), node_link(L.NODE_B, "sub-b")])
    refreshed = lab.panel("POST", "/api/subs/update", {"id": "all"}).get("body") or {}
    reloaded_at = lab.now()
    ctx.check("a subscription refresh is applied by a reload too",
              refreshed.get("count") == 2 and "mihomo reloaded" in str(refreshed.get("applied")), refreshed)
    ctx.check("the mihomo process is the same", mihomo_pid(lab) == pid, f"{pid} -> {mihomo_pid(lab)}")
    progress = finish()
    last = progress[-1] if progress else {}
    ctx.check("the transfer started before the applies, was still under way after the last reload, and "
              "arrived whole", last.get("done") is True and last.get("started", applied_at) < applied_at
              and any(p["t"] > reloaded_at for p in progress if "done" not in p), last)
    ctx.check("and without a stall", _stalls(progress) < 2.0, f"longest gap {_stalls(progress):.1f} s")
    ctx.note(f"{last.get('bytes', 0)} bytes in {last.get('t', 0) - last.get('started', 0):.0f} s, "
             f"longest gap {_stalls(progress):.2f} s")
    seen = lab.pi.probe("http", "http://rule.test/")
    ctx.check("the rule change took effect: its domain goes through the node it names",
              seen.get("peer") == L.NODE_B, seen)
    ctx.check("other traffic still goes through node-a", lab.through(L.NODE_A))
    status = lab.kill_switch()
    ctx.check("the kill switch's gate is open, its watchdog and firewall active",
              status.get("gate") == "open" and status.get("watchdog") == "active"
              and status.get("firewall") == "active", status)
    attempts = watching()
    direct = [h for h in lab.direct(since) if h["service"] in PROXIED]
    ctx.check("nothing reached the internet directly during the reloads", not direct, summary(direct))
    ctx.note(f"{len(attempts)} requests during the reloads: "
             f"{sum(1 for a in attempts if a.get('peer') in (L.NODE_A, L.NODE_B))} through a node, "
             f"{sum(1 for a in attempts if not a.get('ok'))} without an answer")
    stopped = lab.panel("POST", "/api/service", {"action": "stop"})
    time.sleep(2)
    blocked = lab.pi.probe("http", f"http://{L.SITE}/", "--timeout", 3)
    ctx.check("with mihomo stopped after the reloads, the firewall still blocks", stopped.get("ok") and
              blocked.get("ok") is False, blocked)
    lab.panel("POST", "/api/service", {"action": "start"})
    sid = next(s["id"] for s in lab.panel("GET", "/api/state")["body"]["subscriptions"] if s["name"] == "reload")
    lab.panel("DELETE", f"/api/subs/{sid}")
    lab.panel("PUT", "/api/rules", {"rules": rules})
    lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False)


@scenario(order=710)
def apply_rolls_back(ctx):
    """A config that mihomo does not come up with is replaced by the last good one, and the apply says so."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    squatter = lab.pi.spawn([sys.executable, "-I", "-c",
                             "import socket, time\n"
                             "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                             "s.bind(('127.0.0.1', 9091)); s.listen(8); time.sleep(600)"], "squatter.log")
    try:
        good = lab.pi.run(["cat", "/etc/mihomo/config.yaml"]).stdout
        started = lab.now()
        applied = lab.configure(external_controller="127.0.0.1:9091")
        took = lab.now() - started
        message = str(applied.get("message"))
        ctx.check("an apply whose mihomo does not come up fails, and says that the last good config is back",
                  applied.get("ok") is False and "last good config was put back" in message, applied)
        ctx.check("with mihomo's log of the failed start", "Recent log of the failed start" in message
                  and len(message.split("Recent log of the failed start:", 1)[-1].strip()) > 0, message)
        ctx.note(f"the apply with its rollback took {took:.0f} s")
        ctx.check("the config on disk is the last good one again",
                  lab.pi.run(["cat", "/etc/mihomo/config.yaml"]).stdout == good)
        ctx.check("and mihomo runs it: traffic flows through the node", lab.through(L.NODE_A),
                  lab.pi.probe("http", "http://site.test/"))
        back = lab.configure(external_controller="127.0.0.1:9090")
        ctx.check("with the setting back, the state matches what runs", back.get("ok") is True
                  and "has not changed" in str(back.get("message")), back)
    finally:
        squatter.terminate()
        squatter.wait(timeout=10)
    settle(lab, kill_switch=False)


@scenario(order=720)
def two_applies_at_once(ctx):
    """Two applies at the same time run one after the other, and both succeed."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    saved = lab.panel("PUT", "/api/settings", {"settings": {"log_level": "info"}})
    ctx.check("a setting is saved", saved.get("ok") is True, saved)
    outputs = [os.path.join(lab.pi.dir, f"apply-{i}.log") for i in (1, 2)]
    for out in outputs:
        if os.path.exists(out):
            os.remove(out)
    runs = [lab.pi.spawn(["exitwarden", "apply"], os.path.basename(out)) for out in outputs]
    codes = [run.wait(timeout=240) for run in runs]
    texts = []
    for out in outputs:
        with open(out, encoding="utf-8", errors="replace") as f:
            texts.append(f.read())
    ctx.check("both applies succeed", codes == [0, 0], f"{codes}\n" + "\n---\n".join(texts))
    ctx.check("one of them waited for the other", sum("Another apply is running" in t for t in texts) == 1, texts)
    ctx.check("one loaded the config, the other found it loaded",
              sum("mihomo reloaded" in t for t in texts) == 1 and sum("has not changed" in t for t in texts) == 1,
              texts)
    ctx.check("traffic flows through the node", lab.through(L.NODE_A), lab.pi.probe("http", "http://site.test/"))
    lab.configure(log_level="warning")


@scenario(order=730)
def subscription_keeps_edits(ctx):
    """An edit of a subscription's node survives a refresh; the provider's traffic and expiry are shown."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    url = serve_subscription(lab, "edits", [node_link(L.NODE_A, "sub-a"), node_link(L.NODE_B, "sub-b")], USERINFO)
    added = lab.panel("POST", "/api/subs", {"url": url, "name": "edits"})
    ctx.check("the subscription is added with its two nodes", (added.get("body") or {}).get("count") == 2, added)
    state = lab.panel("GET", "/api/state")["body"]
    sub = next(s for s in state["subscriptions"] if s["name"] == "edits")
    ctx.check("its figures come from the subscription-userinfo header",
              sub.get("usage") == {"upload": 1073741824, "download": 4294967296, "total": 107374182400,
                                   "expire": 1924948800}, sub)
    listed = lab.exitwarden("sub", "list").stdout
    expiry = time.strftime("%Y-%m-%d", time.localtime(1924948800))
    ctx.check("exitwarden sub list shows the traffic used of the total and the expiry",
              f"traffic 5.00 GB of 100.00 GB used, expires on {expiry}" in listed, listed)
    node = next(n for n in state["nodes"] if n["name"] == "sub-b")
    body = {k: node.get(k, "") for k in ("name", "server", "port", "cipher", "password")}
    edited = lab.panel("PUT", f"/api/nodes/{node['id']}", dict(body, name="my-b", udp=False))
    ctx.check("a node of the subscription is edited", edited.get("ok") is True, edited)
    pid = mihomo_pid(lab)
    finish = stream(lab, _stream(12))
    time.sleep(2)
    # The provider renames its other node, so that the refresh changes the config.
    serve_subscription(lab, "edits", [node_link(L.NODE_A, "sub-a2"), node_link(L.NODE_B, "sub-b")], USERINFO)
    refreshed = lab.panel("POST", "/api/subs/update", {"id": sub["id"]}).get("body") or {}
    reloaded_at = lab.now()
    ctx.check("the subscription is refreshed and applied by a reload",
              refreshed.get("count") == 2 and "mihomo reloaded" in str(refreshed.get("applied")), refreshed)
    after = next(n for n in lab.panel("GET", "/api/state")["body"]["nodes"] if n["id"] == node["id"])
    ctx.check("after the refresh the node keeps its id and the edit, and says that it has local edits",
              after["name"] == "my-b" and after.get("udp") is False
              and after.get("local_edits") == {"name": "sub-b", "udp": None}, after)
    progress = finish()
    ctx.check("a transfer under way before and after the refresh arrived whole, from the same mihomo",
              progress and progress[-1].get("done") is True and mihomo_pid(lab) == pid
              and any(p["t"] > reloaded_at for p in progress if "done" not in p), progress[-1:])
    reverted = lab.panel("POST", f"/api/nodes/revert/{node['id']}")
    after = next(n for n in lab.panel("GET", "/api/state")["body"]["nodes"] if n["id"] == node["id"])
    ctx.check("dropping the edits gives the node the subscription's values",
              reverted.get("ok") is True and after["name"] == "sub-b" and "local_edits" not in after, after)
    lab.panel("DELETE", f"/api/subs/{sub['id']}")
    settle(lab, kill_switch=False)


def _wizard_answers(*answers) -> str:
    return "\n".join(answers) + "\n"


@scenario(order=960)
def takeover_in_place(ctx):
    """exitwarden takes over a real pi-hy2 in place; with the kill switch on, nothing leaves directly meanwhile."""
    lab = without_exitwarden(ctx.lab)
    installed = install_pihy2(lab)
    ctx.check("the original pi-hy2 installs and runs", installed.returncode == 0,
              (installed.stdout + installed.stderr)[-1500:])
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through pi-hy2's mihomo", lab.snapshot, timeout=60)
    pid = mihomo_pid(lab)
    since, watching = lab.now(), exercise(lab)
    # Enter for every question: take over, the imported values, and the kill switch on.
    result = lab.pi.run(["bash", os.path.join(L.REPO, "install.sh")], input="\n" * 16, timeout=300)
    output = result.stdout + result.stderr
    ctx.check("the wizard offers the takeover and finishes it", result.returncode == 0
              and "Take over pi-hy2 in place" in output and "imported from /etc/pihy2/state.json" in output,
              output[-2000:])
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through exitwarden's mihomo", lab.snapshot, timeout=60)
    attempts = watching()
    direct = [h for h in lab.direct(since) if h["service"] in PROXIED]
    ctx.check("nothing reached the internet directly during the takeover", not direct, summary(direct))
    ctx.note(f"{len(attempts)} attempts during the takeover: "
             f"{sum(1 for a in attempts if a.get('peer') == L.NODE_A)} through the node, "
             f"{sum(1 for a in attempts if not a.get('ok'))} blocked")
    ctx.check("mihomo was restarted once, with exitwarden's unit", mihomo_pid(lab) != pid and "mihomo (exitwarden)"
              in lab.pi.run(["cat", "/etc/systemd/system/mihomo.service"]).stdout)
    ctx.check("no copy of pi-hy2's unit is kept",
              lab.pi.run(["test", "-e", "/etc/systemd/system/mihomo.service.exitwarden-bak"]).returncode != 0)
    units = {u: (lab.pi.run(["systemctl", "is-active", u]).stdout.strip(),
                 lab.pi.run(["systemctl", "is-enabled", u]).stdout.strip())
             for u in ("pihy2-web.service", "pihy2-sub-update.timer")}
    ctx.check("pi-hy2's panel and timer are stopped and disabled",
              all(state == ("inactive", "disabled") for state in units.values()), units)
    kept = lab.pi.run(["sh", "-c", "ls -d /opt/pihy2 /etc/pihy2/state.json /usr/local/bin/pihy2"])
    ctx.check("pi-hy2's files are kept, and the wizard says how to remove them",
              kept.returncode == 0 and "rm -rf /opt/pihy2" in output and "pihy2 uninstall" in output, kept.stdout)
    ctx.check("the kill switch is on", lab.kill_switch().get("enabled") is True, lab.kill_switch())
    status = lab.panel("GET", "/api/status")
    ctx.check("exitwarden's panel answers on pi-hy2's port with pi-hy2's password", status.get("ok") is True, status)
    lab.exitwarden("uninstall", "--purge")
    ctx.check("uninstalling exitwarden does not bring pi-hy2's mihomo unit back",
              lab.pi.run(["test", "-e", "/etc/systemd/system/mihomo.service"]).returncode != 0)
    remove_pihy2(lab)
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")


@scenario(order=970)
def wizard_kill_switch_and_subscription(ctx):
    """The wizard asks about the kill switch, and fetches a subscription through the proxy once mihomo is up."""
    lab = without_exitwarden(ctx.lab)
    serve_subscription(lab, "wizard", [node_link(L.NODE_B, "sub-b")], USERINFO)
    url = "https://sub.test/sub/wizard"
    since = lab.now()
    answers = _wizard_answers("y", url, "",                 # a subscription, its name as offered
                              "y", node_link(L.NODE_A, "node-a"), "", "",   # a share link as well, added
                              "", "",                       # bandwidth as offered
                              "", "", "",                   # no rules, fallback through the proxy, no gateway mode
                              "",                           # Enter at the kill switch question
                              "", L.PANEL_PASSWORD)
    result = lab.pi.run(["bash", os.path.join(L.REPO, "install.sh")], input=answers, timeout=300)
    output = result.stdout + result.stderr
    ctx.check("the wizard deploys", result.returncode == 0, output[-2000:])
    ctx.check("it asks about the kill switch", "Switch on the kill switch? (Y/n)" in output, output[-3000:])
    ctx.check("on a first installation Enter switches it on", lab.kill_switch().get("enabled") is True,
              lab.kill_switch())
    ctx.check("it says that the subscription is fetched once mihomo is up",
              "fetched through the proxy once mihomo is up" in output, output[-3000:])
    fetched = lab.hits(since, service="https", path="/sub/wizard")
    ctx.check("the lab's request log shows the subscription fetched through the node, not from home",
              bool(fetched) and all(h["peer"] == L.NODE_A for h in fetched), summary(fetched))
    nodes = [n["name"] for n in lab.panel("GET", "/api/state")["body"]["nodes"]]
    ctx.check("its node is added", sorted(nodes) == ["node-a", "sub-b"], nodes)
    shown = next((line for line in output.splitlines() if line.strip().startswith("Exit IP: ")), "")
    asked = lab.hits(since, service="https", host="api.ipify.org")
    ctx.check("it shows the exit IP, which the exit IP service saw the lookup come from, through the node",
              L.NODE_A in shown and bool(asked) and all(h["peer"] == L.NODE_A for h in asked),
              f"{shown!r} {summary(asked)}")
    backup = lab.exitwarden("backup").stdout
    with open(os.path.join(lab.pi.dir, "backup.json"), "w", encoding="utf-8") as f:
        f.write(backup)
    lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")


@scenario(order=980)
def install_from_backup(ctx):
    """install.sh --from-backup deploys a backup without questions, with its panel password or a printed one."""
    lab = without_exitwarden(ctx.lab)
    path = os.path.join(lab.pi.dir, "backup.json")
    if not os.path.exists(path):
        result = run_installer(lab)
        ctx.check("an installation to take a backup of", result.returncode == 0, result.stdout[-1000:])
        with open(path, "w", encoding="utf-8") as f:
            f.write(lab.exitwarden("backup").stdout)
        without_exitwarden(lab)
    with open(path, encoding="utf-8") as f:
        state = json.load(f)
    installer = ["bash", os.path.join(L.REPO, "install.sh"), "--from-backup", path, "--yes"]
    result = lab.pi.run(installer, input="", timeout=300)
    output = result.stdout + result.stderr
    ctx.check("the backup is deployed without a question", result.returncode == 0 and "(y/N)" not in output
              and "(Y/n)" not in output, output[-2000:])
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    ctx.check("its nodes are in place", len(lab.panel("GET", "/api/state")["body"]["nodes"]) == len(state["nodes"]))
    ctx.check("the panel opens with the backup's password, and none is printed",
              lab.panel("GET", "/api/status").get("ok") is True and "Access password:" not in output)
    lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")
    state["webui"]["password"] = ""
    bare = os.path.join(lab.pi.dir, "backup-without-password.json")
    with open(bare, "w", encoding="utf-8") as f:
        json.dump(state, f)
    result = lab.pi.run(["bash", os.path.join(L.REPO, "install.sh"), "--from-backup", bare, "--yes"], input="",
                        timeout=300)
    printed = [line.split("Access password: ", 1)[1] for line in result.stdout.splitlines()
               if "Access password: " in line]
    password = printed[0].replace("\033[32m", "").replace("\033[0m", "").strip() if printed else ""
    ctx.check("without a password in the backup, one is generated and printed", result.returncode == 0 and password,
              result.stdout[-1500:])
    seen = lab.client.probe("panel", L.PANEL, "GET", "/api/status", "--password=" + password)
    ctx.check("and opens the panel", seen.get("ok") is True, seen)
    lab.exitwarden("uninstall", "--purge")
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")


OWN_UNIT = """[Unit]
Description=mihomo of the user
[Service]
Type=simple
ExecStart=/usr/local/bin/mihomo -d /etc/mihomo-own
[Install]
WantedBy=multi-user.target
"""


@scenario(order=990)
def own_mihomo_survives_uninstall(ctx):
    """A mihomo binary and unit that were there before exitwarden survive uninstall --purge, running as before."""
    lab = without_exitwarden(ctx.lab)
    lab.pi.sh("mkdir -p /etc/mihomo-own && cat > /etc/systemd/system/mihomo.service", input=OWN_UNIT)
    lab.pi.sh("printf 'mixed-port: 7899\\nexternal-controller: 127.0.0.1:9095\\nmode: direct\\n' "
              "> /etc/mihomo-own/config.yaml; systemctl enable mihomo; systemctl start mihomo")
    ctx.check("the user's mihomo runs", lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip() == "active")
    result = run_installer(lab)
    ctx.check("exitwarden installs over it", result.returncode == 0, (result.stdout + result.stderr)[-1500:])
    ctx.check("and runs its own mihomo", lab.through(L.NODE_A) and "mihomo (exitwarden)"
              in lab.pi.run(["cat", "/etc/systemd/system/mihomo.service"]).stdout)
    removed = lab.exitwarden("uninstall", "--purge")
    ctx.check("the uninstall finishes", removed.returncode == 0, removed.stdout + removed.stderr)
    ctx.check("the binary that was there before stays",
              lab.pi.run(["readlink", "/usr/local/bin/mihomo"]).stdout.strip() == lab.mihomo)
    ctx.check("the user's unit is back as it was",
              lab.pi.run(["cat", "/etc/systemd/system/mihomo.service"]).stdout == OWN_UNIT)
    state = (lab.pi.run(["systemctl", "is-enabled", "mihomo"]).stdout.strip(),
             lab.pi.run(["systemctl", "is-active", "mihomo"]).stdout.strip())
    ctx.check("enabled and running again, as it was found", state == ("enabled", "active"), state)
    ctx.check("its directory is untouched, exitwarden's is gone",
              lab.pi.run(["cat", "/etc/mihomo-own/config.yaml"]).stdout.startswith("mixed-port: 7899")
              and lab.pi.run(["test", "-e", "/etc/mihomo"]).returncode != 0)
    lab.pi.sh("systemctl stop mihomo; systemctl disable mihomo; "
              "rm -rf /etc/systemd/system/mihomo.service /etc/mihomo-own; systemctl daemon-reload")
