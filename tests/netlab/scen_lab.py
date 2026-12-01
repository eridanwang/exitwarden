"""Scenarios of the lab's internet as exitwarden's defaults meet it: DNS over HTTPS at the default
servers and TLS that the pi trusts, a port that the home router forwards to the pi, the command
line's backup and restore, and, on a machine without exitwarden, mihomo downloaded from GitHub by
the wizard and replaced by `exitwarden update`, straight from GitHub, through its API and through
a mirror, each download checked against its SHA-256."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse

import lab as L
from common import deployed, node_link, settle, summary, without_exitwarden
from scenarios import scenario

OTHER_VERSION = "v1.19.0"


@scenario(order=300)
def dns_over_https(ctx):
    """With exitwarden's default DNS servers, mihomo resolves over HTTPS through the node; the pi trusts the lab's TLS."""
    from exitwarden import settings
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    defaults = settings.default("dns_nameservers")
    stored = lab.panel("GET", "/api/state")["body"]["settings"]["dns_nameservers"]
    config = lab.pi.run(["cat", "/etc/mihomo/config.yaml"]).stdout
    ctx.check("the pi runs exitwarden's default DNS servers, which are DNS over HTTPS at the lab's addresses",
              stored == defaults and all(url in config for url in defaults)
              and {urllib.parse.urlsplit(url).hostname for url in defaults} == set(L.DOH), stored)
    since = lab.now()
    seen = lab.pi.probe("dns", L.ROUTER, "time.lab.com")
    queries = lab.hits(since, service="dns", name="time.lab.com")
    ctx.check("a name outside fake-ip gets its real address from the default servers, over HTTPS",
              seen.get("answers") == [L.SITE] and bool(queries)
              and all(h.get("transport") == "https" and h["local"] in L.DOH for h in queries),
              f"{seen} {summary(queries)}")
    ctx.check("the queries arrive from the node, not from the home address",
              bool(queries) and all(h["peer"] == L.NODE_A for h in queries), summary(queries))
    for method in ("GET", "POST"):
        mark = lab.now()
        seen = lab.pi.probe("doh", f"https://{L.DOH[0]}/dns-query", "site.test",
                            *(["--post"] if method == "POST" else []))
        asked = lab.hits(mark, service="dns", name="site.test", transport="https", method=method)
        ctx.check(f"the lab answers DNS over HTTPS by {method}, as RFC 8484 has it, here through the node",
                  seen.get("answers") == [L.SITE] and seen.get("type") == "application/dns-message"
                  and bool(asked) and all(h["peer"] == L.NODE_A for h in asked), f"{seen} {summary(asked)}")
    seen = lab.pi.probe("http", "https://site.test/")
    ctx.check("Python on the pi verifies the lab's certificate", seen.get("peer") == L.NODE_A, seen)
    curl = lab.pi.run(["curl", "-sS", "--max-time", "10", "https://site.test/"])
    ctx.check("so does curl", curl.returncode == 0 and L.NODE_A in curl.stdout, curl.stdout + curl.stderr)
    probes = lab.wait(lambda: lab.hits(since, service="http", host="www.gstatic.com", path="/generate_204"),
                      "a test URL of the kill switch", lambda: lab.unit_log("exitwarden-guard"), timeout=30)
    ctx.check("the kill switch's default test URL is fetched on its own name and address, through the node",
              all(h["peer"] == L.NODE_A and h["local"] == L.SERVICES["www.gstatic.com"] for h in probes),
              summary(probes))
    mark = lab.now()
    status = lab.exitwarden("status", "--ip").stdout
    asked = lab.hits(mark, service="https", host="api.ipify.org")
    ctx.check("the default exit IP service answers over HTTPS, asked through the node",
              f"Exit IP       : {L.NODE_A}" in status and bool(asked)
              and all(h["peer"] == L.NODE_A for h in asked), f"{status[:400]} {summary(asked)}")
    failed = [h for h in lab.hits(since, service="https") if h.get("error")]
    ctx.check("no TLS handshake with the lab failed meanwhile", not failed, failed[:3])
    direct = [h for h in lab.direct(since) if h["service"] in ("https", "dns")]
    ctx.check("no DNS and no HTTPS left the home network directly", not direct, summary(direct))
    seen = lab.client.probe("http", f"https://{L.SITE}/")
    ctx.check("the client, which does not trust the lab's CA, refuses the certificate",
              seen.get("stage") == "tls" and seen.get("error") == "tls", seen)
    settle(lab, kill_switch=False)


def _reply_counters(lab) -> dict:
    """Packets from the forwarded port that left the pi, by the interface they left through."""
    listed = lab.pi.run(["nft", "list", "chain", "inet", "lab_replies", "postrouting"]).stdout
    counts = {"eth0": 0, "Meta": 0, "all": 0}
    for line in listed.splitlines():
        packets = re.search(r"counter packets (\d+)", line)
        if packets:
            device = re.search(r'oifname "([^"]+)"', line)
            counts[device.group(1) if device else "all"] = int(packets.group(1))
    counts["elsewhere"] = counts.pop("all") - counts["eth0"] - counts["Meta"]
    return counts


@scenario(order=310)
def inbound_connections(ctx):
    """A port the home router forwards to the pi answers a machine on the internet in every mode, and the replies go back the way the connection came."""
    lab = deployed(ctx)
    ready = os.path.join(lab.pi.dir, "inbound-ready")
    service = lab.pi.spawn([sys.executable, "-I", "-B", os.path.join(L.HERE, "services.py"),
                            "--log", lab.hit_log(lab.pi), "--ready", ready,
                            "--tcp", f"{L.PI}:{L.FORWARDED_PORT}:inbound"], "inbound.log")
    watch = ("table inet lab_replies\ndelete table inet lab_replies\ntable inet lab_replies {\n"
             "    chain postrouting {\n        type filter hook postrouting priority 100; policy accept;\n"
             + "".join(f"        tcp sport {L.FORWARDED_PORT} {match}counter\n"
                       for match in ('oifname "eth0" ', 'oifname "Meta" ', "")) + "    }\n}\n")
    try:
        lab.wait(lambda: os.path.exists(ready), "the service on the pi", lambda: lab.pi.log("inbound.log"))
        for kill_switch, gateway in ((False, False), (True, False), (True, True), (False, True)):
            settle(lab, kill_switch=kill_switch, gateway_mode=gateway)
            lab.pi.sh("nft -f -", input=watch)
            seen = lab.remote.probe("tcp", L.HOME, L.FORWARDED_PORT, "--timeout", 5)
            counts = _reply_counters(lab)
            label = f"kill switch {'on' if kill_switch else 'off'}, gateway mode {'on' if gateway else 'off'}"
            ctx.check(f"{label}: a machine on the internet reaches the forwarded port, and the pi sees its address",
                      seen.get("ok") is True and seen.get("peer") == L.REMOTE, seen)
            ctx.check(f"{label}: the replies leave through the home network, back through the router's NAT",
                      counts["eth0"] > 0 and counts["Meta"] == 0 and counts["elsewhere"] == 0, counts)
            ctx.note(f"{label}: replies left through eth0 {counts['eth0']}, through the TUN device "
                     f"{counts['Meta']}, elsewhere {counts['elsewhere']} (packets)")
    finally:
        lab.pi.run(["nft", "delete", "table", "inet", "lab_replies"])
        service.terminate()
        service.wait(timeout=10)
    settle(lab, kill_switch=False, gateway_mode=False)


@scenario(order=320)
def backup_and_restore(ctx):
    """`exitwarden backup` and `exitwarden restore --apply`: what was changed meanwhile is undone, the restored state is what runs, and the secret mihomo runs with stays."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    taken = lab.exitwarden("backup")
    try:
        backup = json.loads(taken.stdout)
    except ValueError:
        backup = {}
    ctx.check("`exitwarden backup` prints the state", taken.returncode == 0 and bool(backup.get("nodes")),
              taken.stdout[-300:] + taken.stderr)
    lab.pi.sh("umask 077; cat > /root/exitwarden-backup.json", input=taken.stdout)
    rules = lab.panel("GET", "/api/state")["body"]["rules"]
    added = lab.panel("POST", "/api/nodes", {"text": node_link(L.NODE_B, "node-b")})
    second = ((added.get("body") or {}).get("added") or [{}])[0].get("id", "")
    lab.panel("POST", "/api/active", {"id": second})
    lab.panel("PUT", "/api/rules", {"rules": rules + [{"value": "restore.test", "type": "domain-suffix",
                                                       "policy": "DIRECT"}]})
    changed = lab.configure(kill_switch=False, log_level="info")
    rotated = lab.exitwarden("rotate-secret")
    secret = json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)["settings"]["secret"]
    lab.wait(lambda: lab.through(L.NODE_B), "traffic through node-b", lab.snapshot, timeout=60)
    ctx.check("after the backup: another node is the exit, a rule sends restore.test direct, the kill switch is "
              "off and the controller has a new secret",
              changed.get("ok") is True and rotated.returncode == 0 and secret != backup["settings"]["secret"]
              and lab.pi.probe("http", "http://restore.test/").get("peer") == L.HOME,
              f"{changed} {rotated.stdout}")
    restored = lab.exitwarden("restore", "/root/exitwarden-backup.json", "--apply")
    ctx.check("`exitwarden restore --apply` restores the backup and applies it",
              restored.returncode == 0 and f"State restored: nodes {len(backup['nodes'])}" in restored.stdout
              and "Config applied" in restored.stdout, restored.stdout + restored.stderr)
    lab.wait(lambda: lab.gate() == "open", "the gate to open",
             lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    state = lab.panel("GET", "/api/state")["body"]
    ctx.check("the state is the backup's: its nodes, the exit, its rules and its settings",
              state["nodes"] == backup["nodes"] and state["active"] == backup["active"]
              and state["rules"] == backup["rules"]
              and state["settings"] == {k: v for k, v in backup["settings"].items() if k != "secret"},
              json.dumps(state)[:600])
    diff = lab.exitwarden("config", "--diff").stdout
    ctx.check("mihomo runs it: the config on disk is the one the restored state renders",
              "No difference" in diff, diff)
    ctx.check("traffic leaves through node-a again, restore.test with it",
              lab.through(L.NODE_A) and lab.pi.probe("http", "http://restore.test/").get("peer") == L.NODE_A,
              lab.pi.probe("http", "http://restore.test/"))
    status = lab.kill_switch()
    ctx.check("the kill switch is on again, its gate open, its watchdog and firewall active",
              status.get("gate") == "open" and status.get("watchdog") == "active"
              and status.get("firewall") == "active", status)
    kept = json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)["settings"]["secret"]
    ctx.check("the controller keeps the secret mihomo was started with, and the panel its password",
              kept == secret and lab.panel("GET", "/api/status").get("ok") is True, kept)
    ctx.check("the state from before the restore is kept next to it",
              lab.pi.run(["test", "-s", "/etc/exitwarden/state.json.pre-restore"]).returncode == 0)
    lab.pi.run(["rm", "-f", "/root/exitwarden-backup.json"])
    if second and any(n["id"] == second for n in state["nodes"]):
        lab.panel("DELETE", f"/api/nodes/{second}")
    settle(lab, kill_switch=False)


# ---------------------------------------------------------------- mihomo from GitHub
def _release():
    """(version, name of the release asset, its SHA-256) of the pinned release for this machine."""
    from exitwarden import host, mihomo
    url, version = mihomo.pinned_url()
    return version, url.rsplit("/", 1)[1], mihomo.PINNED_SHA256[host.detect_arch()]


def without_mihomo(lab):
    """The lab with exitwarden taken off the pi and no mihomo binary in place."""
    without_exitwarden(lab)
    lab.pi.sh("rm -f /usr/local/bin/mihomo")
    return lab


def _wizard(lab, *after):
    """Run install.sh on a machine without mihomo: one node, the kill switch off, everything else
    as offered, no download mirror, then the answers in `after`."""
    answers = ["",                                   # no subscription
               node_link(L.NODE_A, "node-a"), "",    # one share link, then the empty line that ends the paste
               "",                                   # add it
               "", "",                               # bandwidth up and down as offered
               "", "", "",                           # no custom rules, fallback through the proxy, no gateway mode
               "n",                                  # no kill switch
               "",                                   # panel port as offered
               L.PANEL_PASSWORD,
               "",                                   # download mirror: none, straight from GitHub
               *after]
    return lab.pi.run(["bash", os.path.join(L.REPO, "install.sh")], input="\n".join(answers) + "\n", timeout=300)


def _is_release(lab) -> bool:
    """Whether the pi's mihomo binary is the pinned release, unpacked: a file of its own, not the
    lab's binary through a link."""
    return (lab.pi.run(["test", "-L", "/usr/local/bin/mihomo"]).returncode != 0
            and lab.pi.run(["cmp", "-s", "/usr/local/bin/mihomo", lab.mihomo]).returncode == 0)


def downloaded(ctx):
    """The lab with exitwarden deployed by the wizard with a mihomo binary it downloaded."""
    lab = ctx.lab
    lab.restore()
    if lab.pi.run(["test", "-x", "/usr/local/bin/exitwarden"]).returncode != 0 or not _is_release(lab):
        without_mihomo(lab)
        result = _wizard(lab)
        if result.returncode != 0:
            raise L.LabError("the installer failed:\n" + (result.stdout + result.stderr)[-2000:])
    return lab


def put_other_version(lab) -> None:
    """Put a mihomo of another version in place of the pi's binary: a script that reports
    OTHER_VERSION and runs the lab's binary for everything else."""
    from exitwarden import host
    script = (f"#!/bin/sh\nif [ \"$1\" = -v ]; then\n"
              f"    echo 'Mihomo Meta {OTHER_VERSION} linux {host.detect_arch()} with go1.24.0'\n    exit 0\nfi\n"
              f"exec {lab.mihomo} \"$@\"\n")
    lab.pi.sh("cat > /usr/local/bin/mihomo.other; chmod 755 /usr/local/bin/mihomo.other; "
              "mv -f /usr/local/bin/mihomo.other /usr/local/bin/mihomo", input=script)


def _download_hits(lab, since: float) -> dict:
    """The requests of GitHub's hosts and the mirror since `since`, by host."""
    return {name: lab.hits(since, service="https", host=name)
            for name in ("api.github.com", "github.com", L.OBJECT_HOST, "mirror.test")}


@scenario(order=971)
def tampered_download_is_refused(ctx):
    """On a machine without mihomo, the wizard refuses a download that is not the pinned release, and nothing is installed."""
    lab = without_mihomo(ctx.lab)
    since = lab.now()
    lab.tamper(True)
    try:
        result = _wizard(lab, "n")                   # no second try
    finally:
        lab.tamper(False)
    output = result.stdout + result.stderr
    ctx.check("the wizard stops and names the SHA-256 that does not match",
              result.returncode != 0 and "SHA-256 mismatch" in output, output[-1500:])
    left = lab.pi.run(["sh", "-c", "ls -A /usr/local/bin /etc/systemd/system; ls -d /tmp/mihomo-* 2>/dev/null"])
    left = left.stdout
    ctx.check("nothing is installed: no mihomo binary, no unit, no download left behind",
              "mihomo" not in left and ".service" not in left, left)
    hits = _download_hits(lab, since)
    fetched = hits["github.com"] + hits[L.OBJECT_HOST]
    ctx.check("the download was made from home, as no proxy runs yet, and GitHub's object host delivered the file",
              bool(hits["github.com"]) and bool(hits[L.OBJECT_HOST]) and all(h["peer"] == L.HOME for h in fetched),
              summary(fetched))
    lab.exitwarden("uninstall", "--purge")


@scenario(order=972)
def wizard_downloads_mihomo(ctx):
    """On a machine without mihomo, the wizard downloads the pinned release from GitHub, verifies it and deploys with it."""
    version, asset, _ = _release()
    lab = without_mihomo(ctx.lab)
    since = lab.now()
    result = _wizard(lab)
    output = result.stdout + result.stderr
    ctx.check("the wizard downloads mihomo from GitHub, verifies its SHA-256 and deploys",
              result.returncode == 0 and f"Downloading mihomo {version} from https://github.com/" in output
              and "SHA-256 verified" in output, output[-2000:])
    ctx.check("the binary in place is the release, unpacked", _is_release(lab))
    hits = _download_hits(lab, since)
    ctx.check("it installs the pinned release: GitHub's API is not asked for the latest one",
              not hits["api.github.com"], summary(hits["api.github.com"]))
    ctx.check("github.com redirected the download to its object host, which delivered the file",
              [h["path"] for h in hits["github.com"]] == [f"/MetaCubeX/mihomo/releases/download/{version}/{asset}"]
              and len(hits[L.OBJECT_HOST]) == 1, summary(sum(hits.values(), [])))
    fetched = hits["github.com"] + hits[L.OBJECT_HOST]
    ctx.check("the lab's request log shows that this first download left directly from home: no proxy runs yet",
              all(h["peer"] == L.HOME for h in fetched), summary(fetched))
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    ctx.check("mihomo runs from the downloaded binary, and traffic flows through the node", True)


@scenario(order=973)
def update_replaces_another_version(ctx):
    """`exitwarden update` replaces a mihomo of another version with the pinned release, and --latest with the release GitHub's API names, downloaded through the proxy."""
    from exitwarden import mihomo
    version, asset, sha256 = _release()
    lab = downloaded(ctx)
    settle(lab, kill_switch=False)
    seen = lab.pi.probe("http", f"https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/{version}")
    listed = {a.get("name"): a.get("digest") for a in (seen.get("body") or {}).get("assets", [])} \
        if isinstance(seen.get("body"), dict) else {}
    ctx.check("GitHub's API describes the pinned release with the SHA-256 that exitwarden pins",
              listed.get(asset) == f"sha256:{sha256}", seen)
    for argv, label in ((["update"], "the pinned release"), (["update", "--latest"], "the latest release")):
        put_other_version(lab)
        pid = lab.pi.run(["cat", "/run/fakeinit/pid/mihomo.service"]).stdout.strip()
        since = lab.now()
        updated = lab.exitwarden(*argv)
        ctx.check(f"`exitwarden {' '.join(argv)}` replaces {OTHER_VERSION} with {label}, verified, and restarts "
                  "mihomo", updated.returncode == 0 and "SHA-256 verified" in updated.stdout
                  and f"Installed: {OTHER_VERSION}; installing {version}" in updated.stdout
                  and f"mihomo {version} is installed and running" in updated.stdout
                  and lab.pi.run(["cat", "/run/fakeinit/pid/mihomo.service"]).stdout.strip() != pid,
                  updated.stdout + updated.stderr)
        ctx.check("  the binary in place is the release", _is_release(lab)
                  and version in lab.pi.run(["/usr/local/bin/mihomo", "-v"]).stdout)
        hits = _download_hits(lab, since)
        api = [h["path"] for h in hits["api.github.com"]]
        latest = "--latest" in argv
        ctx.check("  GitHub's API was asked for the latest release" if latest else "  GitHub's API was not asked",
                  api == ["/repos/MetaCubeX/mihomo/releases/latest"] if latest else not api, api)
        asked = sum(hits.values(), [])
        ctx.check("  the lab's request log shows the download through the proxy, from the node",
                  bool(hits["github.com"]) and bool(hits[L.OBJECT_HOST]) and all(h["peer"] == L.NODE_A for h in asked),
                  summary(asked))
        lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    again = lab.exitwarden("update")
    ctx.check("with the pinned release in place, `exitwarden update` has nothing to do",
              again.returncode == 0 and f"mihomo {mihomo.PINNED_VERSION} is installed already" in again.stdout,
              again.stdout + again.stderr)


@scenario(order=974)
def download_through_a_mirror(ctx):
    """With a download mirror and the kill switch on, `exitwarden update` downloads mihomo through the mirror and the proxy, and refuses what the mirror alters."""
    version, _, _ = _release()
    lab = downloaded(ctx)
    settle(lab, kill_switch=True)
    chosen = lab.exitwarden("settings", "github_mirror", L.MIRROR)
    ctx.check("the mirror is accepted as a setting: its name resolves to a public address",
              chosen.returncode == 0, chosen.stdout + chosen.stderr)
    try:
        put_other_version(lab)
        since = lab.now()
        lab.tamper(True)
        try:
            refused = lab.exitwarden("update")
        finally:
            lab.tamper(False)
        ctx.check("a file the mirror alters is refused, since the checksum did not come through the mirror",
                  refused.returncode != 0 and "SHA-256 mismatch" in refused.stdout, refused.stdout + refused.stderr)
        ctx.check("  and the binary in place stays as it was",
                  OTHER_VERSION in lab.pi.run(["/usr/local/bin/mihomo", "-v"]).stdout
                  and lab.pi.run(["test", "-e", "/usr/local/bin/mihomo.new"]).returncode != 0)
        updated = lab.exitwarden("update")
        ctx.check("the release from the mirror is verified and installed",
                  updated.returncode == 0 and f"through the mirror {L.MIRROR}" in updated.stdout
                  and "SHA-256 verified" in updated.stdout
                  and f"mihomo {version} is installed and running" in updated.stdout and _is_release(lab),
                  updated.stdout + updated.stderr)
        hits = _download_hits(lab, since)
        ctx.check("the mirror was asked for the GitHub URL behind its prefix, through the node, and GitHub was not",
                  bool(hits["mirror.test"])
                  and all(h["path"].startswith("/https://github.com/MetaCubeX/mihomo/releases/download/")
                          and h["peer"] == L.NODE_A for h in hits["mirror.test"])
                  and not hits["github.com"] and not hits[L.OBJECT_HOST], summary(sum(hits.values(), [])))
        lab.wait(lambda: lab.gate() == "open" and lab.through(L.NODE_A), "traffic through node-a",
                 lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
    finally:
        lab.exitwarden("settings", "github_mirror", "")
    removed = lab.exitwarden("uninstall", "--purge")
    ctx.check("uninstall --purge removes the binary exitwarden downloaded",
              removed.returncode == 0 and lab.pi.run(["test", "-e", "/usr/local/bin/mihomo"]).returncode != 0,
              removed.stdout + removed.stderr)
    lab.pi.sh(f"ln -sfn {lab.mihomo} /usr/local/bin/mihomo")
