"""Scenarios: deployments from what this repository publishes. A new user's first deployment from a
release archive or a git clone, on a machine that has never had exitwarden, and the clean machine
after its uninstall; and the update of a host that an earlier version deployed. In the first two
only committed files take part: the archive is made with git archive from HEAD, and the clone is a
git clone of the repository."""

from __future__ import annotations

import os

import lab as L
from common import deployed, node_link, settle, summary, without_exitwarden
from scenarios import scenario

FRESH_ANSWERS = ["",                                   # no subscription
                 node_link(L.NODE_A, "node-a"), "",    # one share link, then the empty line that ends the paste
                 "",                                   # add it
                 "", "",                               # bandwidth up and down as offered
                 "", "", "",                           # no custom rules, fallback through the proxy, no gateway mode
                 "",                                   # the kill switch as offered: on, for a first installation
                 "",                                   # panel port as offered
                 L.PANEL_PASSWORD,
                 ""]                                   # download mirror: none


def _install(lab, source: str):
    """Run the install.sh of a source tree on the pi and answer the wizard as a new user would."""
    return lab.pi.run(["bash", os.path.join(source, "install.sh")], input="\n".join(FRESH_ANSWERS) + "\n",
                      timeout=420)


def _deployment_works(ctx, lab, label: str, since: float) -> None:
    """The checks that a first deployment works: services, traffic, the panel, the self-tests."""
    states = {unit: lab.pi.run(["systemctl", "is-active", unit]).stdout.strip()
              for unit in ("mihomo", "exitwarden-web", "exitwarden-guard", "exitwarden-firewall")}
    ctx.check(f"{label}: mihomo, the panel, the kill switch's watchdog and the firewall run",
              set(states.values()) == {"active"}, states)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=90)
    ctx.check(f"{label}: the host's traffic leaves through the node", True)
    lab.wait(lambda: lab.panel("GET", "/api/status").get("ok"), "the panel to answer",
             lambda: lab.unit_log("exitwarden-web"), timeout=60)
    ctx.check(f"{label}: the panel answers a device on the home network with the password", True)
    test = lab.exitwarden("selftest")
    ctx.check(f"{label}: the self-test passes", test.returncode == 0, test.stdout[-1500:] + test.stderr[-500:])
    leak = lab.exitwarden("selftest", "--leak")
    ctx.check(f"{label}: the leak self-test passes", leak.returncode == 0, leak.stdout[-1500:] + leak.stderr[-500:])
    code = lab.pi.run(["ls", "-A", "/opt/exitwarden"]).stdout.split()
    ctx.check(f"{label}: /opt/exitwarden holds the package, the panel, the docs, the README and the license only",
              sorted(code) == ["LICENSE", "README.md", "docs", "exitwarden", "web"], code)
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "dns")
              and h.get("host") not in ("github.com", L.OBJECT_HOST)]
    ctx.check(f"{label}: apart from mihomo's first download nothing reached the internet straight from home",
              not direct, summary(direct))


def _uninstall_leaves_a_clean_machine(ctx, lab, label: str, downloaded: bool) -> None:
    result = lab.exitwarden("uninstall", "--purge")
    ctx.check(f"{label}: uninstall --purge finishes", result.returncode == 0, result.stdout + result.stderr)
    left = lab.pi.run(["sh", "-c", "ls -d /opt/exitwarden /etc/exitwarden /etc/mihomo /usr/local/bin/exitwarden "
                                   "/etc/systemd/system/mihomo.service /etc/systemd/system/exitwarden-* "
                                   "/etc/sysctl.d/99-exitwarden.conf 2>/dev/null; nft list tables"]).stdout
    ctx.check(f"{label}: no file, unit or firewall table of exitwarden or of its mihomo is left",
              not any(word in left for word in ("exitwarden", "mihomo")), left)
    binary = lab.pi.run(["test", "-e", "/usr/local/bin/mihomo"]).returncode == 0
    ctx.check(f"{label}: " + ("the mihomo binary exitwarden downloaded is removed" if downloaded
                              else "the mihomo binary that was there before stays"),
              binary is not downloaded)
    rules = lab.pi.run(["ip", "rule"]).stdout
    ctx.check(f"{label}: only the kernel's own routing rules are left", rules.count("lookup") == 3, rules)
    seen = lab.pi.probe("http", f"http://{L.SITE}/")
    ctx.check(f"{label}: the machine reaches the internet directly again", seen.get("peer") == L.HOME, seen)


# The host as exitwarden 0.4.0 left it: its record names that version, and the firewall's unit and
# rules files have the kill switch's name, loading the same table.
AS_0_4_0 = r"""set -e
cd /etc/exitwarden
python3 -I -c 'import json; d = json.load(open("installed.json")); d["version"] = "0.4.0"; json.dump(d, open("installed.json", "w"))'
sed 's#/etc/exitwarden/firewall.nft#/etc/exitwarden/killswitch.nft#' /etc/systemd/system/exitwarden-firewall.service > /etc/systemd/system/exitwarden-killswitch.service
cp firewall.nft killswitch.nft
systemctl disable exitwarden-firewall
systemctl stop exitwarden-firewall
rm /etc/systemd/system/exitwarden-firewall.service firewall.nft
systemctl enable exitwarden-killswitch
systemctl start exitwarden-killswitch
"""


@scenario(order=994)
def update_of_an_earlier_deployment(ctx):
    """The install.sh of this version on a host that 0.4.0 deployed puts this version into effect and replaces the firewall unit of the earlier name."""
    from exitwarden import __version__
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    made = lab.pi.run(["sh", "-c", AS_0_4_0])
    table = lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout
    ctx.check("the host is as 0.4.0 left it: exitwarden-killswitch loads the table",
              made.returncode == 0 and "chain kill_switch" in table
              and lab.pi.run(["systemctl", "is-enabled", "exitwarden-killswitch"]).stdout.strip() == "enabled",
              made.stderr + table)
    since = lab.now()
    result = lab.pi.run(["bash", os.path.join(L.REPO, "install.sh")], input="0\n", timeout=300)
    output = result.stdout + result.stderr
    ctx.check("install.sh puts this version into effect before the menu, and 0 leaves the menu",
              result.returncode == 0 and f"exitwarden 0.4.0 is deployed and this is {__version__}" in output
              and "already deployed" in output, output[-2500:])
    record = lab.pi.run(["cat", "/etc/exitwarden/installed.json"]).stdout
    ctx.check("the record names this version", f'"version": "{__version__}"' in record, record)
    left = lab.pi.run(["sh", "-c", "ls /etc/systemd/system/exitwarden-killswitch.service "
                                   "/etc/exitwarden/killswitch.nft /etc/exitwarden/killswitch-paused.nft "
                                   "2>/dev/null"]).stdout
    ctx.check("the unit and rules files of the earlier name are gone, and the unit is not enabled",
              not left and lab.pi.run(["systemctl", "is-enabled", "exitwarden-killswitch"]).stdout.strip()
              == "not-found", left)
    states = {u: lab.pi.run(["systemctl", "is-enabled", u]).stdout.strip() + "/"
              + lab.pi.run(["systemctl", "is-active", u]).stdout.strip()
              for u in ("exitwarden-firewall", "exitwarden-guard", "exitwarden-web", "mihomo")}
    ctx.check("exitwarden-firewall loads the table in its place; the watchdog, the panel and mihomo run",
              set(states.values()) == {"enabled/active"}, states)
    table = lab.pi.run(["nft", "list", "table", "inet", "exitwarden"]).stdout
    ctx.check("the table holds the kill switch's chain", "chain kill_switch" in table, table)
    units = {u: lab.pi.run(["cat", f"/etc/systemd/system/{u}.service"]).stdout
             for u in ("exitwarden-guard", "exitwarden-web")}
    ctx.check("the units are written again by this version",
              all("RestartPreventExitStatus=78" in unit for unit in units.values()), units)
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    ctx.check("traffic flows through the node, and the status reports the firewall active",
              lab.kill_switch().get("firewall") == "active", lab.kill_switch())
    direct = [h for h in lab.direct(since) if h["service"] in ("http", "https", "udp", "dns")]
    ctx.check("nothing reached the internet straight from home during the update", not direct, summary(direct))
    settle(lab, kill_switch=False)


@scenario(order=995)
def deploy_from_a_release_archive(ctx):
    """A new user deploys from the release archive as the README says, mihomo downloaded and verified."""
    lab = without_exitwarden(ctx.lab)
    lab.pi.sh("rm -f /usr/local/bin/mihomo; rm -rf /root/release; mkdir -p /root/release")
    made = lab.pi.run(["sh", "-c", f"cd /root/release && git -C {L.REPO} archive --format=tar.gz "
                                   "--prefix=exitwarden-release/ -o /root/release/exitwarden-release.tar.gz HEAD "
                                   "&& sha256sum exitwarden-release.tar.gz > SHA256SUMS"])
    ctx.check("the release archive is made from the committed tree", made.returncode == 0, made.stderr)
    checked = lab.pi.run(["sh", "-c", "cd /root/release && sha256sum -c SHA256SUMS && "
                                      "tar -xzf exitwarden-release.tar.gz"])
    ctx.check("its checksum verifies and it unpacks", checked.returncode == 0, checked.stdout + checked.stderr)
    since = lab.now()
    result = _install(lab, "/root/release/exitwarden-release")
    output = result.stdout + result.stderr
    ctx.check("install.sh and the wizard deploy it, downloading and verifying mihomo",
              result.returncode == 0 and "SHA-256 verified" in output, output[-2500:])
    ctx.check("the wizard says that this first download leaves with the host's own address",
              "sees this host's own address" in output, output[-2500:])
    _deployment_works(ctx, lab, "release", since)
    _uninstall_leaves_a_clean_machine(ctx, lab, "release", downloaded=True)
    lab.pi.sh(f"rm -rf /root/release; ln -sfn {lab.mihomo} /usr/local/bin/mihomo")


@scenario(order=996)
def deploy_from_a_git_clone(ctx):
    """A new user deploys from a git clone of the repository, with a mihomo binary placed beforehand."""
    lab = without_exitwarden(ctx.lab)
    lab.pi.sh("rm -rf /root/exitwarden-clone")
    cloned = lab.pi.run(["git", "clone", "--quiet", L.REPO, "/root/exitwarden-clone"])
    ctx.check("the repository clones", cloned.returncode == 0, cloned.stderr)
    since = lab.now()
    result = _install(lab, "/root/exitwarden-clone")
    output = result.stdout + result.stderr
    ctx.check("install.sh and the wizard deploy it with the binary in place, without a download",
              result.returncode == 0 and "the download is skipped" in output, output[-2500:])
    _deployment_works(ctx, lab, "clone", since)
    again = lab.pi.run(["bash", "/root/exitwarden-clone/install.sh"], input="0\n", timeout=300)
    ctx.check("running install.sh again from the clone, as after `git pull`, reaches the menu and quits cleanly",
              again.returncode == 0 and "already deployed" in again.stdout, (again.stdout + again.stderr)[-1500:])
    _uninstall_leaves_a_clean_machine(ctx, lab, "clone", downloaded=False)
    lab.pi.sh("rm -rf /root/exitwarden-clone")
