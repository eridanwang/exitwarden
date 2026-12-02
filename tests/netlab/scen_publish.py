"""Scenarios: a new user's first deployment from what this repository publishes, a release archive
or a git clone, on a machine that has never had exitwarden, and the clean machine after its
uninstall. Only committed files take part: the archive is made with git archive from HEAD, and the
clone is a git clone of the repository."""

from __future__ import annotations

import os

import lab as L
from common import node_link, summary, without_exitwarden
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
