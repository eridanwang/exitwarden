"""The kill switch: the gate in the generated config, the firewall rules, and the units that
killswitch.sync writes and removes."""

import os
import shutil
import subprocess

from tests import support
from exitwarden import config_gen, host, killswitch, paths, proxies

GATE = "MATCH,%s" % config_gen.KILL_SWITCH_GROUP


def lines_of_chain(rules, chain):
    """The lines inside `chain` of the nftables rules, without their indentation; [] when the
    rules have no such chain."""
    if "chain %s {\n" % chain not in rules:
        return []
    body = rules.split("chain %s {\n" % chain, 1)[1].split("\n    }\n", 1)[0]
    return [line.strip() for line in body.splitlines()]


class GateTest(support.TestCase):
    """With the kill switch on, a rule right after those for local networks sends everything to
    a selector that blocks until the watchdog has seen the exit node answer."""

    def test_gate_in_the_config(self):
        on = support.settings(kill_switch=True)
        cfg = config_gen.build_config(
            support.two_nodes(), [{"value": "direct.example", "type": "domain-suffix", "policy": "DIRECT"}], on)
        rules = cfg["rules"]
        self.check("the gate rule is there once", rules.count(GATE) == 1, str(rules))
        self.check("only direct rules for local networks precede the gate",
                   all(r.startswith(("IP-CIDR,", "IP-CIDR6,")) and r.split(",")[2] == "DIRECT"
                       for r in rules[:rules.index(GATE)]))
        self.check("user rules come after the gate",
                   rules.index(GATE) < rules.index("DOMAIN-SUFFIX,direct.example,DIRECT"))
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.check("the gate blocks until the watchdog opens it",
                   groups[config_gen.KILL_SWITCH_GROUP] == {
                       "name": config_gen.KILL_SWITCH_GROUP, "type": "select", "proxies": ["REJECT", "PASS"]})
        self.check("the selector offers no DIRECT", "DIRECT" not in groups["PROXY"]["proxies"])
        self.check("mihomo marks its own traffic for the firewall",
                   cfg.get("routing-mark") == config_gen.GUARD_MARK
                   and cfg["tun"].get("device") == config_gen.TUN_DEVICE)
        cfg = config_gen.build_config(support.two_nodes(), [],
                                      dict(on, kill_switch_firewall=False, ipv6_guard=False))
        self.check("no mark without a part of the firewall layer",
                   "routing-mark" not in cfg and "device" not in cfg["tun"])
        self.check("without nodes traffic is blocked, not sent direct",
                   config_gen.build_config([], [], on)["rules"][-1] == "MATCH,REJECT")

    def test_config_without_the_kill_switch(self):
        cfg = config_gen.build_config(support.two_nodes(), [], support.settings(ipv6_guard=False))
        self.check("off: no gate, no group, DIRECT selectable, no mark",
                   GATE not in cfg["rules"]
                   and all(g["name"] != config_gen.KILL_SWITCH_GROUP for g in cfg["proxy-groups"])
                   and "DIRECT" in cfg["proxy-groups"][0]["proxies"] and "routing-mark" not in cfg)

    def test_node_with_the_name_of_the_gate_group(self):
        self.check("a node named like the gate group is renamed",
                   proxies.display_names([support.node(id="k1", name=config_gen.KILL_SWITCH_GROUP)])["k1"]
                   != config_gen.KILL_SWITCH_GROUP)

    @support.needs_pyyaml
    def test_config_with_the_gate_is_yaml(self):
        self.check("the kill switch config is valid YAML", isinstance(support.pyyaml.safe_load(
            config_gen.render(support.two_nodes(), [], support.settings(kill_switch=True))), dict))


class FirewallRulesTest(support.TestCase):
    """The nftables table that keeps traffic from leaving directly while mihomo is not running."""

    def test_rules(self):
        rules = killswitch.ruleset(support.settings(kill_switch=True, ipv6_guard=False))
        self.check("firewall rules replace their own table",
                   rules.count("table inet exitwarden") == 3 and "delete table inet exitwarden" in rules)
        self.check("firewall: tunnel, mihomo's mark, replies and NTP, then reject",
                   lines_of_chain(rules, "kill_switch") == [
                       'oifname "Meta" accept', "meta mark 0x00007068 accept", "ct direction reply accept",
                       "udp dport 123 accept", "reject with icmpx type admin-prohibited"], rules)
        self.check("firewall: local networks accepted before that",
                   "192.168.0.0/16" in lines_of_chain(rules, "local")[1] and "fe80::/10" in rules)
        self.check("firewall: sent and forwarded packets both pass the rules",
                   rules.count("jump kill_switch") == 2 and "hook output priority 0" in rules
                   and "hook forward priority 0" in rules)
        self.check("firewall: redirects from this host are dropped before anything is accepted",
                   lines_of_chain(rules, "output") == [
                       "type filter hook output priority 0; policy accept;", "icmp type redirect drop",
                       "icmpv6 type nd-redirect drop", "jump local", "jump kill_switch"], rules)

    def test_rules_with_cloudflare_tunnel_coexistence(self):
        on = support.settings(kill_switch=True, ipv6_guard=False)
        rules = killswitch.ruleset(on)
        with_edge = killswitch.ruleset(dict(on, cloudflared_coexist=True))
        edge = "198.41.192.0/24, 198.41.200.0/24, 198.41.218.0/24, 198.41.219.0/24"
        self.check("firewall: with Cloudflare Tunnel coexistence the tunnel port on the edge ranges is accepted",
                   lines_of_chain(with_edge, "edge") == [f"ip daddr {{ {edge} }} {proto} dport 7844 accept"
                                                         for proto in ("tcp", "udp")]
                   and lines_of_chain(with_edge, "kill_switch")[-2:] == [
                       "jump edge", "reject with icmpx type admin-prohibited"], with_edge)
        self.check("firewall: without coexistence no edge range is accepted", "198.41." not in rules)
        rest = with_edge.split("    chain edge {")[0] + "    chain kill_switch {" + with_edge.split(
            "    chain kill_switch {")[1].replace("        jump edge\n", "")
        self.check("firewall: coexistence changes nothing else in the rules", rest == rules, rest)


class SyncTest(support.TestCase):

    def test_off_and_never_set_up(self):
        killswitch.sync(support.settings(ipv6_guard=False), log=lambda m: None)
        self.check("off and never set up: no host command is run",
                   support.HOST_CALLS == [], str(support.HOST_CALLS))

    def test_units_and_rules_follow_the_settings(self):
        """The units and the rules file are written and removed as the settings say.

        On a host with nft and with commands that succeed: switched on, switched on again
        unchanged, the firewall layer switched off on its own, and everything switched off."""
        ran = []

        def run(cmd, check=False, timeout=60):
            ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.patch(shutil, "which", support.which_with_nft)
        self.patch(host, "run", run)
        on = support.settings(kill_switch=True)
        killswitch.sync(on, log=lambda m: None)
        with open(paths.GUARD_SERVICE) as f:
            guard_unit = f.read()
        self.check("the watchdog unit is written and started",
                   "-m exitwarden guard" in guard_unit and ["systemctl", "restart", "exitwarden-guard"] in ran)
        self.check("the firewall rules are written and loaded",
                   os.path.exists(killswitch.rules_file())
                   and ["/usr/sbin/nft", "-f", killswitch.rules_file()] in ran)
        with open(paths.FIREWALL_SERVICE) as f:
            self.check("the firewall unit loads them before the network is up",
                       "Before=network-pre.target" in f.read())
        self.check("the watchdog starts with every start of mihomo and stops and restarts with it",
                   "WantedBy=mihomo.service" in guard_unit and "PartOf=mihomo.service" in guard_unit, guard_unit)
        del ran[:]
        killswitch.sync(on, log=lambda m: None)
        self.check("bringing an unchanged kill switch in line starts the watchdog but does not restart it",
                   ["systemctl", "start", "exitwarden-guard"] in ran
                   and ["systemctl", "restart", "exitwarden-guard"] not in ran, str(ran))
        killswitch.sync(dict(on, kill_switch_firewall=False, ipv6_guard=False), log=lambda m: None)
        self.check("the firewall layer can be turned off on its own",
                   not os.path.exists(paths.FIREWALL_SERVICE) and not os.path.exists(killswitch.rules_file())
                   and os.path.exists(paths.GUARD_SERVICE))
        killswitch.sync(support.settings(), log=lambda m: None)
        self.check("turning the kill switch off removes its units", not os.path.exists(paths.GUARD_SERVICE))


class StatusTest(support.TestCase):

    def test_status_while_off(self):
        self.check("status with the kill switch off", killswitch.status(support.settings()) == {"enabled": False})


class EnsureFirewallTest(support.TestCase):
    """The watchdog loads the firewall table again when another program flushed it."""

    def setUp(self):
        super().setUp()
        self.ran, self.table_there = [], True
        self.patch(shutil, "which", lambda name, *a, **k: "/usr/sbin/nft" if name == "nft" else None)

        def run(cmd, check=False, timeout=60):
            self.ran.append(list(cmd))
            listed = cmd[1:4] == ["list", "table", "inet"]
            return subprocess.CompletedProcess(cmd, 0 if (not listed or self.table_there) else 1, "", "")
        self.patch(host, "run", run)

    def test_table_present_flushed_and_not_wanted(self):
        settings = {"kill_switch": True, "kill_switch_firewall": True}
        killswitch.load_firewall(settings, log=lambda m: None)
        del self.ran[:]
        self.check("a table that is there is left alone, after one look",
                   not killswitch.ensure_firewall(settings, log=lambda m: None)
                   and self.ran == [["/usr/sbin/nft", "list", "table", "inet", killswitch.NFT_TABLE]], self.ran)
        self.table_there = False
        said = []
        self.check("a flushed table is loaded again, and the log says why",
                   killswitch.ensure_firewall(settings, log=said.append)
                   and ["/usr/sbin/nft", "-f", killswitch.rules_file()] in self.ran
                   and any("flushed" in line for line in said), f"{self.ran} {said}")
        del self.ran[:]
        self.check("nothing is looked at when no part of the firewall is wanted",
                   not killswitch.ensure_firewall({"kill_switch": False, "ipv6_guard": False}, log=lambda m: None)
                   and self.ran == [], self.ran)

    def test_status_tells_a_missing_table(self):
        from exitwarden import guard
        self.patch(guard, "gate", lambda settings: guard.OPEN)
        inner = host.run

        def run(cmd, check=False, timeout=60):
            if cmd[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(cmd, 0, "active\n", "")
            return inner(cmd, check, timeout)
        self.patch(host, "run", run)
        settings = {"kill_switch": True}
        self.check("a loaded table: the firewall is active", killswitch.status(settings)["firewall"] == "active")
        self.table_there = False
        self.check("a table that a flush removed is reported, although its oneshot unit is still active",
                   killswitch.status(settings)["firewall"] == "table missing")

    def test_boot_order_after_the_system_firewall(self):
        killswitch.load_firewall({"kill_switch": True}, log=lambda m: None)
        with open(paths.FIREWALL_SERVICE) as f:
            unit = f.read()
        self.check("the unit loads the table after nftables.service, whose ruleset flush would remove it",
                   "After=local-fs.target nftables.service\n" in unit
                   and "Before=network-pre.target mihomo.service\n" in unit, unit)


class KillswitchUnitTest(support.TestCase):
    """A host that exitwarden 0.4.0 or earlier deployed has the firewall's unit under the kill
    switch's name, exitwarden-killswitch.service, with the rules files killswitch.nft and
    killswitch-paused.nft."""

    def setUp(self):
        super().setUp()
        self.ran = []
        self.patch(shutil, "which", lambda name, *a, **k: "/usr/sbin/nft" if name == "nft" else None)

        def run(cmd, check=False, timeout=60):
            self.ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        self.patch(host, "run", run)
        os.makedirs(os.path.dirname(paths.KILLSWITCH_SERVICE), exist_ok=True)
        with open(paths.KILLSWITCH_SERVICE, "w") as f:
            f.write("[Service]\nExecStop=/usr/sbin/nft delete table inet exitwarden\n")
        self.files = [os.path.join(os.path.dirname(killswitch.rules_file()), name)
                      for name in ("killswitch.nft", "killswitch-paused.nft")]
        for path in self.files:
            with open(path, "w") as f:
                f.write("table inet exitwarden {}\n")

    def gone(self) -> bool:
        return not any(os.path.exists(p) for p in [paths.KILLSWITCH_SERVICE] + self.files)

    def test_loading_the_firewall_takes_it_away_without_stopping_it(self):
        said = []
        killswitch.load_firewall({"kill_switch": True}, log=said.append)
        self.check("the unit and its rules files are gone", self.gone(),
                   os.listdir(os.path.dirname(paths.KILLSWITCH_SERVICE)))
        self.check("it is disabled, never stopped: its ExecStop would delete the table that was just loaded",
                   ["systemctl", "disable", "exitwarden-killswitch"] in self.ran
                   and not any(cmd[:2] == ["systemctl", "stop"] for cmd in self.ran), self.ran)
        self.check("exitwarden-firewall loads the table in its place, and the log says so",
                   os.path.exists(paths.FIREWALL_SERVICE) and any("exitwarden-killswitch" in m for m in said), said)

    def test_removing_the_firewall_takes_it_away_with_the_table(self):
        killswitch.remove_firewall(log=lambda m: None)
        self.check("an uninstall leaves neither the unit nor its rules files", self.gone())
        self.check("and deletes the table that the unit loaded",
                   ["/usr/sbin/nft", "delete", "table", "inet", killswitch.NFT_TABLE] in self.ran, self.ran)
