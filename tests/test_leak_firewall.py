"""The firewall layer: which parts the settings want, the rules of each part, the pause that the
firewall's own clock ends, loading and removing the table, and the state the kill switch keeps
(pause, gate history, exit IP)."""

import os
import shutil
import subprocess

from tests import support
from tests.test_killswitch import lines_of_chain
from exitwarden import host, killswitch, paths

REJECT = "reject with icmpx type admin-prohibited"


class PartsTest(support.TestCase):

    def test_parts_the_settings_want(self):
        for label, changes, parts in (
                ("defaults: the IPv6 guard", {}, ["ipv6_guard"]),
                ("IPv6 proxied", {"ipv6": True}, []),
                ("IPv6 guard off", {"ipv6_guard": False}, []),
                ("kill switch", {"kill_switch": True}, ["kill_switch", "ipv6_guard"]),
                ("kill switch without its firewall part", {"kill_switch": True, "kill_switch_firewall": False},
                 ["ipv6_guard"]),
                ("gateway mode", {"gateway_mode": True, "ipv6": True}, ["gateway_guard"])):
            self.check(label, killswitch.firewall_parts(support.settings(**changes)) == parts,
                       killswitch.firewall_parts(support.settings(**changes)))
        self.check("a partial settings object wants nothing", killswitch.firewall_parts({"kill_switch": False}) == [])


class RulesetTest(support.TestCase):

    def test_ipv6_guard(self):
        rules = killswitch.ruleset(support.settings())
        self.check("the IPv6 guard rejects IPv6 to non-local addresses, except mihomo's own and replies",
                   lines_of_chain(rules, "ipv6_guard") == [
                       "meta nfproto ipv4 return", "meta mark 0x00007068 accept", "ct direction reply accept", REJECT],
                   rules)
        self.check("for sent and forwarded packets, after the local destinations",
                   lines_of_chain(rules, "output")[-2:] == ["jump local", "jump ipv6_guard"]
                   and lines_of_chain(rules, "forward")[-2:] == ["jump local", "jump ipv6_guard"], rules)
        self.check("local, link-local and multicast IPv6 are local",
                   lines_of_chain(rules, "local")[2] == "ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } accept")
        self.check("no kill switch part with the kill switch off", "chain kill_switch" not in rules)

    def test_gateway_guard(self):
        rules = killswitch.ruleset(support.settings(gateway_mode=True, ipv6=True))
        self.check("forwarded packets leave only through the TUN device, or as replies",
                   lines_of_chain(rules, "gateway_guard") == [
                       'oifname "Meta" accept', "ct direction reply accept", REJECT], rules)
        self.check("on the forward hook only", lines_of_chain(rules, "forward")[-1] == "jump gateway_guard"
                   and "jump gateway_guard" not in lines_of_chain(rules, "output"))
        both = killswitch.ruleset(support.settings(gateway_mode=True, kill_switch=True))
        self.check("with the kill switch as well, the kill switch decides first",
                   lines_of_chain(both, "forward")[2:] == ["jump kill_switch", "jump gateway_guard",
                                                          "jump ipv6_guard"], both)
        edge = killswitch.ruleset(support.settings(gateway_mode=True, cloudflared_coexist=True))
        self.check("with Cloudflare Tunnel coexistence a device's tunnel reaches the edge",
                   lines_of_chain(edge, "gateway_guard")[-2:] == ["jump edge", REJECT])

    def test_kill_switch_options(self):
        rules = killswitch.ruleset(support.settings(kill_switch=True, kill_switch_allow_ntp=False))
        self.check("NTP can be blocked as well", "udp dport 123" not in rules, rules)
        rules = killswitch.ruleset(support.settings(kill_switch=True, ipv6=True, cloudflared_coexist=True))
        self.check("with IPv6 on, the IPv6 edge ranges are accepted on the tunnel's port", lines_of_chain(rules, "edge")[2:]
                   == [f"ip6 daddr {{ 2606:4700:a0::/48, 2606:4700:a8::/48, 2606:4700:a1::/48, 2606:4700:a9::/48 }} "
                       f"{proto} dport 7844 accept" for proto in ("tcp", "udp")], rules)

    def test_ranges_that_bypass_the_proxy_are_local(self):
        rules = killswitch.ruleset(support.settings(kill_switch=True, route_exclude=[
            "10.8.0.0/16", "203.0.113.0/25", "203.0.113.128/25", "2001:db8:9::/48"]))
        local = lines_of_chain(rules, "local")
        self.check("they are accepted like local networks, merged so that no two overlap", local[1] == (
            "ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, "
            "203.0.113.0/24, 224.0.0.0/4, 255.255.255.255/32 } accept")
            and "2001:db8:9::/48" in local[2], local)

    def test_pause_in_the_rules(self):
        rules = killswitch.ruleset(support.settings(kill_switch=True), paused_until=1796000000.7)
        self.check("a pause lets everything past the kill switch part until its end, by the kernel's clock",
                   lines_of_chain(rules, "kill_switch")[0] == "meta time < 1796000000 return", rules)
        self.check("and changes nothing else",
                   rules.replace("        meta time < 1796000000 return\n", "")
                   == killswitch.ruleset(support.settings(kill_switch=True)))


class LoadTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.ran = []

        def run(cmd, check=False, timeout=60):
            self.ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.patch(shutil, "which", support.which_with_nft)
        self.patch(host, "run", run)

    def test_default_settings_load_the_table(self):
        killswitch.sync(support.settings(), log=lambda m: None)
        self.check("the IPv6 guard, on by default, loads the table and its boot unit",
                   ["/usr/sbin/nft", "-f", killswitch.rules_file()] in self.ran
                   and os.path.exists(paths.KILLSWITCH_SERVICE) and not os.path.exists(paths.GUARD_SERVICE))
        killswitch.sync(support.settings(ipv6=True), log=lambda m: None)
        self.check("with no part wanted the table goes", ["/usr/sbin/nft", "delete", "table", "inet", "exitwarden"]
                   in self.ran and not os.path.exists(paths.KILLSWITCH_SERVICE)
                   and not os.path.exists(killswitch.rules_file()))

    def test_load_while_paused(self):
        on = support.settings(kill_switch=True)
        until = killswitch.set_pause(30)
        killswitch.load_firewall(on, log=lambda m: None)
        with open(killswitch.paused_rules_file()) as f:
            paused = f.read()
        with open(killswitch.rules_file()) as f:
            full = f.read()
        with open(paths.KILLSWITCH_SERVICE) as f:
            unit = f.read()
        self.check("while paused the paused rules are loaded now", self.ran[0] == ["/usr/sbin/nft", "-f",
                                                                                killswitch.paused_rules_file()]
                   and f"meta time < {int(until)} return" in paused, self.ran)
        self.check("while the boot unit loads the full rules", "meta time" not in full
                   and f"ExecStart=/usr/sbin/nft -f {killswitch.rules_file()}" in unit)
        killswitch.clear_pause()
        del self.ran[:]
        killswitch.load_firewall(on, log=lambda m: None)
        self.check("once the pause is over the full rules are loaded, and the paused ones removed",
                   self.ran[0] == ["/usr/sbin/nft", "-f", killswitch.rules_file()]
                   and not os.path.exists(killswitch.paused_rules_file()))
        killswitch.set_pause(5)
        del self.ran[:]
        killswitch.load_firewall(dict(on, kill_switch_firewall=False), log=lambda m: None)
        self.check("without the kill switch part a pause changes nothing in the firewall",
                   [c for c in self.ran if c[0].endswith("nft")] == [["/usr/sbin/nft", "-f", killswitch.rules_file()]],
                   self.ran)
        killswitch.load_firewall(on, log=lambda m: None)
        killswitch.remove_firewall(log=lambda m: None)
        self.check("removing the firewall removes both rules files",
                   not os.path.exists(killswitch.rules_file()) and not os.path.exists(killswitch.paused_rules_file()))


class StateTest(support.TestCase):

    def test_pause(self):
        self.check("no pause at first", killswitch.paused_until() is None and killswitch.pause_record() == {})
        until = killswitch.set_pause(10, now=1000.0)
        self.check("a pause ends after its minutes", until == 1600.0 and killswitch.paused_until(now=1599) == 1600.0
                   and killswitch.paused_until(now=1600) is None)
        self.check("its record stays after its end, until it is cleared",
                   killswitch.pause_record()["minutes"] == 10)
        killswitch.clear_pause()
        self.check("cleared, with its file", killswitch.pause_record() == {}
                   and not os.path.exists(killswitch.pause_file()))

    def test_history_keeps_the_last_hundred(self):
        for i in range(105):
            killswitch.record_gate("open", "blocked", f"change {i}", now=1000 + i)
        entries = killswitch.history()
        self.check("the last 100 changes, oldest first", len(entries) == 100 and entries[0]["reason"] == "change 5"
                   and entries[-1] == {"time": 1104, "from": "open", "to": "blocked", "reason": "change 104"})
        self.check("readable by root only", os.stat(killswitch.history_file()).st_mode & 0o077 == 0)
        with open(killswitch.history_file(), "w") as f:
            f.write("not json")
        self.check("a damaged history reads as empty", killswitch.history() == [])

    def test_exit_ip_record(self):
        self.check("nothing before the first lookup", killswitch.exit_ip_record() == {})
        self.check("the first address has no predecessor", killswitch.save_exit_ip("203.0.113.7", now=100) == "")
        killswitch.save_exit_ip("203.0.113.7", now=200)
        self.check("the same address keeps the time it was first seen",
                   killswitch.exit_ip_record() == {"ip": "203.0.113.7", "checked": 200, "since": 100})
        self.check("a new address returns the one before", killswitch.save_exit_ip("198.51.100.1", now=300) == "203.0.113.7"
                   and killswitch.exit_ip_record()["since"] == 300)

    def test_status_shows_the_pause_and_the_exit_ip(self):
        on = support.settings(kill_switch=True)
        self.check("without either", "paused_until" not in killswitch.status(on) and "exit_ip" not in killswitch.status(on))
        until = killswitch.set_pause(3)
        killswitch.save_exit_ip("203.0.113.7")
        status = killswitch.status(on)
        self.check("with both", status["paused_until"] == until and status["exit_ip"]["ip"] == "203.0.113.7", status)
