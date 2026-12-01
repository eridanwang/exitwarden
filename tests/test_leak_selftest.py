"""The leak self-test and what it is made of: the routes, the firewall as nft lists it, the system
resolver, the exit IP through the proxy port and over UDP with STUN; and the warning about
cloudflared."""

import json
import os
import socket
import socketserver
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler

from tests import support
from exitwarden import controller, health, host, killswitch, paths, store

# `nft list table inet exitwarden` as nft prints the table of the kill switch and the IPv6 guard.
NFT_TABLE = """table inet exitwarden {
\tchain local {
\t\toifname "lo" accept
\t\tip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
\t\tip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } accept
\t}

\tchain kill_switch {
\t\toifname "Meta" accept
\t\tmeta mark 0x00007068 accept
\t\tct direction reply accept
\t\tudp dport 123 accept
\t\treject with icmpx admin-prohibited
\t}

\tchain ipv6_guard {
\t\tmeta nfproto ipv4 return
\t\tmeta mark 0x00007068 accept
\t\tct direction reply accept
\t\treject with icmpx admin-prohibited
\t}

\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\ticmp type redirect drop
\t\ticmpv6 type nd-redirect drop
\t\tjump local
\t\tjump kill_switch
\t\tjump ipv6_guard
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy accept;
\t\tjump local
\t\tjump kill_switch
\t\tjump ipv6_guard
\t}
}
"""


class Host:
    """Answers to the commands the leak self-test runs, set per test."""

    def __init__(self):
        self.mihomo = "active"
        self.ipv4 = "1.1.1.1 dev Meta table 2022 src 198.18.0.1 uid 0 \n    cache \n"
        self.ipv6 = None                         # no IPv6 route
        self.table = NFT_TABLE

    def run(self, cmd, check=False, timeout=60):
        def answer(code, out="", err=""):
            return subprocess.CompletedProcess(cmd, code, out, err)
        if cmd[:3] == ["systemctl", "is-active", "mihomo"]:
            return answer(0 if self.mihomo == "active" else 3, self.mihomo + "\n")
        if cmd[:1] == ["ip"]:
            route = self.ipv6 if cmd[1] == "-6" else self.ipv4
            return answer(0, route) if route else answer(2, "", "RTNETLINK answers: Network is unreachable")
        if cmd[1:3] == ["list", "table"]:
            return answer(0, self.table) if self.table else answer(1, "", "Error: No such file or directory")
        return answer(1, "", "not available")


class LeakTestTest(support.TestCase):

    def setUp(self):
        super().setUp()
        self.host = Host()
        self.patch(host, "run", self.host.run)
        self.patch(health.shutil, "which", support.which_with_nft)
        self.patch(health, "system_lookup", lambda name: ("198.18.0.9", ""))
        self.patch(health, "exit_ip", lambda settings, timeout=10: ("203.0.113.7", ""))
        self.patch(health, "stun_exit_ip", lambda server, timeout=2.0, attempts=3: ("203.0.113.7", ""))
        self.store = store.Store(support.tmp_path())
        self.store.data["settings"]["kill_switch"] = True

    def result(self):
        result = health.leak_test(self.store)
        return result, {c["key"]: c for c in result["checks"]}

    def test_protected_host(self):
        result, checks = self.result()
        self.check("every check passes on a protected host", result["ok"] and all(
            c["status"] == "ok" for c in result["checks"]), result)
        self.check("and names what it saw", checks["ipv4"]["detail"] == "IPv4 to 1.1.1.1 goes into Meta"
                   and "IPv6 guard rejects" in checks["ipv6"]["detail"] and "198.18.0.9" in checks["dns"]["detail"]
                   and checks["firewall"]["detail"] == "Loaded: kill switch, IPv6 guard"
                   and checks["exit"]["detail"] == "TCP and UDP leave from 203.0.113.7", result)
        self.check("gateway mode is checked only when it is on", "gateway" not in checks)

    def test_each_missing_protection_fails(self):
        self.host.ipv4 = "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.50 uid 0 \n"
        self.host.table = NFT_TABLE.replace("\t\tjump kill_switch\n", "")
        result, checks = self.result()
        self.check("IPv4 that leaves directly with nothing to reject it fails", checks["ipv4"]["status"] == "fail"
                   and "goes out through eth0" in checks["ipv4"]["detail"], checks["ipv4"])
        self.check("a wanted firewall part that is not loaded fails", checks["firewall"]["status"] == "fail"
                   and checks["firewall"]["detail"].startswith("Not loaded: kill switch"), checks["firewall"])
        self.check("the exit probes are not sent then", checks["exit"]["status"] == "skip", checks["exit"])
        self.check("the result fails", result["ok"] is False and result["summary"]["fail"] == 2, result["summary"])

        self.host.table = NFT_TABLE.replace("\t\tjump ipv6_guard\n", "").replace("\t\tjump kill_switch\n", "")
        self.host.ipv6 = "2606:4700:4700::1111 from :: via fe80::1 dev eth0 src 2001:db8:1::50 metric 1024\n"
        self.store.data["settings"]["kill_switch"] = False
        result, checks = self.result()
        self.check("IPv6 that leaves directly while it is not proxied fails", checks["ipv6"]["status"] == "fail"
                   and "switch the IPv6 guard on" in checks["ipv6"]["detail"], checks["ipv6"])

        self.patch(health, "system_lookup", lambda name: ("11.0.2.50", ""))
        result, checks = self.result()
        self.check("a real address from the system resolver fails", checks["dns"]["status"] == "fail"
                   and "api.ipify.org with 11.0.2.50, a real address" in checks["dns"]["detail"], checks["dns"])

    def test_blocked_by_the_kill_switch(self):
        self.host.ipv4 = "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.50 uid 0 \n"
        self.host.mihomo = "inactive"
        _, checks = self.result()
        self.check("IPv4 outside the TUN device that the kill switch rejects is a warning",
                   checks["ipv4"]["status"] == "warn" and "(mihomo is not running), and the kill switch's firewall "
                   "rejects it" in checks["ipv4"]["detail"], checks["ipv4"])
        self.check("the exit is not probed while mihomo is stopped", checks["exit"]["status"] == "skip")

    def test_gateway_mode(self):
        self.store.data["settings"].update(gateway_mode=True, kill_switch=False)
        with open(os.path.join(os.path.dirname(paths.IPV4_CONF_DIR), "ip_forward"), "w") as f:
            f.write("1\n")
        self.host.table = NFT_TABLE.replace("\t\tjump kill_switch\n", "\t\tjump gateway_guard\n", 1)
        _, checks = self.result()
        self.check("with the gateway guard loaded and redirects dropped, gateway mode passes",
                   checks["gateway"]["status"] == "ok", checks["gateway"])
        self.host.table = NFT_TABLE.replace("\t\tjump kill_switch\n", "").replace("\t\ticmp type redirect drop\n", "")
        _, checks = self.result()
        self.check("without the guard, and with redirects on and not dropped, it fails",
                   checks["gateway"]["status"] == "fail" and "The gateway guard is not loaded" in checks["gateway"]["detail"]
                   and "ICMP redirects are on for all, default, eth0, lo" in checks["gateway"]["detail"], checks["gateway"])

    def test_exit_over_tcp_and_udp(self):
        self.patch(health, "stun_exit_ip", lambda server, timeout=2.0, attempts=3: ("192.168.1.50", ""))
        _, checks = self.result()
        self.check("a different UDP exit without an explanation fails", checks["exit"]["status"] == "fail"
                   and "UDP leaves from 192.168.1.50 and TCP from 203.0.113.7" in checks["exit"]["detail"], checks["exit"])

        with open(paths.MIHOMO_CONFIG, "w") as f:
            f.write('proxies:\n  - name: "front"\n    server: "11.0.1.10"\n  - name: "home"\n    server: "11.0.3.20"\n'
                    'rules:\n  - NETWORK,udp,front\n  - MATCH,PROXY\n')
        self.patch(controller, "request", lambda method, path, settings, body=None, timeout=10: {
            "now": "home", "udp": False})
        self.patch(health, "stun_exit_ip", lambda server, timeout=2.0, attempts=3: ("11.0.1.10", ""))
        _, checks = self.result()
        self.check("front: UDP of an exit that cannot carry it leaves through the front node",
                   checks["exit"]["status"] == "ok" and "through front, because the exit home cannot carry UDP"
                   in checks["exit"]["detail"], checks["exit"])
        self.patch(health, "stun_exit_ip", lambda server, timeout=2.0, attempts=3: ("192.168.1.50", ""))
        _, checks = self.result()
        self.check("but from an address that is not the front node's it is a warning",
                   checks["exit"]["status"] == "warn" and "Check that 192.168.1.50 is the exit of front"
                   in checks["exit"]["detail"], checks["exit"])
        self.store.data["settings"]["udp_fallback"] = "reject"
        self.patch(health, "stun_exit_ip", lambda server, timeout=2.0, attempts=3: ("", "no answer"))
        _, checks = self.result()
        self.check("reject: UDP of such an exit is dropped", checks["exit"]["status"] == "ok"
                   and "UDP is dropped" in checks["exit"]["detail"], checks["exit"])


class SelfTestPauseTest(support.TestCase):

    def test_kill_switch_line_while_paused(self):
        st = store.Store(support.tmp_path())
        st.data["settings"]["kill_switch"] = True
        killswitch.set_pause(10)
        line = next(c for c in health.self_test(st, probe_ip=False)["checks"] if c["key"] == "kill_switch")
        self.check("the self-test's kill switch line warns about a pause, with its end",
                   line["status"] == "warn" and "paused until" in line["detail"], line)


class FirewallStateTest(support.TestCase):

    def test_table_as_nft_lists_it(self):
        answers = {"table": NFT_TABLE}
        self.patch(host, "run", lambda cmd, check=False, timeout=60: subprocess.CompletedProcess(
            cmd, 0 if answers["table"] else 1, answers["table"] or "", ""))
        self.patch(health.shutil, "which", support.which_with_nft)
        state = health.firewall_state()
        self.check("the parts jumped to, and the dropped redirects", state["loaded"]
                   and state["parts"] == {"kill_switch", "ipv6_guard"} and state["redirects_dropped"]
                   and not state["paused"], state)
        answers["table"] = NFT_TABLE.replace('\t\toifname "Meta" accept\n',
                                             '\t\tmeta time < "2026-11-30 14:35:00" return\n\t\toifname "Meta" accept\n')
        self.check("a paused kill switch part", health.firewall_state()["paused"])
        answers["table"] = ""
        self.check("no table", health.firewall_state()["loaded"] is False)

    def test_route_device(self):
        answers = []
        self.patch(host, "run", lambda cmd, check=False, timeout=60: answers.append(cmd) or subprocess.CompletedProcess(
            cmd, 0, "8.8.8.8 dev Meta table 2022 src 198.18.0.1 uid 0 \n", ""))
        self.check("the device of the route", health.route_device("8.8.8.8") == ("Meta", "")
                   and answers[-1] == ["ip", "-4", "route", "get", "8.8.8.8"])
        health.route_device("2001:db8::1")
        self.check("IPv6 is asked with -6", answers[-1][:2] == ["ip", "-6"])


class StunTest(support.TestCase):

    def answer(self, transaction, attribute, address, family=1):
        """A binding response that carries `address` in `attribute`."""
        raw = socket.inet_pton(socket.AF_INET if family == 1 else socket.AF_INET6, address)
        if attribute == 0x0020:
            mask = struct.pack("!I", 0x2112A442) + transaction
            raw = bytes(b ^ m for b, m in zip(raw, mask))
        value = struct.pack("!BBH", 0, family, 0) + raw
        body = struct.pack("!HH", 0x8022, 4) + b"lab\x00" + struct.pack("!HH", attribute, len(value)) + value
        return struct.pack("!HHI", 0x0101, len(body), 0x2112A442) + transaction + body

    def test_mapped_address_in_a_response(self):
        tid = bytes(range(12))
        self.check("XOR-MAPPED-ADDRESS, IPv4", health._stun_address(self.answer(tid, 0x0020, "203.0.113.7"), tid)
                   == "203.0.113.7")
        self.check("XOR-MAPPED-ADDRESS, IPv6", health._stun_address(
            self.answer(tid, 0x0020, "2001:db8::7", family=2), tid) == "2001:db8::7")
        self.check("MAPPED-ADDRESS", health._stun_address(self.answer(tid, 0x0001, "198.51.100.1"), tid)
                   == "198.51.100.1")
        self.check("an answer to another request", health._stun_address(
            self.answer(bytes(12), 0x0020, "203.0.113.7"), tid) == "")
        self.check("too short", health._stun_address(b"\x01\x01", tid) == "")

    def test_binding_request_to_a_server(self):
        """A STUN server of the test's own, on a loopback port, answers the first request it gets."""
        test = self

        class Stun(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(test.answer(data[8:20], 0x0020, "203.0.113.7"), self.client_address)

        server = socketserver.UDPServer(("127.0.0.1", 0), Stun)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.patch(health, "stun_exit_ip", support.REAL["exitwarden.health.stun_exit_ip"])
        self.check("the binding request gets the mapped address",
                   health.stun_exit_ip(f"127.0.0.1:{server.server_address[1]}") == ("203.0.113.7", ""))
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        found, why = health.stun_exit_ip(f"127.0.0.1:{silent.getsockname()[1]}", timeout=0.1, attempts=2)
        self.check("a server that does not answer", found == "" and why.startswith("no answer"), why)


class ExitIpTest(support.TestCase):

    def proxy(self, answer):
        """A stand-in for mihomo's mixed port on a loopback port of the test's own: it records the
        requests it gets and answers each with `answer`. Returns (port, requests)."""
        requests = []

        class Proxy(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append((self.path, self.headers.get("Host")))
                body = answer.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        port = self.serve_http(Proxy)
        real = support.REAL["exitwarden.health._fetch_through_proxy"]

        def through_this_server(url, to_port, timeout):
            if to_port != port:              # any other port may be a proxy that the host runs
                raise AssertionError(f"a lookup through port {to_port}, which is not the test's own")
            return real(url, to_port, timeout)

        self.patch(health, "_fetch_through_proxy", through_this_server)
        return port, requests

    def test_lookup_through_the_proxy_port(self):
        port, requests = self.proxy("203.0.113.7\n")
        settings = support.settings(mixed_port=port, exit_ip_url="http://ip.example/ip?f=text")
        self.check("the exit IP is the service's answer", health.exit_ip(settings) == ("203.0.113.7", ""))
        self.check("asked of the proxy with the whole URL, not of the service itself",
                   requests == [("http://ip.example/ip?f=text", "ip.example")], requests)
        self.check("current_ip uses it", health.current_ip(timeout=2, retries=1, settings=settings) == "203.0.113.7")

    def test_answers_of_a_service(self):
        port, _ = self.proxy(json.dumps({"ip": "2001:db8::7"}))
        settings = support.settings(mixed_port=port, exit_ip_url="http://ip.example/json")
        self.check("an answer in JSON", health.exit_ip(settings) == ("2001:db8::7", ""))
        port, _ = self.proxy("<html>no address</html>")
        settings = support.settings(mixed_port=port, exit_ip_url="http://ip.example/")
        found, why = health.exit_ip(settings)
        self.check("an answer without an address", found == "" and "did not answer with an address" in why, why)
        self.check("a failure reads as one",
                   health.current_ip(timeout=1, retries=1, settings=settings).startswith("(lookup failed: "))


class CloudflaredTest(support.TestCase):

    def test_warning(self):
        running = {"service": False, "process": False}

        def run(cmd, check=False, timeout=60):
            if cmd[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(cmd, 0, "active\n" if running["service"] and cmd[2] == "cloudflared"
                                                   else "inactive\n", "")
            if cmd[0] == "pgrep":
                return subprocess.CompletedProcess(cmd, 0 if running["process"] else 1, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        self.patch(host, "run", run)
        off = support.settings()
        self.check("no warning without cloudflared", health.cloudflared_warning(off) == "")
        running["process"] = True
        self.check("a cloudflared process while coexistence is off is warned about",
                   "cloudflared is running on this host" in health.cloudflared_warning(off)
                   and any("cloudflared" in w for w in health.host_conflict_warnings(off)))
        running.update(process=False, service=True)
        self.check("so is its service", health.cloudflared_warning(off) != "")
        self.check("not with coexistence on", health.cloudflared_warning(support.settings(cloudflared_coexist=True)) == "")
