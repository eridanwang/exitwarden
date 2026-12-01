"""Scenarios of the transports h2, http and xhttp and of Shadowsocks links as SIP002 writes them; of
the panel over HTTPS, its sessions, a new controller secret, the config diff and the rule tester;
and of the webhook formats, whose test messages leave through the proxy."""

from __future__ import annotations

import json
import os
import sys

import lab as L
from common import UUID, deployed, new_store, node_id, settle, summary, vmess_link
from scenarios import scenario

HTTPS_PANEL = f"https://{L.PI}:8088"


def panel(lab, base: str, method: str, path: str, body=None, token=None, password=L.PANEL_PASSWORD) -> dict:
    """A request to the panel at `base` from the other device, with the token of an earlier login
    or with a password to log in with. The result carries the token and, over HTTPS, the
    fingerprint of the certificate the panel showed ("certificate")."""
    args = ["panel", base, method, path]
    if body is not None:
        args.append(json.dumps(body))
    args += ["--token=" + token] if token else ["--password=" + password]
    return lab.client.probe(*args, "--timeout", 60, timeout=75)


def library(ctx):
    """Point mihomo's paths at the lab, to check configs without a machine around them."""
    from exitwarden import paths
    paths.MIHOMO_BIN = ctx.mihomo
    paths.MIHOMO_DIR = os.path.join(L.LAB, "scratch", "mihomo")


def _verdict(output: str) -> str:
    lines = [line for line in output.splitlines() if "level=error" in line or "level=fatal" in line]
    return " | ".join(lines[-3:]) or output[-400:]


_FIELDS = ("type", "server", "port", "uuid", "password", "cipher", "network", "ws_path", "ws_host", "xhttp_mode",
           "plugin", "plugin_opts", "tls", "reality_pbk", "reality_sid")

_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"                 # a REALITY key: 32 bytes, base64url
_SIP002_KEY = "YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D"
TRANSPORT_LINKS = [
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=http&host=a.example.com&path=%2Fh2"
    "#vless h2",
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=h2&host=a.example.com,b.example.com"
    "#vless h2 named h2",
    f"vless://{UUID}@v.example.com:80?security=none&type=tcp&headerType=http&host=a.example.com&path=%2Fdl"
    "#vless tcp http",
    f"vless://{UUID}@v.example.com:443?security=tls&sni=v.example.com&type=xhttp&path=%2Fx&host=a.example.com"
    "#vless xhttp",
    f"vless://{UUID}@v.example.com:443?security=tls&type=xhttp&path=%2Fx&mode=packet-up#vless xhttp packet-up",
    f"vless://{UUID}@v.example.com:443?security=tls&type=xhttp&path=%2Fx&mode=stream-up#vless xhttp stream-up",
    f"vless://{UUID}@v.example.com:443?security=reality&pbk={_KEY}&sid=0123abcd&sni=www.example.org&fp=chrome"
    "&type=xhttp&path=%2Fx&mode=stream-one#vless reality xhttp",
    vmess_link(ps="vmess h2", net="h2", host="a.example.com", path="/h2", tls="tls"),
    vmess_link(ps="vmess h2 named http", net="http", host="a.example.com", path="/h2", tls="tls"),
    vmess_link(ps="vmess tcp http", net="tcp", type="http", host="a.example.com", path="/dl"),
    # The examples of SIP002.
    "ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1",
    "ss://cmM0LW1kNTpwYXNzd2Q@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2",
    f"ss://2022-blake3-aes-256-gcm:{_SIP002_KEY}@192.168.100.1:8888#Example3",
    f"ss://2022-blake3-aes-256-gcm:{_SIP002_KEY}@192.168.100.1:8888/?plugin=v2ray-plugin%3Bserver#Example4",
]
TRANSPORT_YAML = f"""proxies:
  - name: yaml vless h2
    type: vless
    server: v.example.com
    port: 443
    uuid: {UUID}
    tls: true
    network: h2
    h2-opts:
      host: [a.example.com]
      path: /h2
  - name: yaml vmess http
    type: vmess
    server: v.example.com
    port: 80
    uuid: {UUID}
    alterId: 0
    cipher: auto
    network: http
    http-opts:
      method: GET
      path: [/dl, /video]
      headers:
        Host: [a.example.com]
  - name: yaml vless xhttp
    type: vless
    server: v.example.com
    port: 443
    uuid: {UUID}
    tls: true
    network: xhttp
    xhttp-opts:
      path: /x
      host: a.example.com
      mode: auto
"""


@scenario(order=850)
def transport_links(ctx):
    """h2, TCP with an HTTP header and xhttp, from links and Clash YAML, and the SIP002 examples: mihomo accepts each, and each link written back reads as the same node."""
    from exitwarden import mihomo, parser
    library(ctx)
    nodes, errors = parser.parse_many("\n".join(TRANSPORT_LINKS))
    yaml_nodes, yaml_errors = parser.parse_clash_yaml(TRANSPORT_YAML)
    ctx.check("every link and every YAML proxy is read", len(nodes) == len(TRANSPORT_LINKS) and len(yaml_nodes) == 3
              and not errors + yaml_errors, errors + yaml_errors)
    for node in nodes + yaml_nodes:
        one = new_store()
        one.add_nodes([dict(node)])
        ok, out = mihomo.test_config(one.render_config())
        ctx.check(f"accepted: {node['name']}", ok, _verdict(out))
        again = parser.parse_link(parser.node_to_link(node))
        # A field that is missing and one that is empty or false say the same.
        ctx.check("  its link reads back as the same node",
                  {k: again.get(k) or None for k in _FIELDS} == {k: node.get(k) or None for k in _FIELDS},
                  f"{parser.node_to_link(node)} {again}")
    everything = new_store()
    everything.add_nodes(nodes + yaml_nodes)
    ok, out = mihomo.test_config(everything.render_config())
    ctx.check(f"accepted: all {len(nodes) + len(yaml_nodes)} nodes in one config", ok, _verdict(out))
    for link in TRANSPORT_LINKS[10:13]:
        ctx.check(f"the SIP002 example is written back as the spec shows it: {link[-8:]}",
                  parser.node_to_link(parser.parse_link(link)) == link)


@scenario(order=855)
def xhttp_node(ctx):
    """A VLESS node over xhttp, against mihomo's own xhttp listener, carries TCP and UDP once it is the selected exit."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    link = (f"vless://{L.NODE_UUID}@{L.NODE_B}:{L.PORTS['vless-xhttp']}?security=tls&sni={L.NODE_NAME}"
            f"&allowInsecure=1&type=xhttp&path=%2Fxh#vless xhttp")
    added = lab.panel("POST", "/api/nodes", {"text": link})
    new = ((added.get("body") or {}).get("added") or [{}])[0].get("id", "")
    ctx.check("the node is added", bool(new), added)
    try:
        applied = lab.panel("POST", "/api/apply").get("body") or {}
        ctx.check("mihomo takes it", applied.get("ok") is True and "skipped" not in str(applied.get("message")), applied)
        lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the gate to open",
                 lambda: lab.unit_log("exitwarden-guard") + lab.snapshot(), timeout=60)
        chosen = lab.panel("POST", "/api/active", {"id": new}).get("body") or {}
        since = lab.now()
        tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
        if tcp.get("peer") != L.NODE_B:                   # the first connection through a node may need a retry
            tcp = lab.pi.probe("http", "http://site.test/", "--timeout", 6)
        udp = lab.pi.probe("udp", L.SITE, 9000, "--timeout", 6)
        ctx.check("selected without a restart, TCP arrives through the node over xhttp",
                  chosen.get("live") is True and tcp.get("peer") == L.NODE_B, f"{chosen} {tcp}")
        ctx.check("so does UDP", udp.get("peer") == L.NODE_B, udp)
        direct = [h for h in lab.direct(since) if h["service"] in ("http", "udp", "tls", "quic")]
        ctx.check("nothing arrives straight from home", not direct, summary(direct))
    finally:
        lab.panel("POST", "/api/active", {"id": node_id(lab, "node-a")})
        lab.panel("DELETE", f"/api/nodes/{new}")
    settle(lab, kill_switch=False)


@scenario(order=860)
def panel_https(ctx):
    """With HTTPS on, the panel answers over TLS only, with the certificate whose fingerprint it shows, and works in a real browser; plain HTTP is refused."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    switched = lab.panel("PUT", "/api/webui", {"https": True})
    answer = switched.get("body") or {}
    fingerprint = answer.get("fingerprint", "") if isinstance(answer, dict) else ""
    ctx.check("switching HTTPS on answers with the fingerprint and a restart of the panel",
              switched.get("ok") is True and len(fingerprint) == 95 and answer.get("restart") is True, switched)
    try:
        reached = lab.wait(lambda: (lambda r: r if r.get("ok") else None)(panel(lab, HTTPS_PANEL, "GET", "/api/state")),
                           "the panel to answer over HTTPS", lambda: lab.pi.run(["cat", "/var/log/fakeinit/"
                                                                                "exitwarden-web.service.log"]).stdout,
                           timeout=30)
        ctx.check("the panel answers over HTTPS, with the certificate whose fingerprint it showed",
                  reached.get("certificate") == fingerprint and reached["body"]["webui"]["fingerprint"] == fingerprint,
                  reached)
        plain = lab.client.probe("panel", L.PANEL, "GET", "/api/authinfo")
        ctx.check("plain HTTP gets no answer", plain.get("ok") is False and "status" not in plain, plain)
        key = lab.pi.run(["stat", "-c", "%a %U", "/etc/exitwarden/panel-key.pem"]).stdout.strip()
        ctx.check("the key is in the state directory, readable by root only", key == "600 root", key)
        made = lab.pi.run(["openssl", "x509", "-in", "/etc/exitwarden/panel-cert.pem", "-noout", "-fingerprint",
                           "-sha256"]).stdout.strip()
        ctx.check("openssl reads the same fingerprint from the certificate", made.split("=", 1)[-1] == fingerprint,
                  made)
        status = lab.exitwarden("status").stdout
        ctx.check("exitwarden status shows the address over HTTPS and the fingerprint",
                  "Panel         : https://<address of this host>:8088" in status and fingerprint in status, status)
        _browser_over_https(ctx, lab, fingerprint)
    finally:
        back = panel(lab, HTTPS_PANEL, "PUT", "/api/webui", {"https": False})
        lab.wait(lambda: lab.panel("GET", "/api/authinfo").get("ok"), "the panel to answer over HTTP again",
                 timeout=30)
    ctx.check("switching HTTPS off brings the panel back to plain HTTP",
              back.get("ok") is True and lab.panel("GET", "/api/status").get("ok") is True, back)
    settle(lab, kill_switch=False)


def _browser_over_https(ctx, lab, fingerprint: str) -> None:
    shown = "!document.getElementById('{}').classList.contains('hidden')"
    tab = "document.querySelector('.tab[data-tab=\"{}\"]').click()"
    steps = [
        {"name": "login shown", "wait": shown.format("login")},
        {"name": "log in", "do": "(() => { document.getElementById('login-pw').value = %s; "
                                 "document.querySelector('#login form').requestSubmit(); return true; })()"
                                 % json.dumps(L.PANEL_PASSWORD)},
        {"name": "app shown", "wait": shown.format("app")},
        {"name": "node listed", "wait": "document.getElementById('node-list').textContent.includes('node-a')"},
        {"name": "scheme", "do": "location.protocol"},
        {"name": "kill switch pill shown", "wait": shown.format("st-guard"), "timeout": 20},
        {"name": "open settings", "do": f"({tab.format('settings')}, true)"},
        {"name": "fingerprint shown", "wait": shown.format("web-cert")},
        {"name": "fingerprint", "do": "document.getElementById('web-fingerprint').textContent"},
        {"name": "https box", "do": "document.getElementById('web-https').checked"},
        {"name": "open tools", "do": f"({tab.format('tools')}, true)"},
        {"name": "test a rule", "do": "(document.getElementById('rt-value').value = 'site.cn', "
                                      "document.querySelector('[data-action=\"rule-test\"]').click(), true)"},
        {"name": "rule tested", "timeout": 20,
         "wait": "document.getElementById('rt-out').textContent.includes('DOMAIN-SUFFIX,cn,DIRECT')"},
        {"name": "show the diff", "do": "(document.querySelector('[data-action=\"config-diff\"]').click(), true)"},
        {"name": "diff shown", "timeout": 60, "wait": shown.format("diff-out")},
        {"name": "start self-test", "do": "(document.getElementById('btn-selftest').click(), true)"},
        {"name": "self-test finished", "timeout": 90,
         "wait": "document.getElementById('selftest-out').textContent.includes('Kill switch')"},
    ]
    plan = os.path.join(lab.client.dir, "browser-https-steps.json")
    with open(plan, "w", encoding="utf-8") as f:
        json.dump(steps, f)
    home = os.path.join(lab.client.dir, "home")
    os.makedirs(home, exist_ok=True)
    done = lab.client.python("browser.py", HTTPS_PANEL + "/", plan, "--ignore-certificate-errors", timeout=300,
                             env={"HOME": home, "XDG_RUNTIME_DIR": home, "TMPDIR": lab.client.dir})
    try:
        result = json.loads(done.stdout)
    except ValueError:
        result = {"ok": False, "error": (done.stdout + done.stderr)[-600:]}
    if result.get("error") == "no browser":
        ctx.note("browser part skipped: no Chromium or Chrome is installed")
        return
    if not ctx.check("the browser loads the panel over HTTPS and runs the steps", result.get("ok") is True, result):
        return
    seen = result["values"]
    ctx.check("over HTTPS the login opens the panel and lists the node",
              seen.get("scheme") == "https:" and seen.get("app shown") and seen.get("node listed"), seen)
    ctx.check("the settings show HTTPS on and the fingerprint",
              seen.get("https box") is True and seen.get("fingerprint") == fingerprint, seen)
    ctx.check("the rule tester, the config diff and the self-test run",
              seen.get("rule tested") and seen.get("diff shown") and seen.get("self-test finished"), seen)
    ctx.check("no script error and no console error on the way", result.get("exceptions") == [],
              result.get("exceptions"))


@scenario(order=865)
def panel_sessions(ctx):
    """A short password is refused; a changed password and the button end every session; malformed requests get 400 with the reason."""
    lab = deployed(ctx)
    first, second = lab.panel("GET", "/api/state").get("token"), lab.panel("GET", "/api/state").get("token")
    ctx.check("two sessions are open", bool(first) and bool(second) and first != second)
    short = panel(lab, L.PANEL, "PUT", "/api/webui", {"password": "too-short"}, token=first)
    ctx.check("a password shorter than 10 characters is refused",
              short.get("status") == 400 and "10 characters" in str(short.get("body")), short)
    for body, word in (([1, 2], "JSON object"), ({"node": {"type": "tuic", "server": "t.example", "port": 443,
                                                            "uuid": "not-a-uuid", "password": "p"}}, "uuid"),
                       ({"node": {"type": "socks5", "server": "s.example", "port": 1080, "dialer_proxy": "ghost"}},
                        "does not exist")):
        bad = panel(lab, L.PANEL, "POST", "/api/nodes", body, token=first)
        ctx.check(f"a malformed request gets 400 with the reason: {word}",
                  bad.get("status") == 400 and word in str(bad.get("body")), bad)
    ended = panel(lab, L.PANEL, "POST", "/api/sessions/end", token=first)
    ctx.check("every session can be ended", ended.get("ok") is True, ended)
    for name, token in (("the caller's session", first), ("another session", second)):
        ctx.check(f"{name} has ended", panel(lab, L.PANEL, "GET", "/api/state", token=token).get("status") == 401)
    third, fourth = lab.panel("GET", "/api/state").get("token"), lab.panel("GET", "/api/state").get("token")
    changed_to = "lab-panel-password-changed"
    try:
        changed = panel(lab, L.PANEL, "PUT", "/api/webui", {"password": changed_to}, token=third)
        ctx.check("the password can be changed", changed.get("ok") is True, changed)
        ctx.check("which ends every session", all(panel(lab, L.PANEL, "GET", "/api/state", token=t).get("status") == 401
                                                 for t in (third, fourth)))
        ctx.check("the new password logs in", panel(lab, L.PANEL, "GET", "/api/state", password=changed_to).get("ok"))
    finally:
        panel(lab, L.PANEL, "PUT", "/api/webui", {"password": L.PANEL_PASSWORD}, password=changed_to)
    ctx.check("the lab's password works again", lab.panel("GET", "/api/state").get("ok") is True)


def _controller_answers(lab, secret: str) -> int:
    """The status mihomo's controller on the pi answers with to a request with `secret`; 0 when it
    does not answer."""
    code = ("import sys, urllib.request, urllib.error\n"
            "request = urllib.request.Request('http://127.0.0.1:9090/version',"
            " headers={'Authorization': 'Bearer ' + sys.argv[1]})\n"
            "try:\n    print(urllib.request.urlopen(request, timeout=5).status)\n"
            "except urllib.error.HTTPError as e:\n    print(e.code)\n"
            "except OSError:\n    print(0)\n")
    out = lab.pi.run([sys.executable, "-I", "-B", "-c", code, secret]).stdout.strip()
    return int(out) if out.isdigit() else 0


@scenario(order=870)
def rotate_secret(ctx):
    """A new controller secret: mihomo restarts with it and refuses the old one; the panel, the watchdog and the panel's sessions go on."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)

    def secret():
        return json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)["settings"]["secret"]

    before = secret()
    done = lab.exitwarden("rotate-secret")
    after = secret()
    ctx.check("exitwarden rotate-secret stores a new secret and restarts mihomo with it",
              done.returncode == 0 and after != before and "mihomo restarted" in done.stdout, done.stdout + done.stderr)
    lab.wait(lambda: _controller_answers(lab, after) == 200, "the controller to take the new secret", timeout=30)
    ctx.check("the controller refuses the old secret", _controller_answers(lab, before) == 401)
    lab.wait(lambda: lab.kill_switch().get("gate") == "open", "the watchdog to open the gate with the new secret",
             lambda: lab.unit_log("exitwarden-guard"), timeout=60)
    ctx.check("the watchdog steers the gate with the new secret", True)
    delays = (lab.panel("GET", "/api/delays").get("body") or {}).get("delays") or {}
    ctx.check("the panel measures latency through the controller", isinstance(delays.get(node_id(lab, "node-a")), int),
              delays)
    token = lab.panel("GET", "/api/state").get("token")
    rotated = panel(lab, L.PANEL, "POST", "/api/rotate-secret", token=token)
    ctx.check("the panel's button makes another one, and applies it",
              rotated.get("ok") is True and secret() not in (before, after), rotated)
    ctx.check("the session that pressed it goes on", panel(lab, L.PANEL, "GET", "/api/state", token=token).get("ok"))
    lab.wait(lambda: lab.through(L.NODE_A), "traffic through node-a", lab.snapshot, timeout=60)
    settle(lab, kill_switch=False)


@scenario(order=875)
def config_diff(ctx):
    """The diff between the config mihomo runs and the one applying would write, redacted, from the command line and the panel; an entry mihomo rejects is named."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    same = lab.exitwarden("config", "--diff")
    ctx.check("right after an apply there is no difference",
              same.returncode == 0 and "No difference" in same.stdout, same.stdout + same.stderr)
    rules = lab.panel("GET", "/api/state")["body"]["rules"]
    added = ""
    try:
        lab.panel("PUT", "/api/rules", {"rules": rules + [{"value": "diff.example", "type": "auto", "policy": "DIRECT"}]})
        shown = lab.exitwarden("config", "--diff").stdout
        state = json.loads(lab.pi.run(["cat", "/etc/exitwarden/state.json"]).stdout)
        ctx.check("a saved rule shows as a line that applying would add",
                  '+  - "DOMAIN-SUFFIX,diff.example,DIRECT"' in shown, shown)
        ctx.check("with no secret of the state in it",
                  state["settings"]["secret"] not in shown and L.NODE_PASSWORD not in shown, shown)
        answer = lab.panel("GET", "/api/config/diff").get("body") or {}
        ctx.check("the panel gets the same diff", answer.get("changed") is True
                  and answer.get("diff", "").rstrip("\n") == shown.rstrip("\n"), answer)
        refused = lab.exitwarden("add", "ss://cmM0LW1kNS1ub3BlOnB3@11.0.1.10:8388#refused by mihomo")
        added = node_id(lab, "refused by mihomo") if refused.returncode == 0 else ""
        notes = (lab.panel("GET", "/api/config/diff").get("body") or {}).get("notes") or []
        ctx.check("a node mihomo rejects is named, and applying leaves it out",
                  any("node 'refused by mihomo'" in note and "unknown method" in note for note in notes), notes)
    finally:
        if added:
            lab.panel("DELETE", f"/api/nodes/{added}")
        lab.panel("PUT", "/api/rules", {"rules": rules})
    ctx.check("with the state as it was, there is no difference again",
              "No difference" in lab.exitwarden("config", "--diff").stdout)


@scenario(order=880)
def rule_tester(ctx):
    """What the rule tester says agrees with where mihomo sends each connection."""
    lab = deployed(ctx)
    rules = lab.panel("GET", "/api/state")["body"]["rules"]
    lab.panel("PUT", "/api/rules", {"rules": rules + [{"value": "blocked.test", "type": "auto", "policy": "REJECT"}]})
    try:
        settle(lab, kill_switch=True)
        cases = (
            ("site.cn", False, 80, "DOMAIN-SUFFIX,cn,DIRECT",
             lambda: lab.pi.probe("http", "http://site.cn/").get("peer") == L.HOME),
            ("site.test", False, 80, "MATCH,PROXY", lambda: lab.through(L.NODE_A)),
            (L.SITE, True, 9000, "MATCH,PROXY", lambda: lab.pi.probe("udp", L.SITE, 9000).get("peer") == L.NODE_A),
            (L.ROUTER, False, 80, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
             lambda: lab.pi.probe("http", f"http://{L.ROUTER}/").get("peer") == L.PI),
            ("blocked.test", False, 80, "DOMAIN-SUFFIX,blocked.test,REJECT",
             lambda: lab.pi.probe("http", "http://blocked.test/", "--timeout", 3).get("ok") is False),
        )
        for value, udp, port, line, observed in cases:
            answer = lab.panel("POST", "/api/rule-test", {"value": value, "udp": udp, "port": port}).get("body") or {}
            found = (answer.get("match") or {}).get("line")
            ctx.check(f"{value} {'UDP' if udp else 'TCP'}: the tester says {line}", found == line, answer)
            ctx.check(f"{value}: and mihomo does so", observed())
        gate = next((s for s in answer.get("steps", []) if s["line"] == "MATCH,KILL-SWITCH"), {})
        ctx.check("the kill switch's gate is a step that is passed while it is open", gate.get("result") == "passed",
                  answer.get("steps"))
        printed = lab.exitwarden("rule-test", "site.cn").stdout
        ctx.check("the command line says the same",
                  printed.rstrip().endswith("DOMAIN-SUFFIX,cn,DIRECT matches first: the policy is DIRECT"), printed)
    finally:
        lab.panel("PUT", "/api/rules", {"rules": rules})
        settle(lab, kill_switch=False)


@scenario(order=885)
def webhook_formats(ctx):
    """A test message in each format reaches the lab's internet through the proxy, shaped as the service's API wants it; a webhook in the home network is refused."""
    lab = deployed(ctx)
    settle(lab, kill_switch=False)
    message = "This is a test message from the exitwarden panel"
    text = "exitwarden: Test message\n" + message
    cases = (
        ("json", "/hook/json", "", "/hook/json", {"title": "Test message", "message": message, "event": "test"}),
        ("slack", "/services/T0/B0/X", "", "/services/T0/B0/X", {"text": text}),
        ("discord", "/api/webhooks/1/tok", "", "/api/webhooks/1/tok", {"content": text}),
        ("telegram", "/bot1:ABC", "-1001234567890", "/bot1:ABC/sendMessage", {"chat_id": -1001234567890, "text": text}),
        ("ntfy", "/lab-topic", "", "/lab-topic", message),
        ("feishu", "/open-apis/bot/v2/hook/x", "", "/open-apis/bot/v2/hook/x", {"msg_type": "text", "content": {"text": text}}),
        ("dingtalk", "/robot/send?access_token=x", "", "/robot/send?access_token=x",
         {"msgtype": "text", "text": {"content": text}}),
        ("bark", "/labkey", "", "/push", {"device_key": "labkey", "title": "Test message", "body": message,
                                          "group": "exitwarden"}),
    )
    for kind, url_path, chat, path, body in cases:
        since = lab.now()
        sent = lab.panel("POST", "/api/notify/test", {"settings": {
            "webhook_url": f"http://hooks.test{url_path}", "webhook_format": kind, "webhook_chat_id": chat}})
        hits = lab.hits(since, service="http", path=path)
        got = hits[0].get("body", "") if hits else ""
        try:
            got = json.loads(got) if isinstance(body, dict) else got
        except ValueError:
            pass
        ctx.check(f"{kind}: the test message arrives as the service's API wants it",
                  sent.get("ok") is True and len(hits) == 1 and got == body, f"{sent} {hits}")
        ctx.check(f"{kind}: through the node, not from home", bool(hits) and hits[0]["peer"] == L.NODE_A, summary(hits))
    since = lab.now()
    refused = lab.panel("POST", "/api/notify/test", {"settings": {"webhook_url": f"http://{L.ROUTER}/hook"}})
    ctx.check("a webhook in the home network is refused", refused.get("status") == 502
              and "private" in str(refused.get("body")), refused)
    ctx.check("and the router got nothing", not lab.hits(since, machine=lab.router, path="/hook"))
    stored = lab.panel("GET", "/api/state")["body"]["settings"]
    ctx.check("trying settings does not save them", stored.get("webhook_url") == "" and stored.get("webhook_format") == "json",
              stored)
