#!/usr/bin/env python3
"""Check the panel's front end in a headless Chromium, against the stub backend.

    python3 -I -B tests/web/run_browser.py [--shots DIR]

Run it from the top of the repository, without network and as an unprivileged user:

    runuser -u USER -- unshare --user --map-root-user --net sh -c 'ip link set lo up; python3 -I -B tests/web/run_browser.py'

It serves the panel with tests/web/stub_server.py on a loopback port and drives the browser with
tests/netlab/browser.py. It logs in, opens every tab and uses every button and form of the page:
it selects, adds, edits, reorders (with the buttons and by dragging) and deletes nodes, manages
subscriptions and drops the local edits of a subscription's node, edits and saves the rules, ticks
presets, saves the settings, sends a test notification, switches HTTPS on and off, watches the
traffic, runs the self-test and the leak self-test, pauses and resumes the kill switch, previews
the config and its diff, tests a rule, makes a new controller secret, downloads a backup and
restores it, logs out, ends every session, and finally uninstalls. Each check prints a line. The
run fails when a check does not hold, on an
uncaught script error or a console error, on a Content Security Policy violation, on a file of the
page that does not load, on an error answer that no check asked for, on a request that the stub
refused, and when a button of the page (an element with data-action) was never used.

With --shots DIR it also saves screenshots of the login, of each tab and of two dialogs at a
desktop width (1280 px) and a phone width (390 px) into DIR.

Exit status: 0 when every check held, 1 when one did not, 2 when the browser could not be run.
"""

from __future__ import annotations

import argparse
import base64
import glob
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.join(REPO, "tests", "netlab")]

import browser  # noqa: E402  tests/netlab/browser.py
import stub_server  # noqa: E402

# Every Content Security Policy violation becomes a console error, which fails the run.
REPORT_VIOLATIONS = ("document.addEventListener('securitypolicyviolation', (e) => console.error("
                     "'CSP violation: ' + e.violatedDirective + ' ' + (e.blockedURI || 'inline') + ' at ' "
                     "+ e.sourceFile + ':' + e.lineNumber));")

TABS = ("nodes", "rules", "traffic", "settings", "tools")


def visible(selector: str) -> str:
    """A JavaScript expression: whether an element matches `selector` and is rendered."""
    return (f"(() => {{ const e = document.querySelector({json.dumps(selector)}); "
            "return !!e && e.getClientRects().length > 0; })()")


def text_of(selector: str) -> str:
    """A JavaScript expression: the text of the element `selector` matches, or null."""
    return f"(document.querySelector({json.dumps(selector)}) || {{ textContent: null }}).textContent"


def each(selector: str, mapping: str) -> str:
    """A JavaScript expression: `mapping` (of an element e) for every element `selector` matches."""
    return f"[...document.querySelectorAll({json.dumps(selector)})].map((e) => {mapping})"


def count_of(selector: str) -> str:
    return f"document.querySelectorAll({json.dumps(selector)}).length"


def row(node_id: str) -> str:
    return f'#node-list .node[data-id="{node_id}"]'


def rule(i: int, part: str = "") -> str:
    return f'#rule-list .rule-row[data-i="{i}"] {part}'.strip()


class Page(browser.Page):
    """A browser.Page that answers JavaScript dialogs (confirm, alert) and records what they asked.
    `accept` decides the answer: OK, or Cancel."""

    def __init__(self, port: int):
        self.dialogs = []
        self.accept = True
        super().__init__(port)

    def _event(self, message: dict) -> None:
        if message.get("method") == "Page.javascriptDialogOpening":
            self.dialogs.append(message["params"].get("message", ""))
            self.serial += 1
            self.ws.send(json.dumps({"id": self.serial, "method": "Page.handleJavaScriptDialog",
                                     "params": {"accept": self.accept}}))
            return
        super()._event(message)


def start_browser(home: str):
    """Starts Chromium with the options browser.run uses, its files kept in `home`; returns
    (process, DevTools port), or (None, reason) when that fails."""
    binary = next((b for b in browser.BINARIES if shutil.which(b)), None)
    if binary is None:
        return None, "no Chromium or Chrome is installed"
    profile = os.path.join(home, "profile")
    # The browser writes its runtime files to these; the caller's may belong to another user.
    env = dict(os.environ, HOME=home, TMPDIR=home, XDG_RUNTIME_DIR=home,
               XDG_CONFIG_HOME=os.path.join(home, "config"), XDG_CACHE_HOME=os.path.join(home, "cache"))
    process = subprocess.Popen(
        [binary, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
         "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0",
         "--remote-allow-origins=*", "--user-data-dir=" + profile, "about:blank"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    port_file, deadline = os.path.join(profile, "DevToolsActivePort"), time.time() + 60
    while not os.path.exists(port_file):
        if process.poll() is not None or time.time() > deadline:
            process.kill()
            return None, f"{binary} did not open its DevTools port"
        time.sleep(0.1)
    time.sleep(0.2)
    with open(port_file) as f:
        return process, int(f.readline())


class Run:
    """The checks, in the order they run, and the helpers they share."""

    def __init__(self, page: Page, server: stub_server.StubServer, work: str, shots: str | None):
        self.page, self.server, self.backend = page, server, server.backend
        self.work, self.shots = work, shots
        self.downloads = os.path.join(work, "downloads")
        os.makedirs(self.downloads)
        self.checks, self.failures = 0, []
        self.actions, self.tabs = set(), set()
        self.provoked = []                       # (status, path) of error answers the checks ask for
        self.width, self.phone = 1280, False

    # ------------------------------------------------------------------ helpers
    def check(self, name: str, held, detail="") -> bool:
        self.checks += 1
        if held:
            print("ok    " + name, flush=True)
        else:
            self.failures.append(name)
            print("FAIL  " + name + (f": {detail}" if detail != "" else ""), flush=True)
        return bool(held)

    def js(self, expression: str, timeout: float = 30):
        """The value of a JavaScript expression in the page; one that throws fails a check."""
        try:
            return self.page.evaluate(expression, timeout)
        except ValueError as e:
            self.check("script runs: " + " ".join(expression.split())[:90], False, e)
            return None

    def wait(self, name: str, expression: str, timeout: float = 10) -> bool:
        """Checks that `expression` becomes true within `timeout` seconds."""
        deadline, last = time.time() + timeout, None
        while True:
            try:
                if self.page.evaluate(expression):
                    return self.check(name, True)
            except ValueError as e:              # an element that is not there yet, a reload
                last = e
            if time.time() > deadline:
                return self.check(name, False, f"not true within {timeout} s: "
                                  + " ".join(expression.split())[:200] + (f" (last error: {last})" if last else ""))
            time.sleep(0.1)

    def wait_text(self, name: str, selector: str, text: str, timeout: float = 10) -> bool:
        """Checks that the element `selector` matches comes to contain `text`."""
        return self.wait(name, f"({text_of(selector)} || '').includes({json.dumps(text)})", timeout)

    def click(self, selector: str) -> bool:
        """Clicks the element `selector` matches; notes the data-action or data-tab it carries."""
        found = self.js(f"""(() => {{
          const e = document.querySelector({json.dumps(selector)});
          if (!e) return null;
          e.click();
          return [e.dataset.action || '', e.dataset.tab || ''];
        }})()""")
        if not found:
            return self.check(f"{selector} is in the page", False)
        if found[0]:
            self.actions.add(found[0])
        if found[1]:
            self.tabs.add(found[1])
        return True

    def tab(self, name: str) -> None:
        self.click(f'.tab[data-tab="{name}"]')

    def submit_login(self, password: str) -> None:
        self.fill("#login-pw", password)
        self.js("document.querySelector('#login form').requestSubmit(), true")

    def fill(self, selector: str, value: str) -> bool:
        """Sets the value of an input, textarea or select, with the events that typing gives."""
        done = self.js(f"""(() => {{
          const e = document.querySelector({json.dumps(selector)});
          if (!e) return false;
          e.focus();
          e.value = {json.dumps(value)};
          e.dispatchEvent(new Event('input', {{ bubbles: true }}));
          e.dispatchEvent(new Event('change', {{ bubbles: true }}));
          return e.value === {json.dumps(value)};
        }})()""")
        return done or self.check(f"{selector} takes the value {value!r}", False)

    def tick(self, selector: str, checked: bool) -> bool:
        done = self.js(f"""(() => {{
          const e = document.querySelector({json.dumps(selector)});
          if (!e) return false;
          if (e.checked !== {json.dumps(checked)}) e.click();
          return e.checked === {json.dumps(checked)};
        }})()""")
        return done or self.check(f"{selector} is {'ticked' if checked else 'unticked'}", False)

    def mark(self) -> int:
        """A point in the stub's request log, for sent()."""
        return len(self.backend.requests)

    def sent(self, method: str, path: str, since: int) -> list:
        """The bodies of the requests with this method and path (query left out) since `since`."""
        return [r["body"] for r in self.backend.requests[since:]
                if r["method"] == method and r["path"].split("?", 1)[0] == path]

    def wait_sent(self, name: str, method: str, path: str, since: int, timeout: float = 10):
        """Checks that the page sends such a request; returns the body of the last one."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            bodies = self.sent(method, path, since)
            if bodies:
                self.check(name, True)
                return bodies[-1]
            time.sleep(0.05)
        self.check(name, False, f"no {method} {path} within {timeout} s")
        return None

    def not_sent(self, name: str, method: str, path: str, since: int, pause: float = 0.6) -> bool:
        time.sleep(pause)
        return self.check(name, not self.sent(method, path, since), self.sent(method, path, since))

    def toast(self, name: str, text: str) -> bool:
        return self.wait_text(name, "#toast", text, 5)

    def dialog_since(self, count: int) -> list:
        return self.page.dialogs[count:]

    def node_order(self) -> list:
        return self.js(each("#node-list .node[data-id]", "e.dataset.id")) or []

    def rule_previews(self) -> list:
        return self.js(each("#rule-list .gen", "e.textContent")) or []

    def expect_error(self, status: int, path: str) -> None:
        """Notes an error answer that a check provokes on purpose; problems() expects it."""
        self.provoked.append((status, path))

    def settle(self) -> None:
        """Waits until the page has drawn two frames since the last change."""
        self.js("new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))")

    def capture(self, name: str) -> None:
        shot = self.page.call("Page.captureScreenshot", {"format": "png"})
        with open(os.path.join(self.shots, name + ".png"), "wb") as f:
            f.write(base64.b64decode(shot["data"]))

    def screenshot(self, name: str) -> None:
        """At the desktop width the whole page in one image, for which the viewport is made as tall as
        the page; at the phone width one image per screen, from the top down, as a phone shows it."""
        self.js("window.scrollTo(0, 0), true")
        self.settle()
        if not self.phone:
            height = self.js("document.documentElement.scrollHeight")
            self.viewport(self.width, height)
            self.settle()
            self.capture(name)
            self.viewport(self.width)
            return
        height, screen = self.js("[document.documentElement.scrollHeight, innerHeight]")
        step = screen - 60                           # the sticky tab bar covers the top of each screen
        count = 1 + max(0, math.ceil((height - screen) / step))
        for number in range(1, count + 1):
            self.js(f"window.scrollTo(0, {(number - 1) * step}), true")
            self.settle()
            self.capture(f"{name}-{number}")
        self.js("window.scrollTo(0, 0), true")

    def viewport(self, width: int, height: int | None = None) -> None:
        self.width, self.phone = width, width < 600
        self.page.call("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": height or (844 if self.phone else 900),
            "deviceScaleFactor": 2 if self.phone else 1, "mobile": self.phone})

    def quiet(self) -> None:
        """Hides the toast, so that it does not cover a screenshot."""
        self.js("document.getElementById('toast').classList.add('hidden'), true")

    # ------------------------------------------------------------------ the page and its policy
    def open_page(self) -> None:
        self.page.call("Page.addScriptToEvaluateOnNewDocument", {"source": REPORT_VIOLATIONS})
        self.page.call("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": self.downloads})
        self.viewport(1280)
        self.page.call("Page.navigate", {"url": self.server.url + "/"})
        self.wait("the login form is shown", visible("#login form"), 20)

    def content_security_policy(self) -> None:
        sent = self.js("fetch('/').then((r) => r.headers.get('content-security-policy'))")
        self.check("the page is served with the panel's Content Security Policy", sent == stub_server.CSP, sent)
        # An inline style is blocked, and the violation is reported where it fails the run.
        blocked = self.js("""(() => {
          const probe = document.createElement('i');
          probe.setAttribute('style', 'color: rgb(255, 0, 0)');
          document.body.append(probe);
          const blocked = getComputedStyle(probe).color !== 'rgb(255, 0, 0)';
          probe.remove();
          return blocked;
        })()""")
        self.check("the policy blocks an inline style", blocked is True)
        deadline = time.time() + 5
        while time.time() < deadline and not any("CSP violation" in e for e in self.page.exceptions):
            self.page.evaluate("0")
            time.sleep(0.1)
        self.check("a violation is reported as an error",
                   any("CSP violation: style-src-attr" in e for e in self.page.exceptions), self.page.exceptions)
        del self.page.exceptions[:]

    # ------------------------------------------------------------------ login and status bar
    def login(self) -> None:
        self.check("the panel is hidden before the login", self.js(visible("#app")) is False)
        self.expect_error(401, "/api/login")
        self.submit_login("not-the-password")
        self.wait("a wrong password is refused with the server's message",
                  f"{text_of('#login-err')} === 'Wrong password'")
        self.check("the panel stays hidden", self.js(visible("#app")) is False)
        since = self.mark()
        self.submit_login(stub_server.PASSWORD)
        self.wait("the password opens the panel", f"{visible('#app')} && !{visible('#login')}")
        self.check("the login sends the password",
                   self.sent("POST", "/api/login", since) == [{"password": stub_server.PASSWORD}])
        self.check("the token is kept for the next visit",
                   self.js("localStorage.getItem('exitwarden_token')") == "stub-token-1")
        self.check("the password field is emptied", self.js("document.getElementById('login-pw').value") == "")

    def status_bar(self) -> None:
        self.wait("the status bar shows mihomo running", f"{text_of('#st-mihomo')} === 'mihomo: 运行中' && "
                  "document.getElementById('st-mihomo').classList.contains('ok')")
        self.check("the status bar shows the exit IP", self.js(text_of("#st-ip")) == "出口IP: 203.0.113.45")
        self.check("the kill switch pill shows the open gate",
                   self.js(visible("#st-guard")) and self.js(text_of("#st-guard")) == "断网保护: 放行")
        self.check("its tooltip names the watchdog and the firewall",
                   self.js("document.getElementById('st-guard').title") == "节点监测: active，防火墙: active")
        lines = self.js(each("#warn-banner .warn-line",
                             "[e.querySelector('svg use').getAttribute('href'), e.textContent]"))
        self.check("the banner shows each host warning with a warning icon",
                   self.js(visible("#warn-banner")) and [href for href, _ in lines or []] == ["#i-warning"] * 2
                   and [text for _, text in lines] == stub_server.WARNINGS, lines)
        self.check("the brand is a drawn shield and the name in text", self.js(
            "document.querySelector('.brand-mark').getBoundingClientRect().width >= 20 && "
            "document.querySelector('.brand-mark use').getAttribute('href') === '#i-shield' && "
            "document.querySelector('.brand-name').textContent === 'exitwarden'"))
        extra = self.js("""(() => {
          const frame = document.createElement('iframe');
          document.body.append(frame);
          const fresh = new Set(Object.getOwnPropertyNames(frame.contentWindow));
          frame.remove();
          return Object.getOwnPropertyNames(window).filter((name) => !fresh.has(name));
        })()""")
        self.check("the panel puts nothing on window", extra == [], extra)

    # ------------------------------------------------------------------ nodes
    def node_list(self) -> None:
        self.check("the node count is shown", self.js(text_of("#node-count")) == "（9）")
        self.check("every node is listed, after the AUTO entry",
                   self.node_order() == [f"n{i}" for i in range(1, 10)] and self.js(count_of("#node-list .node")) == 10)
        self.check("the selected node is marked", self.js(
            f"document.querySelector('{row('n1')}').classList.contains('active') && "
            f"document.querySelector('{row('n1')} .dot').getAttribute('aria-pressed') === 'true'"))
        tags = dict(self.js(each("#node-list .node[data-id]",
                                 "[e.dataset.id, [...e.querySelectorAll('.tag')].map((t) => t.textContent)]")) or [])
        self.check("tags name the protocol, chain, subscription, transport and options", tags == {
            "n1": ["HYSTERIA2", "混淆:salamander", "端口跳跃:20000-30000"], "n2": ["VLESS", "reality"],
            "n3": ["VMESS", "ws"], "n4": ["TROJAN", "grpc", "跳过证书校验"], "n5": ["SS"], "n6": ["TUIC"],
            "n7": ["SOCKS5", "链式→Tokyo-01"], "n8": ["HTTP", "链式→Hong Kong Reality"],
            "n9": ["HYSTERIA2", "订阅:Main subscription", "本地修改"]}, tags)

        self.click('[data-action="nodes-test"]')
        self.wait_text("the latency test shows each node's latency", f"{row('n1')} .delay", "86ms")
        delays = dict(self.js(each("#node-list .node[data-id]", "[e.dataset.id, e.querySelector('.delay').className "
                                   "+ ' ' + e.querySelector('.delay').textContent]")) or [])
        self.check("latencies are coloured, and a timeout says so", [delays.get(f"n{i}") for i in (1, 3, 4, 5, 6)] == [
            "delay good 86ms", "delay mid 618ms", "delay bad 超时", "delay bad 1210ms", "delay bad 超时"], delays)
        self.toast("the latency test reports that it is done", "测速完成")

        for target, marked in (("n3", row("n3")), ("AUTO", "#node-list .node:not([data-id])"), ("n1", row("n1"))):
            since = self.mark()
            self.click(f'[data-action="node-select"][data-id="{target}"]')
            body = self.wait_sent(f"selecting {target} is sent", "POST", "/api/active", since)
            self.check(f"{target} is sent as the selection", body == {"id": target}, body)
            # The request reaches the stub before its answer reaches the page, which renders then.
            self.wait(f"{target} is the one selected entry", f"{count_of('#node-list .node.active')} === 1 && "
                      f"document.querySelector('{marked}').classList.contains('active')")
        self.toast("a selection that the controller took says it is live", "已切换当前节点（已生效）")

    def node_order_changes(self) -> None:
        since = self.mark()
        self.click('[data-action="node-move"][data-id="n2"][data-step="-1"]')
        body = self.wait_sent("moving a node up saves the order", "POST", "/api/nodes/order", since) or {}
        self.check("the node moved up one place",
                   body.get("order", [])[:3] == ["n2", "n1", "n3"] and self.node_order()[:2] == ["n2", "n1"])
        since = self.mark()
        self.click('[data-action="node-move"][data-id="n2"][data-step="1"]')
        self.wait_sent("moving it down saves the order", "POST", "/api/nodes/order", since)
        self.check("the node moved down one place", self.node_order()[:3] == ["n1", "n2", "n3"])
        since = self.mark()
        self.click('[data-action="node-move"][data-id="n1"][data-step="-1"]')
        self.not_sent("the first node cannot move up", "POST", "/api/nodes/order", since)

        drag = """((from, to) => {
          const row = (id) => document.querySelector(`#node-list .node[data-id="${id}"]`);
          const data = new DataTransfer();
          const fire = (target, type) => target.dispatchEvent(
            new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: data }));
          fire(row(from), 'dragstart');
          const accepted = !fire(row(to), 'dragover');
          fire(row(to), 'drop');
          fire(row(from), 'dragend');
          return accepted;
        })(%s, %s)"""
        self.check("a row does not accept what is not a dragged node", self.js(
            f"document.querySelector('{row('n2')}').dispatchEvent(new DragEvent('dragover', "
            "{ bubbles: true, cancelable: true, dataTransfer: new DataTransfer() }))") is True)
        since = self.mark()
        self.check("a row accepts a dragged node", self.js(drag % ('"n5"', '"n2"')) is True)
        body = self.wait_sent("dropping a node saves the order", "POST", "/api/nodes/order", since) or {}
        expected = ["n1", "n5", "n2", "n3", "n4", "n6", "n7", "n8", "n9"]
        self.check("the dropped node takes the place of the one it was dropped on",
                   body.get("order") == expected and self.node_order() == expected, self.node_order())
        since = self.mark()
        self.js(drag % ('"n5"', '"n4"'))
        self.wait_sent("dragging it back saves the order", "POST", "/api/nodes/order", since)
        self.check("the list is in its first order again", self.node_order() == [f"n{i}" for i in range(1, 10)])

    def node_dialogs(self) -> None:
        self.click('[data-action="links-open"]')
        self.wait("the add dialog opens", visible("#modal #add-text"))
        self.fill("#add-text", "hysteria2://pw@new.example.com:8443#Added%20One\n"
                               "vless://uuid@second.example.com:443#Added%20Two\nnot a link")
        since = self.mark()
        self.click('[data-action="links-preview"]')
        self.wait("the preview lists what the links hold", f"{count_of('#add-preview .preview-node')} === 3")
        preview = self.js(each("#add-preview .preview-node", "[e.className, e.textContent.trim(), "
                               "e.querySelector('use') ? e.querySelector('use').getAttribute('href') : '']"))
        self.check("each node has a check mark and each bad line its error", preview == [
            ["preview-node", "Added One — new.example.com:8443", "#i-check"],
            ["preview-node", "Added Two — second.example.com:443", "#i-check"],
            ["preview-node preview-error", "Line 3: not a share link this panel supports", ""]], preview)
        parsed = self.sent("POST", "/api/parse", since)
        self.check("the preview sends the text", bool(parsed) and parsed[0].get("text", "").startswith("hysteria2://"))
        since = self.mark()
        self.click('[data-action="links-add"]')
        self.wait_sent("adding sends the links", "POST", "/api/nodes", since)
        self.wait("the dialog closes and the nodes are listed", f"!{visible('#modal')} && "
                  "document.getElementById('node-list').textContent.includes('Added Two')")
        self.toast("the toast counts the nodes and the lines that were not links", "已添加 2 个节点（1 行无法解析）")
        self.click('[data-action="links-open"]')
        self.click('#modal [data-action="dialog-close"]')
        self.check("cancel closes a dialog", self.js(visible("#modal")) is False)

        self.click('[data-action="chain-open"]')
        self.wait("the chained exit dialog opens", visible("#ch-front"))
        fronts = self.js(each("#ch-front option", "e.value"))
        self.check("only nodes that are not chained are offered as the front",
                   fronts == ["", "n1", "n2", "n3", "n4", "n5", "n6", "n9", "n10", "n11"], fronts)
        since = self.mark()
        self.click('[data-action="chain-add"]')
        self.toast("a chained exit needs a front node", "请选择前置代理节点")
        self.fill("#ch-front", "n3")
        self.click('[data-action="chain-add"]')
        self.toast("and a server", "请填服务器地址")
        self.not_sent("nothing is sent while the form is incomplete", "POST", "/api/nodes", since, 0.2)
        for field, value in (("#ch-name", "Residential"), ("#ch-type", "http"), ("#ch-server", "192.0.2.50"),
                             ("#ch-port", "1081"), ("#ch-user", "res-user"), ("#ch-pass", "res-pass")):
            self.fill(field, value)
        self.tick("#ch-tls", True)
        self.click('[data-action="chain-add"]')
        body = self.wait_sent("the chained exit is sent", "POST", "/api/nodes", since)
        self.check("with every field of the form", body == {"node": {
            "type": "http", "name": "Residential", "server": "192.0.2.50", "port": 1081, "username": "res-user",
            "password": "res-pass", "tls": True, "skip_cert_verify": True, "dialer_proxy": "n3"}}, body)
        self.wait("it is listed as chained to its front", f"!{visible('#modal')} && "
                  f"({text_of(row('n12'))} || '').includes('链式→Singapore WS')")

        self.click('[data-action="node-edit"][data-id="n3"]')
        self.wait("the edit dialog opens", visible('#modal input[data-field="name"]'))
        fields = self.js(each("#modal input[data-field]", "[e.dataset.field, e.value]"))
        self.check("a vmess node has the vmess fields, filled in", fields == [
            ["name", "Singapore WS"], ["server", "sg.example.net"], ["port", "8443"],
            ["uuid", "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"], ["alter_id", "0"], ["cipher", "auto"], ["sni", ""],
            ["alpn", ""], ["network", "ws"], ["ws_path", "/ray"], ["ws_host", "sg.example.net"],
            ["grpc_service_name", ""]], fields)
        switches = self.js("['ed-skip', 'ed-tls', 'ed-udp', 'ed-fopen', 'ed-front'].map((id) => "
                           "document.getElementById(id) ? document.getElementById(id).checked ?? 'select' : null)")
        self.check("and the switches vmess has", switches == [False, True, True, None, None], switches)
        since = self.mark()
        self.fill('#modal input[data-field="network"]', "xhttp")
        self.click('[data-action="node-save"]')
        self.toast("a transport the protocol does not have is refused", "传输只支持 tcp/ws/httpupgrade/grpc/h2/http")
        self.not_sent("and nothing is saved", "PUT", "/api/nodes/n3", since, 0.2)
        for field, value in (("name", "Singapore gRPC"), ("port", "9443"), ("alpn", "h2, http/1.1"),
                             ("network", "grpc")):
            self.fill(f'#modal input[data-field="{field}"]', value)
        self.tick("#ed-udp", False)
        self.click('[data-action="node-save"]')
        body = self.wait_sent("saving sends the node", "PUT", "/api/nodes/n3", since)
        self.check("with every field, numbers and ALPN converted", body == {
            "name": "Singapore gRPC", "server": "sg.example.net", "port": 9443,
            "uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "alter_id": 0, "cipher": "auto", "sni": "",
            "alpn": ["h2", "http/1.1"], "network": "grpc", "ws_path": "/ray", "ws_host": "sg.example.net",
            "grpc_service_name": "", "skip_cert_verify": False, "tls": True, "udp": False}, body)
        self.wait("the list shows the change", f"!{visible('#modal')} && "
                  f"({text_of(row('n3'))} || '').includes('Singapore gRPC') && "
                  f"({text_of(row('n12'))} || '').includes('链式→Singapore gRPC')")
        self.toast("saving says to apply the config", "已保存，记得“应用配置”")

        self.click('[data-action="node-edit"][data-id="n1"]')
        self.wait("a hysteria2 node has its own fields and fast-open", visible('#modal input[data-field="obfs"]')
                  + " && document.getElementById('ed-fopen').checked && !document.getElementById('ed-tls')")
        self.click('#modal [data-action="dialog-close"]')
        self.click('[data-action="node-edit"][data-id="n7"]')
        self.wait("a chained exit has its front selected", "document.getElementById('ed-front')?.value === 'n1'")
        options = self.js(each("#ed-front option", "e.value")) or []
        self.check("and neither itself nor another chained exit is offered",
                   "n1" in options and not {"n7", "n8", "n12"} & set(options), options)
        since = self.mark()
        self.fill("#ed-front", "")
        self.click('[data-action="node-save"]')
        self.toast("a chained exit cannot lose its front", "链式出口必须选择前置代理")
        self.not_sent("and nothing is saved", "PUT", "/api/nodes/n7", since, 0.2)
        self.click('#modal [data-action="dialog-close"]')

    def subscriptions(self) -> None:
        subs = self.js(each("#sub-list .node", "e.textContent.replace(/\\s+/g, ' ').trim()")) or []
        self.check("the subscriptions are listed with their state", len(subs) == 2
                   and subs[0].startswith("Main subscription https://sub.example.com/")
                   and "节点 1 · 更新于 2026-11-30 08:00" in subs[0], subs)
        usage = self.js(each("#sub-list .sub-usage", "[e.className, e.textContent]")) or []
        expiry = time.strftime("%Y-%m-%d", time.localtime(stub_server.USAGE["expire"]))
        ended = time.strftime("%Y-%m-%d", time.localtime(stub_server.EXPIRED))
        self.check("the cards show the traffic used of the total and the expiry, an expiry that passed in red",
                   usage == [["small sub-usage muted", f"已用 12.00GB / 100.00GB（12%） · {expiry} 到期"],
                             ["small sub-usage sub-error", f"已于 {ended} 到期"]], usage)
        self.check("a failed update shows why",
                   self.js(each("#sub-list .sub-error", "e.textContent"))[-1] == "上次失败：HTTP 502 from backup.example.org")
        self.check("the update interval is shown", self.js("document.getElementById('sub-interval').value") == "12")
        since = self.mark()
        self.click('[data-action="sub-add"]')
        self.toast("a subscription needs a link", "请填订阅链接")
        self.not_sent("nothing is sent without one", "POST", "/api/subs", since, 0.2)
        self.fill("#sub-url", "https://new-sub.example.com/link")
        self.fill("#sub-name", "New subscription")
        self.click('[data-action="sub-add"]')
        body = self.wait_sent("adding a subscription sends its link and name", "POST", "/api/subs", since)
        self.check("as typed", body == {"url": "https://new-sub.example.com/link", "name": "New subscription"}, body)
        self.toast("the toast counts its nodes", "订阅已添加，2 个节点已生效")
        self.wait("it is listed, and its nodes too", f"{count_of('#sub-list .node')} === 3 && "
                  f"({text_of(row('n13'))} || '').includes('订阅:New subscription')")
        self.check("the fields are emptied", self.js("document.getElementById('sub-url').value") == "")
        for target, toast in (("s1", "已更新 1 个节点并生效"), ("s2", "未更新到新节点，请检查订阅链接是否可访问")):
            since = self.mark()
            self.click(f'[data-action="sub-update"][data-id="{target}"]')
            body = self.wait_sent(f"updating {target} is sent", "POST", "/api/subs/update", since)
            self.check(f"for {target}", body == {"id": target}, body)
            self.toast(f"the toast says how updating {target} went", toast)
        since = self.mark()
        self.click('[data-action="sub-update-all"]')
        self.check("updating all is sent as such",
                   self.wait_sent("updating all is sent", "POST", "/api/subs/update", since) == {"id": "all"})
        self.toast("the toast counts every updated node", "已更新共 3 个节点并生效")
        since = self.mark()
        self.fill("#sub-interval", "6")
        self.click('[data-action="sub-interval-save"]')
        body = self.wait_sent("the interval is saved", "PUT", "/api/settings", since)
        self.check("as hours, with no setting", body == {"settings": {}, "sub_interval_hours": 6}, body)
        self.toast("the toast says it is in effect", "已保存，自动更新间隔已生效")

        asked, since = len(self.page.dialogs), self.mark()
        self.page.accept = False
        self.click('[data-action="sub-delete"][data-id="s3"]')
        self.page.accept = True
        self.not_sent("deleting asks first, and Cancel keeps the subscription", "DELETE", "/api/subs/s3", since)
        self.click('[data-action="sub-delete"][data-id="s2"]')
        self.wait_sent("OK deletes it", "DELETE", "/api/subs/s2", since)
        self.check("the question names the subscription",
                   self.dialog_since(asked)[-1:] == ["删除订阅「Backup subscription」及其节点？"], self.dialog_since(asked))
        self.wait("it is gone from the list", f"{count_of('#sub-list .node')} === 2")
        self.local_edits()

    def local_edits(self) -> None:
        """A node of a subscription that the user edited says so, and offers to drop the edits."""
        self.check("only the edited node offers to drop its edits",
                   self.js(each('[data-action="node-revert"]', "e.dataset.id")) == ["n9"])
        asked, since = len(self.page.dialogs), self.mark()
        self.page.accept = False
        self.click('[data-action="node-revert"][data-id="n9"]')
        self.page.accept = True
        self.not_sent("dropping the edits asks first, and Cancel keeps them", "POST", "/api/nodes/revert/n9", since)
        self.check("the question names the node and the edited field",
                   self.dialog_since(asked) == ["撤销节点「Taipei」的本地修改（名称），恢复为订阅中的值？"],
                   self.dialog_since(asked))
        self.click('[data-action="node-revert"][data-id="n9"]')
        self.wait_sent("OK drops them", "POST", "/api/nodes/revert/n9", since)
        self.wait("the node has the subscription's name again, without the mark",
                  f"({text_of(row('n9'))} || '').includes('TW-01') && "
                  f"!({text_of(row('n9'))} || '').includes('本地修改')")
        self.toast("dropping says to apply the config", "已恢复为订阅中的值，记得“应用配置”")

    def node_delete(self) -> None:
        asked, since = len(self.page.dialogs), self.mark()
        self.page.accept = False
        self.click('[data-action="node-delete"][data-id="n2"]')
        self.page.accept = True
        self.not_sent("deleting a node asks first, and Cancel keeps it", "DELETE", "/api/nodes/n2", since)
        self.click('[data-action="node-delete"][data-id="n1"]')
        self.wait_sent("OK deletes it", "DELETE", "/api/nodes/n1", since)
        question = (self.dialog_since(asked) or [""])[-1]
        self.check("the question names the chained exits that lose their front",
                   question.startswith("删除节点「Tokyo-01」？") and "· US Home" in question, question)
        self.wait("the node is gone, and its chained exit says its front is missing",
                  f"!document.querySelector('{row('n1')}') && ({text_of(row('n7'))} || '').includes('链式→前置缺失')")
        self.toast("deleting says to apply the config", "已删除，记得“应用配置”")

    # ------------------------------------------------------------------ routing rules
    def rules_tab(self) -> None:
        self.tab("rules")
        self.wait("the routing tab opens", f"{visible('#tab-rules')} && !{visible('#tab-nodes')} && "
                  "document.querySelector('.tab.active').dataset.tab === 'rules'")
        presets = self.js(each("#preset-list label",
                               "[e.textContent.trim(), e.querySelector('input').checked, e.title]"))
        self.check("the presets carry the panel's Chinese names, and the backend's for one it does not know",
                   len(presets or []) == 7 and presets[0] == ["广告拦截", True, "拦截广告与追踪域名"]
                   and presets[3][:2] == ["Telegram 走代理", True]
                   and presets[6] == ["Extra preset", False, "A preset that only the backend knows"], presets)
        self.check("each rule shows the line it generates", self.rule_previews() == [
            "DOMAIN-SUFFIX,google.com,PROXY", "DOMAIN-SUFFIX,cn,DIRECT", "IP-CIDR,10.8.0.0/16,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT", "DOMAIN-KEYWORD,doubleclick,REJECT", "DOMAIN-SUFFIX,netflix.com,US Home",
            "PROCESS-NAME,Google Chrome,PROXY"], self.rule_previews())
        node_choice = 'select[data-key="node"]'
        self.check("a rule for a node shows the node",
                   self.js(f"document.querySelector({json.dumps(rule(5, node_choice))}).value") == "n7")
        value = rule(0, 'input[data-key="value"]')
        self.fill(value, "youtube.com")
        self.check("the preview follows typing, and the field keeps the focus", self.js(
            f"document.querySelector('{rule(0, '.gen')}').textContent === 'DOMAIN-SUFFIX,youtube.com,PROXY' && "
            f"document.activeElement === document.querySelector('{value}')"))
        self.fill(value, "a,b")
        self.check("a value that saving refuses says so", self.js(text_of(rule(0, ".gen"))) == "(非法取值 · 保存会被拒绝)")
        self.fill(value, "youtube.com")
        self.fill(rule(1, 'select[data-key="type"]'), "domain-wildcard")
        self.check("the preview follows the type", self.rule_previews()[1] == "DOMAIN-WILDCARD,*.cn,DIRECT")
        self.fill(rule(0, 'select[data-key="policy"]'), "NODE")
        self.check("policy NODE adds the node choice",
                   self.js(f"!!document.querySelector({json.dumps(rule(0, node_choice))})")
                   and self.rule_previews()[0] == "DOMAIN-SUFFIX,youtube.com,(节点缺失·会被忽略)", self.rule_previews())
        self.fill(rule(0, 'select[data-key="node"]'), "n2")
        self.check("the preview names the chosen node",
                   self.rule_previews()[0] == "DOMAIN-SUFFIX,youtube.com,Hong Kong Reality")
        self.fill(rule(4, 'select[data-key="policy"]'), "DIRECT")
        self.check("and follows the policy", self.rule_previews()[4] == "DOMAIN-KEYWORD,doubleclick,DIRECT")
        self.click('[data-action="rule-add"]')
        self.fill(rule(7, 'input[data-key="value"]'), "*.example.org")
        self.click('[data-action="rule-add"]')
        self.check("added rules start as auto and proxy",
                   self.rule_previews()[7:] == ["DOMAIN-SUFFIX,example.org,PROXY", ""])
        self.click(rule(6, '[data-action="rule-delete"]'))
        self.check("a rule can be deleted", len(self.rule_previews()) == 8
                   and "PROCESS-NAME,Google Chrome,PROXY" not in self.rule_previews(), self.rule_previews())
        self.tick('#preset-list input[value="telegram"]', False)
        self.tick('#preset-list input[value="streaming"]', True)
        self.fill("#final-policy", "DIRECT")

        since = self.mark()
        self.click('[data-action="sub-update"][data-id="s1"]')        # loads the state again
        self.wait_sent("the state is loaded again", "GET", "/api/state", since)
        time.sleep(0.3)
        self.check("unsaved rule edits survive it",
                   self.rule_previews()[0] == "DOMAIN-SUFFIX,youtube.com,Hong Kong Reality"
                   and len(self.rule_previews()) == 8
                   and self.js("document.getElementById('final-policy').value") == "DIRECT"
                   and self.js("document.querySelector('#preset-list input[value=\"streaming\"]').checked") is True)

        asked = len(self.page.dialogs)
        self.page.accept = False
        self.tab("nodes")
        self.page.accept = True
        self.check("leaving with unsaved edits asks, and Cancel stays", self.dialog_since(asked) == [
            "路由有未保存的修改，切走后仍会保留但不会生效。继续切换？"] and self.js(visible("#tab-rules")))

        self.fill(rule(6, 'input[data-key="value"]'), "a,b")
        self.expect_error(400, "/api/rules")
        self.click('[data-action="rules-save"]')
        self.toast("a value the server refuses fails the save with its reason",
                   "保存失败：Rule 'a,b': A rule value cannot contain a comma")
        self.fill(rule(6, 'input[data-key="value"]'), "*.example.org")
        since = self.mark()
        self.click('[data-action="rules-save"]')
        rules = self.wait_sent("saving sends the rules", "PUT", "/api/rules", since)
        self.check("each with its value, type and policy, a node only for NODE, empty rows left out",
                   rules == {"rules": [
                       {"value": "youtube.com", "type": "auto", "policy": "NODE", "node": "n2"},
                       {"value": "*.cn", "type": "domain-wildcard", "policy": "DIRECT"},
                       {"value": "10.8.0.0/16", "type": "ip-cidr", "policy": "DIRECT"},
                       {"value": "CN", "type": "geoip", "policy": "DIRECT"},
                       {"value": "doubleclick", "type": "domain-keyword", "policy": "DIRECT"},
                       {"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "n7"},
                       {"value": "*.example.org", "type": "auto", "policy": "PROXY"}]}, rules)
        settings = self.wait_sent("and the presets with the fallback policy", "PUT", "/api/settings", since)
        self.check("as ticked and chosen",
                   settings == {"settings": {"final": "DIRECT", "presets": ["ads", "streaming"]}}, settings)
        self.toast("saving says to apply the config", "路由已保存，记得“应用配置”")
        asked = len(self.page.dialogs)
        self.tab("nodes")
        self.check("once saved, leaving does not ask",
                   self.dialog_since(asked) == [] and self.js(visible("#tab-nodes")))

    # ------------------------------------------------------------------ traffic
    def traffic_tab(self) -> None:
        self.tab("traffic")
        self.wait("the traffic tab shows the connections",
                  f"{count_of('#conn-body tr')} === 3 && {text_of('#sp-count')} === '3'")
        rows = self.js(each("#conn-body tr", "[...e.cells].map((c) => c.textContent.trim())"))
        self.check("each with its target, rule and exit, network and bytes", rows == [
            ["www.google.com", "DomainSuffix(google.com) · Tokyo-01", "tcp", "18.00KB", "891.00KB"],
            ["203.0.113.9:443", "GeoIP(CN) · DIRECT", "udp", "2.00KB", "4.00KB"],
            ["api.netflix.com", "DomainSuffix(netflix.com) · US Home", "tcp", "6.00KB", "3.00MB"]], rows)
        self.wait("the speeds appear from the second poll on", f"/^[0-9.]+(KB|MB)$/.test({text_of('#sp-up')}) && "
                  f"/^[0-9.]+(KB|MB)$/.test({text_of('#sp-down')})", 8)
        self.check("the totals are shown", re.fullmatch(r"[0-9.]+MB", self.js(text_of("#sp-upt")) or "") is not None)
        self.check("the hint says how often it refreshes", self.js(text_of("#traffic-hint")) == "数据每 2 秒刷新。")
        self.click('[data-action="logs-show"]')
        self.wait_text("the log shows mihomo's journal", "#log-box", "Start initial configuration in progress")
        asked, since = len(self.page.dialogs), self.mark()
        self.click('[data-action="connections-close"]')
        self.wait_sent("closing the connections asks, then sends", "POST", "/api/connections/close", since)
        self.check("the question", self.dialog_since(asked) == ["断开当前全部连接？"], self.dialog_since(asked))
        self.toast("and the toast says they are closed", "已断开")
        self.tab("tools")
        time.sleep(0.5)                              # a poll that was under way has its answer
        polls = self.backend.traffic_polls
        time.sleep(2.6)
        self.check("leaving the tab stops the polling", self.backend.traffic_polls == polls)

    # ------------------------------------------------------------------ settings
    def settings_tab(self) -> None:
        self.tab("settings")
        shown = self.js("""(() => {
          const v = (id) => { const e = document.getElementById(id);
                              return e ? (e.type === 'checkbox' ? e.checked : e.value) : null; };
          const t = (id) => document.getElementById(id).textContent;
          return [v('set-killswitch'), v('set-port'), v('set-up'), v('set-keepalive'), v('set-dns'),
                  v('set-stack'), v('set-tcpconc'), v('set-ksfirewall'), v('set-mux'), t('gw-port'), t('gw-ip'),
                  v('web-port'), v('web-bind'), t('web-pw-hint')];
        })()""")
        self.check("the settings form shows the state, and has no mux switch", shown == [
            True, "7890", "20", "30", "https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query", "system", True, True,
            None, "7890", "127.0.0.1", "8088", "0.0.0.0", "当前已设密码"], shown)
        for field, value in (("#set-up", "50"), ("#set-port", "7891"), ("#set-keepalive", "0"),
                             ("#set-stack", "gvisor"), ("#set-dns", " 1.1.1.1 \n\n8.8.8.8"), ("#set-hijack", ""),
                             ("#set-mirror", " https://mirror.example/ ")):
            self.fill(field, value)
        self.tick("#set-noudp", True)
        self.tick("#set-killswitch", False)
        since = self.mark()
        self.click('[data-action="settings-save"]')
        body = self.wait_sent("saving sends the settings", "PUT", "/api/settings", since) or {}
        settings = body.get("settings", {})
        known = sorted(k for k in stub_server.DEFAULT_SETTINGS if k not in ("presets", "final"))
        self.check("every setting of the form, and nothing else", sorted(settings) == known,
                   sorted(set(settings) ^ set(known)))
        self.check("as the backend stores them", [settings.get(k) for k in (
            "default_up", "mixed_port", "keep_alive_interval", "disable_proxy_udp", "tun_stack", "dns_nameservers",
            "tun_dns_hijack", "kill_switch", "github_mirror", "kill_switch_firewall")] == [
            "50 Mbps", 7891, 0, True, "gvisor", ["1.1.1.1", "8.8.8.8"], [], False, "https://mirror.example/", True],
            settings)
        self.toast("saving says to apply the config", "设置已保存，记得“应用配置”")
        self.wait("the page shows what was saved", f"{text_of('#gw-port')} === '7891'")
        self.click('[data-action="status-refresh"]')
        self.wait("with the kill switch off, its pill is gone", f"!{visible('#st-guard')}")
        self.tick("#set-killswitch", True)
        self.click('[data-action="settings-save"]')
        self.toast("the kill switch is switched on again", "设置已保存")
        self.click('[data-action="status-refresh"]')
        self.wait("and its pill is back", f"{visible('#st-guard')} && {text_of('#st-guard')} === '断网保护: 放行'")

        self.notifications()
        saved, refused = "面板设置已保存", "失败：Without a panel password"
        short = "失败：The panel password must have at least 10 characters"
        for name, change, expected, toast in (
                ("a password shorter than 10 characters is refused with the reason", {"#web-pw": "short-pw"},
                 {"port": 8088, "bind": "0.0.0.0", "password": "short-pw", "https": False}, short),
                ("a typed password is sent", {"#web-pw": "second-password"},
                 {"port": 8088, "bind": "0.0.0.0", "password": "second-password", "https": False}, saved),
                ("removing the password while open to the network is refused", {"#web-pw-clear": True},
                 {"port": 8088, "bind": "0.0.0.0", "password": "", "https": False}, refused),
                ("removing it on loopback is saved", {"#web-bind": "127.0.0.1"},
                 {"port": 8088, "bind": "127.0.0.1", "password": "", "https": False}, saved),
                ("a password and the open address are saved together",
                 {"#web-bind": "0.0.0.0", "#web-pw": stub_server.PASSWORD},
                 {"port": 8088, "bind": "0.0.0.0", "password": stub_server.PASSWORD, "https": False}, saved)):
            for field, value in change.items():
                if isinstance(value, bool):
                    self.tick(field, value)
                else:
                    self.fill(field, value)
            if toast in (refused, short):
                self.expect_error(400, "/api/webui")
            since = self.mark()
            self.click('[data-action="access-save"]')
            self.check(name, self.wait_sent(name + " (request)", "PUT", "/api/webui", since) == expected)
            self.toast(name + " (toast)", toast)
            if toast == saved:
                # The form is rendered again from the state that a save loads, which unticks the box.
                self.wait_sent(name + " (state loaded again)", "GET", "/api/state", since)
                self.settle()
            if expected["password"] == "" and toast == saved:
                self.check("without a password the hint says so, and the box is unticked",
                           self.js(text_of("#web-pw-hint")) == "当前未设密码（仅本机可访问）"
                           and self.js("document.getElementById('web-pw-clear').checked") is False)
        self.wait("with a password the hint says so, and the field is emptied",
                  f"{text_of('#web-pw-hint')} === '当前已设密码' && document.getElementById('web-pw').value === ''")
        self.https_switch()

    def notifications(self) -> None:
        """The notifications fieldset: the format, the events, the Telegram chat and a test message."""
        self.check("the chat field is hidden while the format is not telegram",
                   self.js("document.getElementById('set-webhook-format').value") == "json"
                   and self.js(visible("#webhook-chat-row")) is False)
        events = self.js(each("#set-webhook-events input", "[e.value, e.checked]"))
        self.check("every event is ticked", events == [["subscription", True], ["kill_switch", True],
                                                         ["exit_ip", True], ["apply", True]], events)
        self.fill("#set-webhook", " https://api.telegram.org/bot123:ABC ")
        self.fill("#set-webhook-format", "telegram")
        self.wait("choosing telegram shows the chat field", visible("#webhook-chat-row"))
        self.fill("#set-webhook-chat", "-1001234567890")
        self.tick('#set-webhook-events input[value="apply"]', False)
        since = self.mark()
        self.click('[data-action="notify-test"]')
        body = self.wait_sent("a test message is sent", "POST", "/api/notify/test", since)
        self.check("with the values of the form, which are not saved by it", body == {"settings": {
            "webhook_url": "https://api.telegram.org/bot123:ABC", "webhook_format": "telegram",
            "webhook_chat_id": "-1001234567890"}} and not self.sent("PUT", "/api/settings", since), body)
        self.toast("the toast says it was sent", "测试消息已发送")
        self.click('[data-action="settings-save"]')
        body = self.wait_sent("saving sends the notification settings too", "PUT", "/api/settings", since) or {}
        sent = body.get("settings", {})
        self.check("as the form holds them", [sent.get(k) for k in (
            "webhook_url", "webhook_format", "webhook_events", "webhook_chat_id")] == [
            "https://api.telegram.org/bot123:ABC", "telegram", ["subscription", "kill_switch", "exit_ip"],
            "-1001234567890"], sent)
        self.toast("and says to apply the config", "设置已保存")

    def https_switch(self) -> None:
        """Switching HTTPS on and off: a question first, then the address where the panel answers
        now, with the fingerprint; the state is not loaded from the old address."""
        for https, question, scheme, text in ((True, "改用 HTTPS？", "https", stub_server.FINGERPRINT),
                                              (False, "改回 HTTP？", "http", "面板已改回 HTTP")):
            asked, since = len(self.page.dialogs), self.mark()
            self.tick("#web-https", https)
            self.click('[data-action="access-save"]')
            body = self.wait_sent(f"switching HTTPS {'on' if https else 'off'} is sent", "PUT", "/api/webui", since)
            self.check("after a question", body == {"port": 8088, "bind": "0.0.0.0", "https": https}
                       and (self.dialog_since(asked) or [""])[0].startswith(question), self.dialog_since(asked))
            self.wait("the page says where the panel answers now",
                      f"{visible('#web-moved')} && document.getElementById('web-moved-link').href === "
                      f"'{scheme}://127.0.0.1:8088/' && {text_of('#web-moved-text')}.includes({json.dumps(text)})")
            self.check("and does not load the state from the old address", not self.sent("GET", "/api/state", since))

    # ------------------------------------------------------------------ tools
    def tools_tab(self) -> None:
        self.tab("tools")
        for action, text in (("config-show", "mixed-port: 7890"), ("links-export", "hysteria2://secret@tw.example.net"),
                             ("log-show", "Config checked with mihomo -t and applied")):
            self.click(f'[data-action="{action}"]')
            self.wait_text(f"{action} shows its text", "#tools-out", text)
        asked, since = len(self.page.dialogs), self.mark()
        self.click('[data-action="service"][data-op="restart"]')
        restart = self.wait_sent("restarting is sent", "POST", "/api/service", since)
        self.check("restarting mihomo does not ask",
                   restart == {"action": "restart"} and self.dialog_since(asked) == [])
        self.toast("restarting reports", "已重启 mihomo")
        self.wait_sent("the status is fetched again after it", "GET", "/api/status", since, 4)
        since = self.mark()
        self.click('[data-action="service"][data-op="stop"]')
        stop = self.wait_sent("stopping is sent", "POST", "/api/service", since)
        self.check("stopping it asks first", stop == {"action": "stop"}
                   and self.dialog_since(asked) == ["确定停止 mihomo 服务？"])
        self.wait("the status bar shows mihomo stopped", f"{text_of('#st-mihomo')} === 'mihomo: inactive' && "
                  "document.getElementById('st-mihomo').classList.contains('bad')", 5)
        self.click('[data-action="nodes-test"]')
        self.toast("a latency test needs mihomo", "测速需要 mihomo 正在运行")
        self.tab("traffic")
        self.wait_text("the traffic tab says mihomo is not running", "#traffic-hint", "mihomo 未运行或 clash API 不可用。")
        self.tab("tools")
        self.click('[data-action="service"][data-op="restart"]')
        self.wait("mihomo runs again", f"{text_of('#st-mihomo')} === 'mihomo: 运行中'", 5)
        self.inspection()

        since = self.mark()
        self.click("#btn-selftest")
        self.check("the self-test asks for the exit IP probe",
                   self.wait_sent("the self-test is started", "POST", "/api/selftest", since) == {"probe_ip": True})
        self.wait("its results are shown", f"{count_of('#selftest-out .st-row')} === 6")
        results = self.js(each("#selftest-out .st-row", "[e.className, e.querySelector('use').getAttribute('href'), "
                               "e.querySelector('svg').getAttribute('aria-label'), "
                               "e.querySelector('.st-label').textContent]"))
        self.check("each check with an icon for its result", results == [
            ["st-row ok", "#i-check", "通过", "Root privileges"], ["st-row ok", "#i-check", "通过", "mihomo is installed"],
            ["st-row warn", "#i-alert", "警告", "Config passes mihomo's check"],
            ["st-row fail", "#i-cross", "失败", "Controller answers"], ["st-row skip", "#i-dash", "跳过", "Geodata"],
            ["st-row ok", "#i-check", "通过", "Kill switch"]], results)
        self.check("and the counts", self.js(text_of("#selftest-out .st-summary")) == "通过 3 · 警告 1 · 失败 1 · 跳过 1")
        self.toast("a self-test with a failure says so", "自检发现问题")

        asked, since = len(self.page.dialogs), self.mark()
        self.click('[data-action="defaults-restore"]')
        self.wait_sent("restoring the defaults asks, then sends", "POST", "/api/restore-defaults", since)
        self.check("the question says what is kept",
                   (self.dialog_since(asked) or [""])[0].startswith("把“设置”恢复为出厂默认？"))
        self.toast("the toast shows the server's message", "Default settings restored")
        self.wait("the rules tab shows the default presets and fallback", f"{count_of('#preset-list input:checked')} "
                  "=== 0 && document.getElementById('final-policy').value === 'PROXY'")
        self.tick("#set-killswitch", True)           # the tabs below are shown with the kill switch on
        self.click('[data-action="settings-save"]')
        self.toast("the kill switch is on again", "设置已保存")
        self.click('[data-action="status-refresh"]')

        since = self.mark()
        self.click('[data-action="backup-download"]')
        self.wait_sent("downloading a backup fetches it", "GET", "/api/backup", since)
        self.toast("and says so", "已下载备份")
        path, deadline = os.path.join(self.downloads, "exitwarden-backup.json"), time.time() + 10
        while not os.path.exists(path) and time.time() < deadline:
            time.sleep(0.1)
        try:
            with open(path, encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError) as e:
            saved = str(e)
        self.check("the file holds the state itself", isinstance(saved, dict) and saved.get("version") == 1
                   and [n["id"] for n in saved.get("nodes", [])] == [n["id"] for n in self.backend.data["nodes"]],
                   str(saved)[:200])

        bad = os.path.join(self.work, "not-a-backup.json")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("this is not JSON")
        since = self.mark()
        self.choose_file(bad)
        self.toast("a file that is not JSON is refused", "备份文件不是合法 JSON")
        self.not_sent("and not sent", "POST", "/api/restore", since, 0.2)
        asked = len(self.page.dialogs)
        self.choose_file(path)
        body = self.wait_sent("restoring sends the file's state", "POST", "/api/restore", since)
        self.check("as it is in the file, after a question",
                   body == {"state": saved} and self.dialog_since(asked) == ["确认用该备份覆盖当前状态？"])
        self.toast("restoring says to apply the config", "已恢复，记得“应用配置并重启”")
        self.wait("the file field is emptied for the next file", "document.getElementById('restore-file').value === ''")
        self.page.accept = False
        since = self.mark()
        self.choose_file(path)
        self.page.accept = True
        self.not_sent("Cancel restores nothing", "POST", "/api/restore", since)

    def leak_block(self) -> None:
        since = self.mark()
        self.tab("tools")
        self.wait_sent("opening the tools tab fetches the gate's history", "GET", "/api/killswitch/history", since)
        self.wait("the history lists the changes, newest first", f"{count_of('#ks-history .st-row')} === 2")
        rows = self.js(each("#ks-history .st-row", "[e.className, e.querySelector('.st-detail').textContent]"))
        self.check("each with its states and its reason", rows == [
            ["st-row ok", "已断网 → 放行：Exit node Tokyo-01 answers"],
            ["st-row fail", "未知 → 已断网：Exit node Tokyo-01 does not answer (2 failed checks in a row)"]], rows)
        self.check("the pause and the last exit IP are shown", self.js(text_of("#ks-pause-state")) == "未暂停"
                   and "203.0.113.45" in (self.js(text_of("#ks-exit-ip")) or ""))
        since = self.mark()
        self.click("#btn-leaktest")
        self.wait_sent("the leak self-test is started", "POST", "/api/selftest/leak", since)
        self.wait("its results are shown", f"{count_of('#leak-out .st-row')} === 5")
        results = self.js(each("#leak-out .st-row", "e.className"))
        self.check("each check with its result",
                   results == ["st-row ok"] * 3 + ["st-row fail", "st-row warn"], results)
        self.check("and the counts", self.js(text_of("#leak-out .st-summary")) == "通过 3 · 警告 1 · 失败 1 · 跳过 0")
        self.toast("a leak self-test that finds a leak says so", "发现可能的泄漏")

        since = self.mark()
        self.fill("#ks-pause-minutes", "0")
        self.click('[data-action="ks-pause"]')
        self.toast("a pause outside 1 to 1440 minutes is refused", "暂停时长为 1 到 1440 分钟")
        self.not_sent("and not sent", "POST", "/api/killswitch/pause", since, 0.2)
        self.fill("#ks-pause-minutes", "15")
        asked = len(self.page.dialogs)
        self.page.accept = False
        self.click('[data-action="ks-pause"]')
        self.page.accept = True
        self.not_sent("pausing asks first, and Cancel keeps the kill switch on", "POST", "/api/killswitch/pause",
                      since)
        self.click('[data-action="ks-pause"]')
        body = self.wait_sent("OK pauses it", "POST", "/api/killswitch/pause", since)
        self.check("for the minutes typed, after a question that says what a pause lets through",
                   body == {"minutes": 15} and len(self.dialog_since(asked)) == 2
                   and "直接用本机 IP 出网" in self.dialog_since(asked)[-1], self.dialog_since(asked))
        self.toast("the toast says so", "已暂停 15 分钟")
        self.wait("the status bar shows the pause", f"{text_of('#st-guard')} === '断网保护: 已暂停' && "
                  "document.getElementById('st-guard').classList.contains('warn')")
        self.wait_text("the block shows until when", "#ks-pause-state", "已暂停，至")
        self.wait("the history shows the pause", f"{count_of('#ks-history .st-row.warn')} === 1")
        since = self.mark()
        self.click('[data-action="ks-resume"]')
        self.wait_sent("resuming is sent", "POST", "/api/killswitch/resume", since)
        self.toast("and says so", "断网保护已恢复")
        self.wait("the status bar shows the open gate again", f"{text_of('#st-guard')} === '断网保护: 放行'")
        self.expect_error(400, "/api/killswitch/resume")
        self.click('[data-action="ks-resume"]')
        self.toast("resuming without a pause shows the server's reason", "失败：The kill switch is not paused")
        since = self.mark()
        self.click('[data-action="ks-history"]')
        self.wait_sent("the history can be fetched again", "GET", "/api/killswitch/history", since)
        self.wait("with every change", f"{count_of('#ks-history .st-row')} === 4")
    def inspection(self) -> None:
        """The config diff, the rule tester and a new controller secret, on the tools tab."""
        since = self.mark()
        self.click('[data-action="config-diff"]')
        self.wait_sent("the config diff is fetched", "GET", "/api/config/diff", since)
        self.wait("its lines are shown by what they say", f"{count_of('#diff-out .diff-add')} === 2 && "
                  f"{count_of('#diff-out .diff-del')} === 1 && {count_of('#diff-out .diff-hunk')} === 1 && "
                  f"{count_of('#diff-out .diff-head')} === 2")
        self.check("with the notes", self.js(text_of("#diff-notes")) ==
                   "mihomo is not installed, so the config is not checked")
        self.click('[data-action="rule-test"]')
        self.toast("the rule tester needs a value", "请填写域名或 IP")
        self.not_sent("and sends nothing without one", "POST", "/api/rule-test", since, 0.2)
        self.fill("#rt-value", " Baidu.CN ")
        self.fill("#rt-port", "53")
        self.tick("#rt-udp", True)
        self.click('[data-action="rule-test"]')
        body = self.wait_sent("the rule tester is asked", "POST", "/api/rule-test", since)
        self.check("with the value, the port and UDP", body == {"value": "Baidu.CN", "port": 53, "udp": True}, body)
        self.wait("each step is shown", f"{count_of('#rt-out .st-row')} === 3")
        rows = self.js(each("#rt-out .st-row", "[e.className, e.querySelector('use').getAttribute('href'), "
                            "e.querySelector('.st-label').textContent]"))
        self.check("with an icon for its result", rows == [
            ["st-row skip", "#i-dash", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"],
            ["st-row warn", "#i-alert", "GEOIP,CN,DIRECT"], ["st-row ok", "#i-check", "DOMAIN-SUFFIX,cn,DIRECT"]], rows)
        self.check("and the summary", self.js(text_of("#rt-out .st-summary")) ==
                   "最先命中 DOMAIN-SUFFIX,cn,DIRECT，策略 DIRECT；前面有未评估的规则，它可能先命中")
        asked = len(self.page.dialogs)
        self.page.accept = False
        self.click('[data-action="secret-rotate"]')
        self.page.accept = True
        self.not_sent("a new controller secret is asked for first, and Cancel keeps the old one",
                      "POST", "/api/rotate-secret", since)
        self.click('[data-action="secret-rotate"]')
        self.wait_sent("OK makes a new one", "POST", "/api/rotate-secret", since)
        self.check("the question says that mihomo restarts",
                   (self.dialog_since(asked) or [""])[0].startswith("更换 mihomo 控制器密钥？"), self.dialog_since(asked))
        self.toast("the toast shows the server's message", "A new controller secret is stored")

    def choose_file(self, path: str) -> None:
        """Puts `path` into the restore file input, as choosing it in the file dialog does."""
        found = self.page.call("Runtime.evaluate", {"expression": "document.getElementById('restore-file')"})
        self.page.call("DOM.setFileInputFiles", {"files": [path], "objectId": found["result"]["objectId"]})
        self.actions.add("restore-file")

    def header(self) -> None:
        since = self.mark()
        self.js("(() => { const b = document.querySelector('[data-action=\"apply\"]'); b.click(); b.click(); "
                "return true; })()")
        self.actions.add("apply")
        self.toast("applying shows the server's message", "Config checked with mihomo -t and applied; mihomo restarted")
        self.check("a second click while applying is ignored", len(self.sent("POST", "/api/apply", since)) == 1)
        self.wait_sent("the status is fetched again after applying", "GET", "/api/status", since, 4)

    # ------------------------------------------------------------------ screenshots
    def shoot(self) -> None:
        os.makedirs(self.shots, exist_ok=True)
        for width in (1280, 390):
            self.viewport(width)
            for name in TABS:
                self.tab(name)
                self.quiet()
                time.sleep(2.2 if name == "traffic" else 0.4)
                self.screenshot(f"{width}-{name}")
            self.tab("nodes")
            for opener, name in (('[data-action="node-edit"][data-id="n3"]', "edit-dialog"),
                                 ('[data-action="chain-open"]', "chain-dialog")):
                self.click(opener)
                self.quiet()
                time.sleep(0.4)
                self.capture(f"{width}-{name}")
                self.click('#modal [data-action="dialog-close"]')
        self.viewport(1280)
        print(f"screenshots saved in {self.shots}", flush=True)

    def shoot_login(self) -> None:
        os.makedirs(self.shots, exist_ok=True)
        for width in (1280, 390):
            self.viewport(width)
            time.sleep(0.3)
            self.capture(f"{width}-login")
        self.viewport(1280)

    # ------------------------------------------------------------------ session and uninstall
    def session(self) -> None:
        since = self.mark()
        self.click('[data-action="logout"]')
        self.wait_sent("logging out tells the server", "POST", "/api/logout", since)
        self.wait("and shows the login", f"{visible('#login form')} && !{visible('#app')}")
        self.check("the token is forgotten", self.js("localStorage.getItem('exitwarden_token')") is None)
        self.submit_login(stub_server.PASSWORD)
        self.wait("logging in again opens the panel", f"{visible('#app')} && !{visible('#login')}")
        with self.backend.lock:
            self.backend.tokens.clear()            # as when the server restarts
        self.expect_error(401, "/api/status")
        self.click('[data-action="status-refresh"]')
        self.wait("a token the server has forgotten shows the login",
                  f"{visible('#login form')} && !{visible('#app')}")
        self.check("and is forgotten", self.js("localStorage.getItem('exitwarden_token')") is None)
        self.submit_login(stub_server.PASSWORD)
        self.wait("after logging in again", visible("#app"))
        self.tab("settings")
        asked, since = len(self.page.dialogs), self.mark()
        self.expect_error(401, "/api/state")
        self.click('[data-action="sessions-end"]')
        self.wait_sent("ending every session asks, then sends", "POST", "/api/sessions/end", since)
        self.check("the question says that the caller logs in again",
                   self.dialog_since(asked) == ["结束所有已登录的会话（包括当前会话）？之后需要重新登录。"],
                   self.dialog_since(asked))
        self.wait("with every session ended, the login is shown", f"{visible('#login form')} && !{visible('#app')}")
        self.submit_login(stub_server.PASSWORD)
        self.wait("and logging in again opens the panel", visible("#app"))
        self.js("location.reload(), true")
        time.sleep(0.5)
        self.wait("a reload with a token opens the panel without the login",
                  f"{visible('#app')} && !{visible('#login')} && {count_of('#node-list .node')} > 3", 15)

    def uninstall(self) -> None:
        self.tab("tools")
        self.page.accept = False
        since = self.mark()
        self.click('[data-action="uninstall"]')
        self.page.accept = True
        self.not_sent("uninstalling asks first, and Cancel keeps everything", "POST", "/api/uninstall", since)
        self.tick("#uninstall-purge", True)
        asked = len(self.page.dialogs)
        self.click('[data-action="uninstall"]')
        body = self.wait_sent("with purge it asks twice, then sends", "POST", "/api/uninstall", since)
        questions = self.dialog_since(asked)
        self.check("the questions", len(questions) == 2 and questions[0].startswith("【高危】")
                   and questions[1].startswith("再次确认"), questions)
        self.check("the request confirms and asks for the purge", body == {"confirm": True, "purge": True}, body)
        self.wait("a closing notice takes the panel's place", "!!document.querySelector('#app .farewell') && "
                  "!document.getElementById('st-mihomo') && "
                  "document.querySelector('#app .farewell').textContent.includes('purge')")
        time.sleep(2)

    # ------------------------------------------------------------------ what was left out, what went wrong
    def coverage(self) -> None:
        sources = [os.path.join(REPO, "web", "index.html")] + glob.glob(os.path.join(REPO, "web", "js", "*.js"))
        names = set()
        for source in sources:
            with open(source, encoding="utf-8") as f:
                names |= set(re.findall(r'data-action="([a-z-]+)"', f.read()))
        names.add("restore-file")                    # the file field, which has a change listener instead
        self.check("every button of the page was used", not names - self.actions, sorted(names - self.actions))
        self.check("every tab was opened", self.tabs == set(TABS), sorted(set(TABS) - self.tabs))

    def problems(self) -> None:
        self.page.evaluate("0")
        time.sleep(0.5)
        self.page.evaluate("0")
        self.check("no script error, console error or policy violation", self.page.exceptions == [],
                   self.page.exceptions)
        # The browser logs every answer with an error status as a failed request.
        files, answers = [], []
        for entry in self.page.network:
            found = re.search(r"status of (\d+) .*?(https?://\S+)", entry)
            path = urllib.parse.urlsplit(found.group(2)).path if found else ""
            if path.startswith("/api/"):
                answers.append((int(found.group(1)), path))
            else:
                files.append(entry)
        self.check("every file of the page loads", files == [], files)
        self.check("the only API errors are those the checks ask for", sorted(answers) == sorted(self.provoked),
                   f"seen {sorted(answers)}, asked for {sorted(self.provoked)}")
        self.check("every API request had the header and an endpoint", self.backend.refused == [],
                   self.backend.refused)

    def everything(self) -> None:
        sections = [self.open_page, self.content_security_policy, self.login, self.status_bar, self.node_list,
                    self.node_order_changes, self.node_dialogs, self.subscriptions, self.node_delete, self.rules_tab,
                    self.traffic_tab, self.settings_tab, self.tools_tab, self.leak_block, self.header, self.session,
                    self.uninstall,
                    self.coverage, self.problems]
        if self.shots:
            sections.insert(sections.index(self.login), self.shoot_login)
            sections.insert(sections.index(self.session), self.shoot)
        for section in sections:
            try:
                section()
            except (AttributeError, IndexError, KeyError, TypeError) as e:
                # A value the page did not give where a check expected one; the next section goes on.
                self.check(f"{section.__name__} runs to its end", False, f"{type(e).__name__}: {e}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the panel's front end in a headless Chromium.")
    parser.add_argument("--shots", metavar="DIR", help="save screenshots at 1280 and 390 px wide into DIR")
    options = parser.parse_args()
    work = tempfile.mkdtemp(prefix="panel-browser-")
    server = stub_server.StubServer()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    process = None
    try:
        process, port = start_browser(work)
        if process is None:
            print(f"not run: {port}", flush=True)
            return 2
        run = Run(Page(port), server, work, os.path.abspath(options.shots) if options.shots else None)
        try:
            run.everything()
        except (OSError, ValueError) as e:
            run.check("the browser could be driven to the end", False, f"{type(e).__name__}: {e}")
        print(f"\n{run.checks} checks, {len(run.failures)} failed; {len(server.backend.requests)} API requests, "
              f"{len(run.page.dialogs)} dialogs answered", flush=True)
        return 1 if run.failures else 0
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        server.shutdown()
        server.server_close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
