"""Scenarios of the panel in a real browser."""

from __future__ import annotations

import json
import os

import lab as L
from common import deployed, settle
from scenarios import scenario


@scenario(order=230)
def panel_in_browser(ctx):
    """The panel works in a real browser: login, every tab, presets, the self-test, no script errors."""
    lab = deployed(ctx)
    settle(lab, kill_switch=True)
    shown = "!document.getElementById('{}').classList.contains('hidden')"
    steps = [
        {"name": "login shown", "wait": shown.format("login")},
        {"name": "log in", "do": "(() => { document.getElementById('login-pw').value = %s; "
                                 "document.querySelector('#login form').requestSubmit(); return true; })()"
                                 % json.dumps(L.PANEL_PASSWORD)},
        {"name": "app shown", "wait": shown.format("app")},
        {"name": "node listed", "wait": "document.getElementById('node-list').textContent.includes('node-a')"},
        {"name": "kill switch pill shown", "wait": shown.format("st-guard"), "timeout": 20},
        {"name": "kill switch pill", "do": "document.getElementById('st-guard').textContent"},
        {"name": "mihomo pill", "do": "document.getElementById('st-mihomo').textContent"},
    ]
    tab = "document.querySelector('.tab[data-tab=\"{}\"]').click()"
    for name in ("rules", "traffic", "settings", "tools", "nodes"):
        steps += [{"name": f"open {name}", "do": f"({tab.format(name)}, true)"},
                  {"name": f"{name} shown", "wait": shown.format("tab-" + name)}]
    steps += [
        {"name": "presets", "do": f"({tab.format('rules')}, document.getElementById('preset-list').textContent)"},
        {"name": "kill switch box", "do": f"({tab.format('settings')}, document.getElementById('set-killswitch').checked)"},
        {"name": "start self-test", "do": f"({tab.format('tools')}, document.getElementById('btn-selftest').click(), true)"},
        {"name": "self-test finished", "timeout": 90,
         "wait": "document.getElementById('selftest-out').textContent.includes('Kill switch')"},
        {"name": "self-test", "do": "document.getElementById('selftest-out').textContent"},
    ]
    plan = os.path.join(lab.client.dir, "browser-steps.json")
    with open(plan, "w", encoding="utf-8") as f:
        json.dump(steps, f)
    home = os.path.join(lab.client.dir, "home")
    os.makedirs(home, exist_ok=True)
    done = lab.client.python("browser.py", L.PANEL + "/", plan, timeout=300,
                             env={"HOME": home, "XDG_RUNTIME_DIR": home, "TMPDIR": lab.client.dir})
    try:
        result = json.loads(done.stdout)
    except ValueError:
        result = {"ok": False, "error": (done.stdout + done.stderr)[-600:]}
    if result.get("error") == "no browser":
        ctx.note("skipped: no Chromium or Chrome is installed")
        return
    if not ctx.check("the browser loads the panel and runs the steps", result.get("ok") is True, result):
        return
    seen = result["values"]
    ctx.check("the login form appears, and the password opens the panel", seen.get("login shown") and seen.get("app shown"), seen)
    ctx.check("the node list shows the node", seen.get("node listed"), seen)
    ctx.check("the status bar shows mihomo and the open kill switch gate, in Chinese",
              "mihomo" in str(seen.get("mihomo pill")) and "断网保护" in str(seen.get("kill switch pill"))
              and "放行" in str(seen.get("kill switch pill")), seen)
    ctx.check("every tab opens", all(seen.get(f"{tab} shown") for tab in ("rules", "traffic", "settings", "tools", "nodes")),
              seen)
    ctx.check("the presets carry the panel's own Chinese labels", "广告拦截" in str(seen.get("presets")), seen.get("presets"))
    ctx.check("the settings show the kill switch as on", seen.get("kill switch box") is True, seen)
    ctx.check("the self-test runs from the panel and shows the backend's results",
              seen.get("self-test finished") and "Kill switch" in str(seen.get("self-test")), seen.get("self-test"))
    ctx.check("no script error and no console error on the way", result.get("exceptions") == [], result.get("exceptions"))
    ctx.note(f"{result.get('browser')}; requests the browser logged as failed: {len(result.get('network', []))}")
    settle(lab, kill_switch=False)
