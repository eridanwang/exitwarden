"""Interactive command-line wizard: answering its prompts carries out the first deployment step
by step.

It checks the environment (root, a pi-hy2 installation) and then goes through: nodes (a
subscription, pasted share links), default bandwidth, routing rules with the fallback policy
and gateway mode, panel port and password, deployment (TUN device, mihomo, the config generated
and validated, services installed and started), check of the exit IP. On a host that is
already deployed, a management menu comes first.
"""

from __future__ import annotations

import os
import secrets
import sys
import urllib.parse

from . import (apply, backup, controller, deploy, health, host, mihomo, net, panelcert, parser, paths,
               subscription)
from .log import setup_logging
from .store import Store, hash_password, state_lock

C_TITLE = "\033[1;36m"
C_OK = "\033[32m"
C_WARN = "\033[33m"
C_ERR = "\033[31m"
C_DIM = "\033[2m"
C_END = "\033[0m"


def _p(msg=""):
    print(msg)


def title(msg):
    _p(f"\n{C_TITLE}== {msg} =={C_END}")


def ask(prompt: str, default: str = "") -> str:
    # EOFError is not caught here: run_wizard ends the wizard cleanly on it. Swallowed, it would
    # make a prompt that repeats until the answer is valid loop forever on a closed stdin.
    hint = f" [{default}]" if default else ""
    val = input(f"{prompt}{hint}: ").strip()
    return val or default


def ask_yn(prompt: str, default: bool = True) -> bool:
    d = "Y/n" if default else "y/N"
    val = ask(f"{prompt} ({d})").lower()
    if not val:
        return default
    return val in ("y", "yes", "1")


def _ask_mirror(default: str = "") -> str:
    """Ask for the optional download mirror for mihomo. Enter keeps `default` (direct when there
    is none); ``-``, ``none`` or ``skip`` forces direct. Returns the mirror as an https:// URL, or
    "" for direct.

    An answer without a scheme gets ``https://`` in front. http is refused, and so is a host
    that does not resolve or resolves to a private or local address; mihomo.install applies the same
    check against requests into the local network once more when the download starts. A refused
    answer is asked for again, but the prompt cannot get stuck: when the refused answer was the
    default itself (a stored mirror whose domain does not resolve, say), the default is dropped,
    so that the next Enter means direct.
    """
    if default:
        _p(f"{C_DIM}  Stored mirror: {default} (Enter keeps it and checks it again, - switches to "
           f"direct, or type another https mirror){C_END}")
    while True:
        val = ask("Download mirror (- or empty: direct from GitHub)", default).strip()
        if val in ("", "-", "none", "skip"):
            return ""
        url = val if "://" in val else "https://" + val
        if not url.lower().startswith("https://"):
            _p(f"{C_WARN}  A mirror must start with https://. Enter - for direct, or type it "
               f"again.{C_END}")
            default = "" if val == default else default   # a refused default is dropped
            continue
        try:
            net.resolve_public(urllib.parse.urlparse(url).hostname or "")
        except Exception:
            _p(f"{C_WARN}  The mirror host does not resolve, or it points to a private or local "
               f"address. Enter - for direct, or use a mirror on the public internet.{C_END}")
            default = "" if val == default else default   # as above: Enter cannot loop on it
            continue
        return url


def _ask_mbps(prompt: str, current: str) -> str:
    """Ask for a bandwidth. A bare number means Mbps; Enter keeps `current`."""
    val = ask(prompt, current)
    return f"{val} Mbps" if val.replace(".", "", 1).isdigit() else val


def _offer_pihy2_import(store):
    """On a host that has a pi-hy2 state file and no exitwarden nodes or subscriptions yet, offer
    to take that state over. Returns (the store to go on with, whether a state was imported)."""
    if (store.data["nodes"] or store.data.get("subscriptions")
            or not os.path.exists(paths.PIHY2_STATE)):
        return store, False
    _p(f"Found the state of a pi-hy2 installation: {paths.PIHY2_STATE}")
    if not ask_yn("Import its nodes, subscriptions, rules and settings?", True):
        return store, False
    ok, msg = backup.import_pihy2()
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")
    if not ok:
        return store, False
    _p(f"{C_DIM}  The steps below show the imported values; Enter keeps each of them.{C_END}")
    return Store(), True


def read_links() -> str:
    _p("Paste one or more share links, one per line (hysteria2, vless, vmess, trojan, ss, tuic),")
    _p("or the base64 content of a subscription. Finish with Enter on an empty line:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "" and lines:
            break
        if line.strip():
            lines.append(line)
    return "\n".join(lines)


def show_nodes(nodes: list[dict]):
    for i, n in enumerate(nodes, 1):
        extra = []
        if n.get("obfs"):
            extra.append(f"obfs={n['obfs']}")
        if n.get("ports"):
            extra.append(f"port-hopping={n['ports']}")
        if n.get("skip_cert_verify"):
            extra.append("skip-cert-verify")
        tail = ("  " + C_DIM + " ".join(extra) + C_END) if extra else ""
        _p(f"  {i}. {C_OK}{n['name']}{C_END}  {n['server']}:{n['port']}{tail}")


def _ask_choice(prompt: str, n: int) -> int:
    """Read a menu choice in 0..n. An answer that is empty, not a number or out of range is asked
    for again, so that a typing slip never starts another action."""
    while True:
        v = ask(prompt).strip()
        if v.isdigit() and 0 <= int(v) <= n:
            return int(v)
        _p(f"{C_WARN}  Enter a number from 0 to {n}{C_END}")


_ST_SYM = {"ok": (C_OK, "ok  "), "warn": (C_WARN, "warn"),
           "fail": (C_ERR, "FAIL"), "skip": (C_DIM, "skip")}


def _print_selftest(store):
    """Run the self-test (health.self_test, like `exitwarden selftest`) and print it in colour."""
    res = health.self_test(store)
    _p("")
    for c in res["checks"]:
        col, s = _ST_SYM.get(c["status"], (C_DIM, "?"))
        line = f"  {col}{s}{C_END} {c['label']}"
        if c["detail"]:
            line += f": {c['detail']}"
        _p(line)
    s = res["summary"]
    _p(f"  Summary: {C_OK}{s['ok']} passed{C_END}, {C_WARN}{s['warn']} with warnings{C_END}, "
       f"{C_ERR}{s['fail']} failed{C_END}, {s['skip']} skipped")


def _print_status(store):
    st = host.service_status("mihomo")
    web = host.service_status("exitwarden-web")
    _p(f"\n  mihomo        : {st['active']} / start at boot: {st['enabled']}")
    _p(f"  exitwarden-web: {web['active']} / start at boot: {web['enabled']}")
    current = "AUTO" if store.auto_first() else (store.active_node() or {}).get("name", "none")
    _p(f"  nodes         : {len(store.data['nodes'])}  selected exit: {current}")
    w = store.data["webui"]
    tail = "(password set)" if w.get("password") else "(no password: reachable from this host only)"
    address, fingerprint = panelcert.panel_address(w)
    _p(f"  panel         : {address}  {tail}")
    if fingerprint:
        _p(f"  certificate   : SHA-256 {fingerprint}")
    if st["active"] == "active":
        _p(f"  {C_DIM}Probing the exit IP{C_END}")
        _p(f"  exit IP       : {C_OK}{health.current_ip(timeout=5, retries=2)}{C_END}")


def _do_restore_defaults(store):
    if not ask_yn("Restore defaults for the settings (bandwidth, DNS, TUN, presets and so on)? "
                  "Nodes, subscriptions, rules and the panel password are not touched", False):
        return
    with state_lock():
        store.restore_default_settings()
        store.save()
    _p(f"  {C_OK}Settings restored to their defaults{C_END}")
    if os.path.exists(paths.MIHOMO_BIN) and ask_yn(
            "Apply the config and restart mihomo, so that the defaults take effect?", True):
        ok, msg = apply.apply_config(store)
        _p("  " + msg)


def _do_uninstall() -> bool:
    """Uninstall after asking. Returns True when exitwarden was uninstalled, False when the user
    cancelled."""
    _p(f"{C_WARN}  Uninstalling stops and removes the mihomo and panel services, their start at "
       f"boot and the persistent IP forwarding of gateway mode{C_END}")
    purge = ask_yn("Also delete the mihomo binary, the config and the state in /etc/exitwarden "
                   "(--purge, cannot be undone)?", False)
    prompt = ("Uninstall and delete all nodes, subscriptions and settings? This cannot be undone"
              if purge else
              "Uninstall? The state in /etc/exitwarden is kept, and installing again picks it up")
    if not ask_yn(prompt, False):
        _p("  The uninstall was cancelled")
        return False
    deploy.uninstall(purge=purge, log=lambda m: _p("  " + m))
    _p(f"  {C_OK}The uninstall is complete{C_END}")
    return True


def _manage_existing(store) -> bool:
    """The management menu of a host that is already deployed. Returns True to go on with the
    deployment wizard (add nodes, change settings); False when the user quit or exitwarden was
    uninstalled, in which case the caller ends."""
    while True:
        title("exitwarden is already deployed: choose what to do")
        _p(f"  Nodes: {len(store.data['nodes'])}, panel port: {store.data['webui']['port']}")
        _p("  1) Go on with the deployment wizard (add nodes; change bandwidth, routing, gateway "
           "mode, panel and other settings)")
        _p("  2) Run the self-test (installation, services, config and exit)")
        _p("  3) Show the status and the panel address")
        _p("  4) Restore defaults (nodes, subscriptions, rules and the panel password stay)")
        _p(f"  5) {C_ERR}Uninstall exitwarden{C_END}")
        _p("  0) Quit (nothing is changed)")
        choice = _ask_choice("Choose a number", 5)
        if choice == 1:
            return True
        if choice == 0:
            _p("Left the wizard; nothing was changed")
            return False
        if choice == 2:
            _print_selftest(store)
        elif choice == 3:
            _print_status(store)
        elif choice == 4:
            _do_restore_defaults(store)
        elif choice == 5:
            if _do_uninstall():
                return False          # uninstalled: end; cancelled: back to the menu


def _ask_panel_password(store) -> str:
    """Ask for the panel's access password and store its hash in `store`. A typed password must
    have at least PASSWORD_MIN_LENGTH characters, or it is asked for again; Enter keeps the
    current one, or generates one when there is none. Returns the generated password, which the
    summary shows once more, or "" (a password the user typed is not shown)."""
    import getpass
    from .api_settings import PASSWORD_MIN_LENGTH
    existing_pw = store.data["webui"].get("password", "")
    if existing_pw:        # deploying again: Enter keeps the password, never changed unasked
        _p(f"{C_DIM}An access password is already set. Enter keeps it; typing another one "
           f"replaces it.{C_END}")
    prompt = ("Access password (Enter keeps the current one): " if existing_pw
              else "Set an access password (Enter generates one): ")
    pw = ""
    while True:
        try:
            pw = getpass.getpass(prompt).strip()
        except Exception:
            # getpass failed (some pipes, no tty): input() is not used instead, because it would
            # show the password while it is typed.
            _p(f"{C_WARN}  The input cannot be hidden here, so "
               f"{'the current password is kept' if existing_pw else 'a random password is generated'} "
               f"instead of showing a password on the screen{C_END}")
            pw = ""
        if not pw or len(pw) >= PASSWORD_MIN_LENGTH:
            break
        _p(f"{C_WARN}  The password must have at least {PASSWORD_MIN_LENGTH} characters. Type a longer "
           f"one, or press Enter to {'keep the current one' if existing_pw else 'have one generated'}{C_END}")
    generated_pw = ""
    if pw:
        store.data["webui"]["password"] = hash_password(pw)
    elif existing_pw:
        store.data["webui"]["password"] = existing_pw         # stays as it is
        _p(f"  {C_DIM}The access password stays as it is{C_END}")
    else:
        generated_pw = secrets.token_urlsafe(12)              # 16 characters
        store.data["webui"]["password"] = hash_password(generated_pw)
        _p(f"  Generated a random password: {C_OK}{generated_pw}{C_END}")
    return generated_pw


def run_wizard():
    # In the wizard's process too, errors logged in any step reach the log file.
    setup_logging(os.environ.get("EXITWARDEN_LOG_LEVEL", "INFO"))
    try:
        _run_wizard()
    except (EOFError, KeyboardInterrupt):
        _p(f"\n{C_WARN}Cancelled (the input ended). Run `sudo exitwarden install` to start "
           f"again.{C_END}")
        sys.exit(130)


def _run_wizard():
    title("exitwarden deployment wizard")

    if not host.is_root():
        _p(f"{C_ERR}Run this as root: sudo python3 -m exitwarden install{C_END}")
        sys.exit(1)

    conflict = backup.pihy2_conflict()
    if conflict:
        _p(f"{C_ERR}{conflict}{C_END}")
        _p("Then run this wizard again: it offers to import the pi-hy2 state.")
        sys.exit(1)

    store, imported = _offer_pihy2_import(Store())
    # A deployment that exists (its mihomo service, or nodes in the state) gets the management
    # menu first: go on with the wizard, self-test, status, restore defaults, uninstall. A mihomo
    # binary alone is not one: placing it by hand is the documented way around a failed download.
    installed = os.path.exists(paths.MIHOMO_SERVICE) or bool(store.data["nodes"])
    # A state that was imported a moment ago is not a deployment to manage: go on to the steps.
    if installed and not imported and not _manage_existing(store):
        return

    # ---- 1. Nodes ----
    title("Step 1: add nodes")
    # 1a. Optional: a subscription, which is then refreshed on a timer
    if ask_yn("Do you have a subscription URL? It is refreshed automatically on a timer; answer no "
              "if you have none", False):
        url = ask("Subscription URL")
        if url:
            sub = store.add_subscription(ask("Name for this subscription", "My subscription"), url)
            _p(f"  {C_DIM}Fetching the subscription{C_END}")
            cnt, errs = subscription.refresh(store, sub["id"], log=lambda m: _p("  " + m))
            for e in errs[:3]:
                _p(f"  {C_WARN}{e}{C_END}")
            if cnt:
                _p(f"  {C_OK}The subscription was added with {cnt} node(s){C_END}")
            else:
                _p(f"  {C_WARN}The subscription gave no nodes; it can be refreshed later in the "
                   f"panel{C_END}")
    # 1b. Pasted share links; optional when there are nodes already
    want_manual = True
    if store.data["nodes"]:
        want_manual = ask_yn("Paste some share links as well?", False)
    while want_manual:
        text = read_links()
        nodes, errs = parser.parse_many(text)
        for e in errs:
            _p(f"  {C_WARN}{e}{C_END}")
        if nodes:
            _p(f"\nParsed {C_OK}{len(nodes)}{C_END} node(s):")
            show_nodes(nodes)
            if ask_yn("Add these nodes?", True):
                store.add_nodes(nodes)
                break
        else:
            _p(f"{C_ERR}No nodes were found in the input{C_END}")
        if not ask_yn("Paste again?", True):
            break
    if not store.data["nodes"]:
        _p("There are no nodes, so the wizard stops here")
        return

    # ---- 2. Default bandwidth ----
    title("Step 2: default bandwidth (affects the speed of Hysteria 2; enter values close to your "
          "real bandwidth)")
    _p(f"{C_DIM}Nodes whose link states no bandwidth use these defaults. Values that are too high "
       f"make the connection less stable.{C_END}")
    settings = store.data["settings"]
    settings["default_up"] = _ask_mbps("Up (Mbps)", settings.get("default_up") or "20 Mbps")
    settings["default_down"] = _ask_mbps("Down (Mbps)", settings.get("default_down") or "100 Mbps")

    # ---- 3. Routing ----
    title("Step 3: routing rules")
    _p("Default: .cn domains go direct, everything else goes through the proxy. "
       "Local networks are always direct, so SSH keeps working.")
    if ask_yn("Add rules of your own (direct or through the proxy)? The panel can change them "
              "later as well", False):
        _p(f"{C_DIM}Enter a domain or an IP range; wildcards are allowed, for example  *.cn  "
           f"github.com  1.2.3.0/24 . An empty line ends the list.{C_END}")
        while True:
            val = ask("Rule value (empty to finish)")
            if not val:
                break
            policy = "DIRECT" if ask_yn(
                f"Send '{val}' direct (yes) or through the proxy (no)?", True) else "PROXY"
            store.data["rules"].append({"value": val, "policy": policy, "type": "auto"})
            _p(f"  Added: {val} -> {policy}")
    if ask_yn("Fallback policy: send everything else through the proxy (yes) or direct (no)?",
              str(settings.get("final")).upper() != "DIRECT"):
        store.data["settings"]["final"] = "PROXY"
    else:
        store.data["settings"]["final"] = "DIRECT"

    _p(f"{C_DIM}Gateway mode lets the other devices on the local network use the proxy too, in "
       f"two ways:{C_END}")
    _p(f"{C_DIM}  1. Most reliable: set the HTTP/SOCKS proxy of the device to "
       f"<address of this host>:{settings.get('mixed_port', 7890)} (works at once){C_END}")
    _p(f"{C_DIM}  2. Advanced: make this host the gateway of the device, as a transparent proxy "
       f"(this relies on TUN forwarding; afterwards check the exit IP from that device){C_END}")
    settings["gateway_mode"] = ask_yn("Switch on gateway mode?", bool(settings.get("gateway_mode")))

    # ---- 4. Panel ----
    title("Step 4: management panel")
    port = ask("Panel port", str(store.data["webui"]["port"]))
    pnum = int(port) if port.isdigit() else 0
    if not 1 <= pnum <= 65535:               # exitwarden-web cannot start on port 0 or 99999
        if port:
            _p(f"{C_WARN}  Port {port} is not valid (valid: 1..65535); 8088 is used instead{C_END}")
        pnum = 8088
    store.data["webui"]["port"] = pnum
    # The panel can change the host's proxy as root, so it must have a password; without one it
    # listens on loopback only and cannot be reached from the local network.
    _p(f"{C_WARN}The panel runs as root and can change the proxy of this host, so it is opened to "
       f"the local network only when an access password is set{C_END}")
    generated_pw = _ask_panel_password(store)   # shown once more in the summary
    with state_lock():        # serialised with the writes of the subscription timer and the panel
        store.save()

    # ---- 5. Deployment ----
    title("Step 5: deployment")
    _p("Preparing the TUN device")
    if not mihomo.ensure_tun(log=lambda m: _p("  " + m)):
        _p(f"{C_WARN}  /dev/net/tun was not found, so proxying the whole host through TUN may "
           f"not work{C_END}")
        if not ask_yn("Continue anyway?", False):
            _p("Stopped. Make sure the kernel's tun module is available, then try again.")
            sys.exit(1)
    _p("Installing mihomo")
    # A usable binary is already in place (the usual case when deploying again): the mirror is
    # not asked for and nothing is downloaded, so a stored mirror that does not work cannot hold
    # up this step either.
    if os.path.exists(paths.MIHOMO_BIN) and mihomo.binary_ok(paths.MIHOMO_BIN):
        _p(f"  {C_OK}A usable mihomo is already installed; the download is skipped{C_END}")
    else:
        arch = host.detect_arch()
        # A mirror is safe only on the architectures with a built-in SHA-256 (arm64, amd64), and
        # mihomo.install refuses it on any other. It is therefore offered on those two only: on
        # a 32-bit Raspberry Pi, an install through a mirror would be certain to fail.
        mirror_ok = arch in mihomo.PINNED_SHA256
        mirror = store.data["settings"].get("github_mirror", "")
        if mirror_ok:
            _p(f"{C_DIM}  If GitHub is slow or blocked, a download mirror can be given (a public "
               f"https prefix such as https://ghproxy.com/).{C_END}")
            _p(f"{C_DIM}  An empty answer or - means direct. With a mirror the pinned version is "
               f"installed and its SHA-256 checked; addresses on the local network are not "
               f"accepted.{C_END}")
            mirror = _ask_mirror(mirror)
        else:
            if mirror:
                _p(f"{C_WARN}  No checksum is built in for the architecture {arch}, so the "
                   f"download mirror cannot be used; the download is direct from GitHub{C_END}")
            mirror = ""
            _p(f"{C_DIM}  Architecture {arch}: a mirror needs arm64 or amd64, so the download is "
               f"direct from GitHub. If it is slow or fails, put the binary at "
               f"/usr/local/bin/mihomo by hand and run the wizard again.{C_END}")
        store.data["settings"]["github_mirror"] = mirror

        # A failed install can be retried with another mirror or direct, without losing the
        # answers of the steps before.
        while True:
            try:
                mihomo.install(mirror=mirror, log=lambda m: _p("  " + m))
                break
            except Exception as e:
                _p(f"{C_ERR}  Installing mihomo failed: {e}{C_END}")
                if mirror_ok and ask_yn(
                        "Try again with another mirror or direct (yes), or give up (no)?", True):
                    mirror = _ask_mirror(mirror)
                    store.data["settings"]["github_mirror"] = mirror
                    continue
                _p("  You can also download the binary by hand, put it at /usr/local/bin/mihomo "
                   "and run the wizard again: python3 -m exitwarden install")
                sys.exit(1)
    with state_lock():                           # stores the chosen mirror, which the panel shows
        store.save()

    _p("Generating and validating the config")
    ok, msg = apply.apply_config(store, restart=False, log=lambda m: _p("  " + m))
    if not ok:
        _p(f"{C_ERR}{msg}{C_END}")
        sys.exit(1)
    _p(f"  {C_OK}The config passed validation{C_END}")

    _p("Installing the services and enabling them at boot")
    deploy.install_services_with_timer(
        hours=store.data.get("sub_interval_hours", 12), log=lambda m: _p("  " + m))
    host.enable_start("mihomo", log=lambda m: _p("  " + m))
    host.enable_start("exitwarden-web", log=lambda m: _p("  " + m))
    apply.config_loaded()
    controller.select_exit(store.data["settings"])  # a selection mihomo kept from an earlier deployment does not count
    # mihomo has been started by this point, with the config the first apply wrote. That apply
    # came before the start and left out what needs a running mihomo: IP forwarding for gateway
    # mode (LAN traffic forwarded to a proxy that is down would go out unproxied or nowhere) and
    # the kill switch's firewall rules, which accept mihomo's traffic by a mark it carries only
    # once it runs this config. Applying once more brings both in line.
    apply.apply_config(store, restart=False, log=lambda m: _p("  " + m))

    # ---- 6. Verification ----
    title("Step 6: verification")
    import time
    time.sleep(5)
    st = host.service_status("mihomo")
    ok_run = st["active"] == "active"
    color = C_OK if ok_run else C_ERR
    _p(f"  mihomo service: {color}{st['active']}{C_END} / start at boot: {st['enabled']}")
    if not ok_run:
        _p(f"{C_WARN}  mihomo is not running; see its log with: journalctl -u mihomo -n 30{C_END}")
        _p(host.journal("mihomo", 12))
    else:
        _p(f"  {C_DIM}Probing the exit IP (the connection has only just started, so this can take "
           f"several attempts){C_END}")
        ip = health.current_ip(retries=4)
        _p(f"  Exit IP: {C_OK}{ip}{C_END}")
        _p(f"  {C_DIM}If this address is in the region of your node, the whole host goes through "
           f"the proxy{C_END}")
    web_st = host.service_status("exitwarden-web")
    if web_st["active"] != "active":
        _p(f"{C_WARN}  The panel service is not running; see its log with: "
           f"journalctl -u exitwarden-web -n 30{C_END}")

    title("Done")
    address, fingerprint = panelcert.panel_address(store.data["webui"])
    _p(f"Management panel: {C_OK}{address}{C_END}")
    if fingerprint:
        _p(f"Its certificate's SHA-256 fingerprint, to compare with the browser's: {fingerprint}")
    if generated_pw:
        _p(f"Access password: {C_OK}{generated_pw}{C_END}")
    _p(f"{C_DIM}Common commands: python3 -m exitwarden status | apply | restart | uninstall{C_END}")
