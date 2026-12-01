"""Interactive command-line wizard: answering its prompts carries out the first deployment step
by step. `exitwarden install --from-backup FILE` deploys the state of a backup the same way,
without the questions.

It checks the environment (root; a pi-hy2 installation, which it offers to take over in place)
and then goes through: nodes (a subscription, pasted share links), default bandwidth, routing
rules with the fallback policy, gateway mode and the kill switch, panel port and password,
deployment (TUN device, mihomo, the config generated and validated, services installed, mihomo
started), check of the exit IP. On a host that is already deployed, a management menu comes
first, once the services run this version's code.
The answers are stored with a read-modify-write of the state under the state lock at each save
(see _Answers), so that what the panel or the subscription timer saved meanwhile stays.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse

from . import (__version__, apply, backup, deploy, health, host, installed, mihomo, net, panelcert,
               parser, paths, subscription)
from .log import setup_logging
from .store import Store, generate_password, hash_password, state_lock

C_TITLE = "\033[1;36m"
C_OK = "\033[32m"
C_WARN = "\033[33m"
C_ERR = "\033[31m"
C_DIM = "\033[2m"
C_END = "\033[0m"


def _p(msg=""):
    print(msg)


def _step_log(msg):
    """What a deployment step reports, indented under the step's line."""
    _p("  " + msg)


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


class _Answers:
    """The wizard's answers, as changes to the state. A change is made at once to the state the
    wizard shows and asks with (`store`), and once more at each save to the state as it is on disk
    by then: under the state lock the state is read, every change since the last save is made to
    it, and it is saved. What the panel or the subscription timer saved meanwhile therefore stays,
    and an answer that keeps a shown value is no change at all."""

    def __init__(self, store):
        self.store = store
        self.pending = []

    def change(self, fn) -> None:
        """Make the change `fn` (a function of a Store) at once, and again at the next save."""
        fn(self.store)
        self.pending.append(fn)

    def record(self, fn) -> None:
        """Note the change `fn`, already made to `store`, for the next save."""
        self.pending.append(fn)

    def save(self):
        with state_lock():
            fresh = Store()
            for fn in self.pending:
                fn(fresh)
            fresh.save()
        self.pending = []
        self.store = fresh
        return fresh


def _set_setting(name: str, value):
    return lambda st: st.data["settings"].__setitem__(name, value)


def _ask_mirror(default: str = "") -> str:
    """Ask for the optional download mirror for mihomo. Enter keeps `default` (direct when there
    is none); ``-``, ``none`` or ``skip`` forces direct. Returns the mirror as an https:// URL, or
    "" for direct.

    An answer without a scheme gets ``https://`` in front. http is refused, and so is a host
    that does not resolve or resolves to a private or local address; mihomo.download applies the
    same check against requests into the local network once more when the download starts. A
    refused answer is asked for again, but the prompt cannot get stuck: when the refused answer
    was the default itself (a stored mirror whose domain does not resolve, say), the default is
    dropped, so that the next Enter means direct.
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


def _offer_pihy2_import(store, ask_first: bool = True):
    """On a host that has a pi-hy2 state file and no exitwarden nodes or subscriptions yet, offer
    to take that state over; without `ask_first` (taking over pi-hy2 in place) import it at once.
    Returns (the store to go on with, whether a state was imported)."""
    if (store.data["nodes"] or store.data.get("subscriptions")
            or not os.path.exists(paths.PIHY2_STATE)):
        return store, False
    _p(f"Found the state of a pi-hy2 installation: {paths.PIHY2_STATE}")
    if ask_first and not ask_yn("Import its nodes, subscriptions, rules and settings?", True):
        return store, False
    ok, msg = backup.import_pihy2()
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")
    if not ok:
        return store, False
    _p(f"{C_DIM}  The steps below show the imported values; Enter keeps each of them.{C_END}")
    return Store(), True


def _offer_takeover(units: list) -> bool:
    """On a host where pi-hy2 is installed, explain the takeover in place and ask for it."""
    _p(f"{C_WARN}pi-hy2 is installed on this host ({', '.join(units)}). It manages the same "
       f"mihomo service, so only one of the two can be deployed.{C_END}")
    _p("exitwarden can take it over in place: it imports pi-hy2's state, stops and disables "
       "pi-hy2's panel and subscription timer, and replaces pi-hy2's mihomo unit with its own, "
       "keeping no copy of it. pi-hy2's mihomo keeps running until the deployment restarts it "
       "once with exitwarden's config; with the kill switch on, nothing leaves this host directly "
       "during that restart either. pi-hy2's files stay in place, and the wizard says how to "
       "remove them.")
    return ask_yn("Take over pi-hy2 in place?", True)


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


def _exit_ip(timeout: int = 8, retries: int = 3) -> tuple[str, bool]:
    """The exit IP in colour, and whether it was found; when the lookup fails, that it could not
    be looked up, with the reason."""
    ip = health.current_ip(timeout=timeout, retries=retries)
    if ip and not ip.startswith("("):
        return f"{C_OK}{ip}{C_END}", True
    reason = ip.strip("()")
    if reason.startswith("lookup failed: "):
        reason = reason[len("lookup failed: "):]
    return f"{C_WARN}could not be looked up ({reason or 'no answer'}){C_END}", False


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
        _p(f"  exit IP       : {_exit_ip(timeout=5, retries=2)[0]}")


def _do_restore_defaults():
    if not ask_yn("Restore defaults for the settings (bandwidth, DNS, TUN, presets and so on)? "
                  "Nodes, subscriptions, rules and the panel password are not touched", False):
        return
    with state_lock():
        store = Store()
        store.restore_default_settings()
        store.save()
    _p(f"  {C_OK}Settings restored to their defaults{C_END}")
    if os.path.exists(paths.MIHOMO_BIN) and ask_yn(
            "Apply the config, so that the defaults take effect?", True):
        ok, msg = apply.apply_config(store, log=_step_log)
        _p("  " + msg)


def _do_uninstall() -> bool:
    """Uninstall after asking. Returns True when exitwarden was uninstalled, False when the user
    cancelled."""
    _p(f"{C_WARN}  Uninstalling stops and removes the mihomo and panel services, their start at "
       f"boot and the persistent IP forwarding of gateway mode{C_END}")
    purge = ask_yn("Also delete the state in /etc/exitwarden, and the mihomo binary and config "
                   "that exitwarden installed (--purge, cannot be undone)?", False)
    prompt = ("Uninstall and delete all nodes, subscriptions and settings? This cannot be undone"
              if purge else
              "Uninstall? The state in /etc/exitwarden is kept, and installing again picks it up")
    if not ask_yn(prompt, False):
        _p("  The uninstall was cancelled")
        return False
    deploy.uninstall(purge=purge, log=_step_log)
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
           "mode, kill switch, panel and other settings)")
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
            _do_restore_defaults()
            store = Store()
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
        generated_pw = generate_password()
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

    from .store import STATE_FILE
    fresh = not os.path.exists(STATE_FILE)          # a first installation: there is no state yet
    take_over = False
    units = backup.pihy2_units()
    if units:
        take_over = _offer_takeover(units)
        if not take_over:
            _p(f"{C_ERR}{backup.pihy2_conflict()}{C_END}")
            _p("Then run this wizard again: it offers to import the pi-hy2 state.")
            sys.exit(1)

    store, imported = _offer_pihy2_import(Store(), ask_first=not take_over)
    fresh = fresh or imported
    # A deployment that exists (exitwarden's mihomo unit, or nodes in the state) gets the
    # management menu first: go on with the wizard, self-test, status, restore defaults,
    # uninstall. A mihomo binary alone is not one: placing it by hand is the documented way around
    # a failed download. Neither is a mihomo unit of the user's own, a state that was imported a
    # moment ago, nor a pi-hy2 that is being taken over.
    existing = deploy.deployed() or bool(store.data["nodes"])
    if existing and not imported and not take_over:
        if deploy.deployed() and installed.deployed_version() != __version__:
            _bring_up_to_date(store)
        if not _manage_existing(store):
            return
        store = Store()

    answers = _Answers(store)
    sub = _step_nodes(answers)
    _step_bandwidth(answers)
    _step_routing(answers, fresh)
    generated_pw = _step_panel(answers)
    store = _deploy(answers, take_over=take_over)
    _after_start(store, sub)
    _verify(store)
    _done(store, generated_pw)
    if take_over:
        _p(f"{C_DIM}{deploy.pihy2_leftovers_note()}{C_END}")


def _bring_up_to_date(store):
    """A newer exitwarden than the one deployed: its code goes into effect before the menu."""
    title("Putting this version into effect")
    ok, msg = deploy.upgrade(store, log=_step_log)
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")


def _add_subscription(st, name: str, url: str, nodes=None, usage=None, error: str = "") -> None:
    """Add the subscription with this URL to the state `st`, unless it has it already, with the
    nodes fetched from it, or the reason that none were."""
    sub = (next((s for s in st.data.get("subscriptions", []) if s["url"] == url), None)
           or st.add_subscription(name, url))
    if nodes:
        st.set_subscription_nodes(sub["id"], nodes, usage or {})
    elif error:
        st.mark_subscription_error(sub["id"], error, usage or {})


def _paste_links(answers) -> bool:
    """Ask for share links until some are added or the user stops. Returns whether nodes were
    added."""
    while True:
        text = read_links()
        nodes, errs = parser.parse_many(text)
        for e in errs:
            _p(f"  {C_WARN}{e}{C_END}")
        if nodes:
            _p(f"\nParsed {C_OK}{len(nodes)}{C_END} node(s):")
            show_nodes(nodes)
            if ask_yn("Add these nodes?", True):
                answers.change(lambda st, nodes=nodes: st.add_nodes([dict(n) for n in nodes]))
                return True
        else:
            _p(f"{C_ERR}No nodes were found in the input{C_END}")
        if not ask_yn("Paste again?", True):
            return False


def _step_nodes(answers):
    """Step 1: a subscription and share links. A subscription is fetched once mihomo is up, through
    the proxy, when there is another node to start with; when it is the only source, its first
    fetch goes out directly from this host, which the user is told and asked about. Returns the
    subscription to fetch once mihomo is up, as (name, URL), or None; ends the wizard when there
    is no node."""
    store = answers.store
    title("Step 1: add nodes")
    sub = None
    if ask_yn("Do you have a subscription URL? It is refreshed automatically on a timer; answer no "
              "if you have none", False):
        url = ask("Subscription URL")
        if url:
            sub = (ask("Name for this subscription", "My subscription"), url)
    if store.data["nodes"]:
        if ask_yn("Paste some share links as well?", False):
            _paste_links(answers)
    elif sub:
        _p(f"{C_DIM}With a share link as well, the subscription is fetched through that node once "
           f"the proxy runs; without one it is fetched directly from this host.{C_END}")
        if ask_yn("Paste some share links as well?", False):
            _paste_links(answers)
    else:
        _paste_links(answers)
    if sub and not answers.store.data["nodes"]:
        sub = _fetch_only_source(answers, sub)
    if not answers.store.data["nodes"]:
        _p("There are no nodes, so the wizard stops here")
        sys.exit(0)
    if sub:
        answers.change(lambda st, sub=sub: _add_subscription(st, *sub))
        _p(f"  {C_DIM}The subscription is fetched through the proxy once mihomo is up{C_END}")
    return sub


def _fetch_only_source(answers, sub):
    """The subscription is the only source of nodes: fetch it directly from this host after
    saying so and asking. Returns the subscription when it is left to be fetched once mihomo is
    up (the user pasted links instead), else None."""
    name, url = sub
    _p(f"{C_WARN}The subscription is the only source of nodes, so this first fetch goes out "
       f"directly from this host, not through a proxy. Its later updates go through the "
       f"proxy.{C_END}")
    if not ask_yn("Fetch it directly from this host, before the proxy runs?", True):
        _p("Then paste a share link to start with; the subscription is fetched through it once "
           "mihomo is up")
        return sub if _paste_links(answers) else None
    _p(f"  {C_DIM}Fetching the subscription{C_END}")
    usage = {}
    nodes, errs = subscription.fetch_nodes(url, usage)
    for e in errs[:3]:
        _p(f"  {C_WARN}{e}{C_END}")
    answers.change(lambda st: _add_subscription(st, name, url, nodes, usage,
                                                "; ".join(errs[:2]) or "No nodes found"))
    if nodes:
        _p(f"  {C_OK}The subscription was added with {len(nodes)} node(s){C_END}")
        return None
    _p(f"  {C_WARN}The subscription gave no nodes; paste share links to go on{C_END}")
    _paste_links(answers)
    return None


def _step_bandwidth(answers):
    title("Step 2: default bandwidth (affects the speed of Hysteria 2; enter values close to your "
          "real bandwidth)")
    _p(f"{C_DIM}Nodes whose link states no bandwidth use these defaults. Values that are too high "
       f"make the connection less stable.{C_END}")
    settings = answers.store.data["settings"]
    for name, prompt, fallback in (("default_up", "Up (Mbps)", "20 Mbps"),
                                   ("default_down", "Down (Mbps)", "100 Mbps")):
        shown = settings.get(name) or fallback
        value = _ask_mbps(prompt, shown)
        if value != settings.get(name):
            answers.change(_set_setting(name, value))


def _step_routing(answers, fresh: bool):
    """Step 3: rules of the user's own, the fallback policy, gateway mode and the kill switch,
    which is on by default on a first installation and keeps its value otherwise."""
    settings = answers.store.data["settings"]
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
            rule = {"value": val, "policy": policy, "type": "auto"}
            answers.change(lambda st, rule=rule: st.data["rules"].append(dict(rule)))
            _p(f"  Added: {val} -> {policy}")
    through_proxy = ask_yn("Fallback policy: send everything else through the proxy (yes) or "
                           "direct (no)?", str(settings.get("final")).upper() != "DIRECT")
    final = "PROXY" if through_proxy else "DIRECT"
    if final != settings.get("final"):
        answers.change(_set_setting("final", final))

    _p(f"{C_DIM}Gateway mode lets the other devices on the local network use the proxy too, in "
       f"two ways:{C_END}")
    _p(f"{C_DIM}  1. Most reliable: set the HTTP/SOCKS proxy of the device to "
       f"<address of this host>:{settings.get('mixed_port', 7890)} (works at once){C_END}")
    _p(f"{C_DIM}  2. Advanced: make this host the gateway of the device, as a transparent proxy "
       f"(this relies on TUN forwarding; afterwards check the exit IP from that device){C_END}")
    gateway = ask_yn("Switch on gateway mode?", bool(settings.get("gateway_mode")))
    if gateway != bool(settings.get("gateway_mode")):
        answers.change(_set_setting("gateway_mode", gateway))

    _p(f"{C_DIM}The kill switch blocks all traffic except that of the local network while the exit "
       f"node does not answer or mihomo is not running, so that nothing leaves this host with its "
       f"own address. The panel, SSH and the local network stay reachable.{C_END}")
    kill_switch = ask_yn("Switch on the kill switch?",
                         True if fresh else bool(settings.get("kill_switch")))
    if kill_switch != bool(settings.get("kill_switch")):
        answers.change(_set_setting("kill_switch", kill_switch))


def _step_panel(answers) -> str:
    """Step 4: the panel's port and password. Returns a generated password, or ""."""
    store = answers.store
    title("Step 4: management panel")
    port = ask("Panel port", str(store.data["webui"]["port"]))
    pnum = int(port) if port.isdigit() else 0
    if not 1 <= pnum <= 65535:               # exitwarden-web cannot start on port 0 or 99999
        if port:
            _p(f"{C_WARN}  Port {port} is not valid (valid: 1..65535); 8088 is used instead{C_END}")
        pnum = 8088
    if pnum != store.data["webui"]["port"]:
        answers.change(lambda st: st.data["webui"].__setitem__("port", pnum))
    # The panel can change the host's proxy as root, so it must have a password; without one it
    # listens on loopback only and cannot be reached from the local network.
    _p(f"{C_WARN}The panel runs as root and can change the proxy of this host, so it is opened to "
       f"the local network only when an access password is set{C_END}")
    existing_pw = store.data["webui"].get("password", "")
    generated_pw = _ask_panel_password(store)      # shown once more in the summary
    password = store.data["webui"]["password"]
    if password != existing_pw:
        answers.record(lambda st: st.data["webui"].__setitem__("password", password))
    answers.save()
    return generated_pw


def _install_binary(answers, ask_questions: bool) -> None:
    """Make sure that a usable mihomo is installed. Interactively, a download mirror is asked for,
    and a failed download can be retried with another one; otherwise the stored mirror is used."""
    # A usable binary is already in place (the usual case when deploying again): the mirror is
    # not asked for and nothing is downloaded, so a stored mirror that does not work cannot hold
    # up this step either.
    if os.path.exists(paths.MIHOMO_BIN) and mihomo.binary_ok(paths.MIHOMO_BIN):
        _p(f"  {C_OK}A usable mihomo is already installed; the download is skipped{C_END}")
        return
    settings = answers.store.data["settings"]
    stored = settings.get("github_mirror", "")
    mirror = stored
    # No proxy runs yet, so the download leaves with this host's own address; a binary placed
    # beforehand avoids that, and the message says so.
    _p(f"{C_WARN}  mihomo is downloaded now, before any proxy runs, so GitHub (or the mirror) sees "
       f"this host's own address. To avoid that, stop here, put the binary at {paths.MIHOMO_BIN} "
       f"and run the wizard again.{C_END}")
    if ask_questions:
        _p(f"{C_DIM}  If GitHub is slow or blocked, a download mirror can be given (a public "
           f"https prefix such as https://ghproxy.com/).{C_END}")
        _p(f"{C_DIM}  An empty answer or - means direct. The pinned version {mihomo.PINNED_VERSION} "
           f"is installed and its SHA-256 checked; addresses on the local network are not "
           f"accepted.{C_END}")
        mirror = _ask_mirror(mirror)
    # A failed install can be retried with another mirror or direct, without losing the answers
    # of the steps before.
    while True:
        try:
            mihomo.install(mirror=mirror, log=_step_log)
            break
        except Exception as e:
            _p(f"{C_ERR}  Installing mihomo failed: {e}{C_END}")
            if ask_questions and ask_yn(
                    "Try again with another mirror or direct (yes), or give up (no)?", True):
                mirror = _ask_mirror(mirror)
                continue
            _p("  You can also download the binary by hand, put it at /usr/local/bin/mihomo "
               "and run the wizard again: python3 -m exitwarden install")
            sys.exit(1)
    if mirror != stored:                         # stored: the panel shows it
        answers.change(_set_setting("github_mirror", mirror))


def _deploy(answers, take_over: bool = False, ask_questions: bool = True):
    """Step 5: TUN device, mihomo, the config generated and validated, the services installed and
    mihomo started with the config; with `take_over`, pi-hy2's services are stopped first and its
    mihomo unit is replaced without a copy. mihomo is started by an apply, which loads the
    kill switch's firewall first, so that with the kill switch on nothing leaves this host directly
    while mihomo restarts. Returns the store as saved."""
    title("Step 5: deployment")
    _p("Preparing the TUN device")
    if not mihomo.ensure_tun(log=_step_log):
        _p(f"{C_WARN}  /dev/net/tun was not found, so proxying the whole host through TUN may "
           f"not work{C_END}")
        if ask_questions and not ask_yn("Continue anyway?", False):
            _p("Stopped. Make sure the kernel's tun module is available, then try again.")
            sys.exit(1)
    _p("Installing mihomo")
    _install_binary(answers, ask_questions)
    store = answers.save()

    _p("Generating and validating the config")
    ok, msg = apply.apply_config(store, restart=False, log=_step_log)
    if not ok:
        _p(f"{C_ERR}{msg}{C_END}")
        sys.exit(1)
    _p(f"  {C_OK}The config passed validation{C_END}")

    if take_over:
        _p("Stopping and disabling pi-hy2's panel and subscription timer")
        deploy.retire_pihy2(log=_step_log)
    _p("Installing the services and enabling them at boot")
    deploy.install_services_with_timer(hours=store.data.get("sub_interval_hours", 12),
                                       log=_step_log, take_over=take_over)
    host.service_action("mihomo", "enable", log=_step_log)
    _p("Starting mihomo with the config")
    ok, msg = apply.apply_config(store, log=_step_log)
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")
    host.enable_start("exitwarden-web", log=_step_log)
    installed.set_deployed_version(__version__)
    return store


def _after_start(store, sub) -> None:
    """Once mihomo is up: wait for the kill switch to let traffic through, and fetch the
    subscription that was left for this moment through the proxy."""
    if store.data["settings"].get("kill_switch"):
        from . import guard
        _p(f"  {C_DIM}Waiting for the kill switch to let traffic through{C_END}")
        deadline = time.monotonic() + 60
        while guard.gate(store.data["settings"]) != guard.OPEN and time.monotonic() < deadline:
            time.sleep(1)
    if not sub:
        return
    name, url = sub
    sid = next((s["id"] for s in Store().data["subscriptions"] if s["url"] == url), None)
    if sid is None:
        return
    _p(f"Fetching the subscription '{name}' through the proxy")
    count, errs = subscription.update(sid)
    for e in errs[:3]:
        _p(f"  {C_WARN}{e}{C_END}")
    if not count:
        _p(f"  {C_WARN}The subscription gave no nodes; it can be refreshed later in the panel{C_END}")
        return
    _p(f"  {C_OK}The subscription was added with {count} node(s){C_END}")
    ok, msg = apply.apply_config(Store(), log=_step_log)
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")


def _verify(store) -> None:
    """Step 6: the services, and the exit IP."""
    title("Step 6: verification")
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
        ip, found = _exit_ip(retries=4)
        _p(f"  Exit IP: {ip}")
        if found:
            _p(f"  {C_DIM}If this address is in the region of your node, the whole host goes "
               f"through the proxy{C_END}")
    web_st = host.service_status("exitwarden-web")
    if web_st["active"] != "active":
        _p(f"{C_WARN}  The panel service is not running; see its log with: "
           f"journalctl -u exitwarden-web -n 30{C_END}")


def _done(store, generated_pw: str) -> None:
    title("Done")
    address, fingerprint = panelcert.panel_address(store.data["webui"])
    _p(f"Management panel: {C_OK}{address}{C_END}")
    if fingerprint:
        _p(f"Its certificate's SHA-256 fingerprint, to compare with the browser's: {fingerprint}")
    if generated_pw:
        _p(f"Access password: {C_OK}{generated_pw}{C_END}")
    _p(f"{C_DIM}Common commands: exitwarden status | apply | restart | update | uninstall{C_END}")


def install_from_backup(path: str, yes: bool = False) -> None:
    """`exitwarden install --from-backup FILE [--yes]`: deploy the state of a backup file without
    the wizard's questions; without `yes`, after one confirmation. The panel keeps the backup's
    password, or the one of this host; without either, a password is generated and printed."""
    setup_logging(os.environ.get("EXITWARDEN_LOG_LEVEL", "INFO"))
    try:
        _install_from_backup(path, yes)
    except (EOFError, KeyboardInterrupt):
        _p(f"\n{C_WARN}Cancelled (the input ended){C_END}")
        sys.exit(130)


def _install_from_backup(path: str, yes: bool) -> None:
    title("exitwarden deployment from a backup")
    if not host.is_root():
        _p(f"{C_ERR}Run this as root: sudo exitwarden install --from-backup {path}{C_END}")
        sys.exit(1)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        _p(f"{C_ERR}Cannot read the backup {path}: {e}{C_END}")
        sys.exit(1)
    conflict = backup.pihy2_conflict()
    if conflict:
        _p(f"{C_ERR}{conflict}{C_END}")
        _p("Or run `exitwarden install`, which offers to take pi-hy2 over in place.")
        sys.exit(1)
    if not yes and not ask_yn(f"Deploy the state of {path}? It replaces the state of this host",
                              True):
        _p("Nothing was changed")
        return
    ok, msg, generated_pw = backup.restore_for_install(data)
    _p(f"  {C_OK if ok else C_ERR}{msg}{C_END}")
    if not ok:
        sys.exit(1)
    store = _deploy(_Answers(Store()), ask_questions=False)
    _after_start(store, None)
    _verify(store)
    _done(store, generated_pw)
