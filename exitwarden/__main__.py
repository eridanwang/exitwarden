"""The exitwarden command line: python3 -m exitwarden <command>

  install / wizard   interactive deployment wizard (--from-backup FILE deploys a backup without
                     questions)
  web                run the management panel (--port, --bind)
  apply              generate the config again and apply it (check it, then reload mihomo)
  status             service status and the selected exit (--ip also probes the exit IP)
  restart/start/stop control the mihomo service
  config             print the mihomo config that would be generated (--diff: the difference
                     from the config on disk)
  rotate-secret      make a new controller secret and apply it (mihomo restarts)
  rule-test          which routing rule a connection to a domain name or address matches
  settings           list the settings, show one, or change one (NAME VALUE)
  add                add nodes from links (--apply applies them)
  sub                subscriptions: list, add, update, del
  selftest           self-test of the running deployment (installation, services, config, exit;
                     --leak checks the ways traffic could leave outside the proxy)
  restore-defaults   restore the default settings (nodes, subscriptions, rules and the panel
                     password stay)
  uninstall          uninstall (--purge also deletes the state, and the mihomo binary and config
                     that exitwarden installed)
  version            print the version
  logs               show exitwarden's own log
  backup             print the whole state as JSON, for a backup
  restore            restore the state from a backup file (--apply applies it)
  update             install the mihomo version exitwarden is tested with (--latest: the latest)
  import-pihy2       take over the state of a pi-hy2 installation (--apply applies it)
  guard              kill switch watchdog (run as a service; --once checks a single time)
  killswitch         pause the kill switch for some minutes, resume it, or show the gate's history
"""

from __future__ import annotations

import argparse
import os
import sys
import time

from . import (__version__, apply, backup, config_gen, deploy, health, host, killswitch, notify,
               panelcert, paths, settings, subscription)
from .log import setup_logging
from .store import NewerStateError, Store, state_lock


def cmd_install(args):
    from . import wizard
    if args.from_backup:
        wizard.install_from_backup(args.from_backup, yes=args.yes)
    else:
        wizard.run_wizard()


def cmd_web(args):
    from .webui import serve
    serve(port=args.port, bind=args.bind)


def cmd_apply(args):
    # The state lock is not held: an apply only reads the state, and one apply runs at a time
    # under the apply lock, which leaves the panel and the subscription timer free to save.
    ok, msg = apply.apply_config(Store(), restart=not args.no_restart)
    print(msg)
    sys.exit(0 if ok else 1)


def cmd_status(args):
    st = host.service_status("mihomo")
    web = host.service_status("exitwarden-web")
    print(f"mihomo        : {st['active']} / start at boot: {st['enabled']}")
    print(f"exitwarden-web: {web['active']} / start at boot: {web['enabled']}")
    store = Store()
    current = "AUTO" if store.auto_first() else (store.active_node() or {}).get("name", "none")
    print(f"Nodes         : {len(store.data['nodes'])}  selected exit: {current}")
    address, fingerprint = panelcert.panel_address(store.data["webui"])
    print(f"Panel         : {address}")
    if store.data["webui"].get("https"):
        print(f"Certificate   : SHA-256 {fingerprint or 'none yet: the panel makes it when it starts'}")
    ks = killswitch.status(store.data["settings"])
    if ks["enabled"]:
        print(f"Kill switch   : gate {ks['gate']}, watchdog {ks['watchdog']}"
              + (f", firewall {ks['firewall']}" if "firewall" in ks else "")
              + (time.strftime(", paused until %H:%M", time.localtime(ks["paused_until"]))
                 if "paused_until" in ks else ""))
    if args.ip:
        # The timeout and the retries are bounded, so that a dead exit does not hold the command up.
        print(f"Exit IP       : {health.current_ip(timeout=6, retries=2, settings=store.data['settings'])}")
    print("\nRecent mihomo log:")
    print(host.journal("mihomo", 15))


def cmd_service(args):
    done = host.service_action("mihomo", args.action)
    if args.action != "stop" and done.returncode == 0:
        apply.config_loaded()
    print(f"Asked systemd to {args.action} mihomo")


def cmd_config(args):
    store = Store()
    if args.diff:
        from . import configdiff
        result = configdiff.diff(store)
        for note in result["notes"]:
            print(note)
        print(result["diff"].rstrip("\n") if result["changed"] else
              "No difference: applying would write the config that is on disk")
        return
    cfg = store.render_config()
    # Node credentials and the controller secret are redacted unless --with-secrets is given, as
    # in the panel's /api/config, so that `exitwarden config | tee` and the like do not put them
    # into a log or the scrollback.
    if not getattr(args, "with_secrets", False):
        cfg = config_gen.redact_secrets(cfg)
    print(cfg)


def cmd_settings(args):
    current = Store().data["settings"]
    shown = [name for name in settings.names() if name not in settings.HIDDEN]
    if args.name is None:
        for name in shown:
            print(f"{name} = {settings.show(name, current.get(name))}")
            print(f"    {settings.BY_NAME[name].description}")
        return
    if args.name not in shown:
        print(f"Unknown setting: {args.name}" if args.name not in settings.BY_NAME else
              f"The setting {args.name} is not shown or changed with this command")
        sys.exit(1)
    setting = settings.BY_NAME[args.name]
    if args.value is None:
        print(f"{args.name} = {settings.show(args.name, current.get(args.name))}")
        print(f"    {setting.description}")
        print(f"    Value: {setting.kind.text}; default: {settings.show(args.name, setting.default)}")
        return
    try:
        # A changed download mirror is looked up here, before the lock: slow I/O under it would
        # hold up the panel and the subscription timer.
        value = settings.validate(args.name, settings.parse(args.name, args.value),
                                  current.get(args.name))
    except ValueError as e:
        print(e)
        sys.exit(1)
    with state_lock():                   # excludes panel and subscription-timer writes
        store = Store()
        store.set_settings({args.name: value})
        store.save()
    print(f"{args.name} = {settings.show(args.name, value)}")
    print("Run `exitwarden apply`, or apply the config in the panel, for it to take effect")


def cmd_add(args):
    from . import parser
    text = args.link or sys.stdin.read()
    nodes, errs = parser.parse_many(text)
    for e in errs:
        print("  " + e)
    if not nodes:
        print("No nodes were found in the input")
        sys.exit(1)
    with state_lock():
        store = Store()
        added = store.add_nodes(nodes)
        store.save()
    for n in added:
        print(f"Added node {n['name']} ({n['server']}:{n['port']})")
    if args.apply:
        ok, msg = apply.apply_config(store)      # outside the state lock, like every apply
        print(msg)
        if not ok:                           # a failed apply shows in the exit code
            sys.exit(1)


def cmd_uninstall(args):
    deploy.uninstall(purge=args.purge)


def cmd_selftest(args):
    result = (health.leak_test(Store()) if args.leak
              else health.self_test(Store(), probe_ip=not args.quick))
    sym = {"ok": "ok", "warn": "warn", "fail": "FAIL", "skip": "skip"}
    for c in result["checks"]:
        line = f"  {sym.get(c['status'], '?'):<4} {c['label']}"
        if c["detail"]:
            line += f": {c['detail']}"
        print(line)
    s = result["summary"]
    print(f"\nSelf-test finished: {s['ok']} passed, {s['warn']} with warnings, "
          f"{s['fail']} failed, {s['skip']} skipped")
    sys.exit(0 if result["ok"] else 1)   # non-zero when a check failed, for scripts and CI


def cmd_restore_defaults(args):
    with state_lock():                   # excludes panel and subscription-timer writes
        store = Store()
        store.restore_default_settings()
        store.save()
    print("Settings restored to their defaults; nodes, subscriptions, routing rules, the panel "
          "password and the controller secret are kept")
    if args.apply:
        ok, msg = apply.apply_config(Store())   # slow I/O, outside the lock
        print(msg)
        if not ok:
            sys.exit(1)
    else:
        print("Run `exitwarden apply`, or apply the config in the panel, for this to take effect")


def cmd_sub(args):
    action = args.sub_action
    if action == "list":
        store = Store()
        subs = store.data.get("subscriptions", [])
        if not subs:
            print("No subscriptions")
        for s in subs:
            print(f"  {s['id']}  {s['name']}  nodes: {s['count']}  "
                  f"updated: {s['updated'] or 'never'}")
            usage = subscription.usage_text(s.get("usage") or {})
            if usage:
                print(f"      {usage}")
            print(f"      {s['url']}")
        return
    # As in the panel, slow I/O (fetching, applying) stays outside state_lock, which covers only
    # reading, changing and saving the state. The lock is shared between processes (fcntl), so a
    # subscription timer that fetched while holding it would block the panel.
    _cmd_sub_mutate(args, action)


def _apply_outside_lock() -> bool:
    ok, msg = apply.apply_config(Store())
    print(msg)
    return ok


def _cmd_sub_mutate(args, action):
    if action == "add":
        usage = {}
        nodes, errs = subscription.fetch_nodes(args.url, usage) if args.url else (
            [], ["No subscription URL was given"])
        with state_lock():
            store = Store()
            sub = store.add_subscription(args.name or "Subscription", args.url)
            if nodes:
                cnt = store.set_subscription_nodes(sub["id"], nodes, usage)
            else:                       # the reason is stored, for the panel to show
                store.mark_subscription_error(sub["id"], "; ".join(errs[:2]) or "No nodes found",
                                              usage)
                cnt = 0
            store.save()
        for e in errs[:3]:
            print("  " + e)
        if not nodes:
            notify.notify(Store().data["settings"], "Subscription update failed",
                          f"{sub['name']}: {'; '.join(errs[:2]) or 'No nodes found'}",
                          event="subscription")
        print(f"Added subscription {sub['id']} with {cnt} node(s)")
        if args.apply and not _apply_outside_lock():
            sys.exit(1)                      # a failed apply shows in the exit code
        return
    if action == "update":
        target = args.id or "all"
        subs = Store().data.get("subscriptions", [])     # a snapshot, read without the lock
        targets = subs if target == "all" else [s for s in subs if s["id"] == target]
        total = 0
        for s in targets:
            count, errs = subscription.update(s["id"])    # fetched without the lock
            if not count:
                for e in errs[:2]:
                    print("  " + e)
            total += count
        if target == "all":
            print(f"Processed {len(targets)} subscription(s) and updated {total} node(s)")
        else:
            print(f"Updated {total} node(s)" if targets else "The subscription does not exist")
        if args.apply and not _apply_outside_lock():
            sys.exit(1)                      # a failed apply shows in the exit code
        return
    if action == "del":
        with state_lock():
            store = Store()
            ok = store.delete_subscription(args.id, remove_nodes=not args.keep_nodes)
            store.save()
        print("Subscription deleted" if ok else "The subscription does not exist")
        if ok and args.apply and not _apply_outside_lock():
            sys.exit(1)                      # a failed apply shows in the exit code


def cmd_version(args):
    print(f"exitwarden {__version__}")


def cmd_logs(args):
    from .log import read_logs
    for line in read_logs(args.n, args.level, args.grep):
        sys.stdout.write(line)


def cmd_backup(args):
    import json
    print(json.dumps(backup.backup_state(), ensure_ascii=False, indent=2))


def cmd_restore(args):
    import json
    try:
        with open(args.file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"Cannot read the backup: {e}")
        sys.exit(1)
    ok, msg = backup.restore_state(data)
    print(msg)
    if not ok:
        sys.exit(1)
    if args.apply:
        ok2, msg2 = apply.apply_config(Store())
        print(msg2)
        if not ok2:
            sys.exit(1)


def cmd_import_pihy2(args):
    ok, msg = backup.import_pihy2(args.file)
    print(msg)
    if not ok:
        sys.exit(1)
    conflict = backup.pihy2_conflict()
    if conflict:
        print(conflict)
    if not args.apply:
        print("Deploy it with `exitwarden install`, or use `exitwarden apply` where exitwarden is deployed")
        return
    if conflict:
        print("The imported state was not applied")
        sys.exit(1)
    ok, msg = apply.apply_config(Store())
    print(msg)
    if not ok:
        sys.exit(1)


def cmd_guard(args):
    from . import guard
    if not args.once:
        guard.run()
        return
    seen = guard.Watchdog().step(Store().data["settings"])
    gate = "paused" if seen.get("paused") else guard.STATES.get(seen["gate"], "not available")
    answer = {True: "answers", False: "does not answer", None: "not probed"}[seen["healthy"]]
    print(f"Gate: {gate}")
    print(f"Exit: {seen['exit'] or 'none'} ({answer})")
    if seen.get("exit_ip"):
        print(f"Exit IP: {seen['exit_ip']}")
    if seen["action"]:
        print(f"Moved the gate to {guard.STATES[seen['action']]}")


def cmd_killswitch(args):
    from . import guard
    if args.ks_action == "history":
        entries = killswitch.history()
        if not entries:
            print("The gate has not changed yet")
        for e in entries:
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e.get('time', 0)))}  "
                  f"{e.get('from', '?')} -> {e.get('to', '?')}  {e.get('reason', '')}")
        return
    settings_now = Store().data["settings"]
    if args.ks_action == "pause":
        ok, msg = guard.pause(settings_now, args.minutes)
    else:
        ok, msg = guard.resume(settings_now)
    print(msg)
    if not ok:
        sys.exit(1)


def cmd_rotate_secret(args):
    """A new controller secret, stored and applied: mihomo restarts with it. The panel's sessions
    do not depend on it."""
    import secrets
    with state_lock():                   # excludes panel and subscription-timer writes
        store = Store()
        store.data["settings"]["secret"] = secrets.token_hex(16)
        store.save()
    print("A new controller secret is stored")
    ok, msg = apply.apply_config(Store())   # slow I/O, outside the lock
    print(msg)
    if not ok:
        print("mihomo still runs with the controller secret it had; the new one takes effect with the "
              "next apply that succeeds")
        sys.exit(1)


def _port_number(text: str) -> int:
    if text.isdigit() and 1 <= int(text) <= 65535:
        return int(text)
    raise argparse.ArgumentTypeError("a port is a whole number from 1 to 65535")


def cmd_rule_test(args):
    from . import ruletest
    try:
        result = ruletest.test(Store(), args.value, udp=args.udp, port=args.port)
    except ValueError as e:
        print(e)
        sys.exit(1)
    print(f"Rules for {result['value']}, {result['network'].upper()} port {result['port']}:")
    marks = {"match": "MATCH", "no match": "no", "passed": "pass", "not evaluated": "skip"}
    for step in result["steps"]:
        print(f"  {marks[step['result']]:<5} {step['line']}" + (f": {step['note']}" if step["note"] else ""))
    print(result["summary"])


def cmd_update(args):
    ok, msg = deploy.update(latest=args.latest)
    print(msg)
    if not ok:
        sys.exit(1)


def build_parser():
    p = argparse.ArgumentParser(prog="exitwarden",
                                description="Deploy and manage a mihomo transparent proxy gateway")
    sub = p.add_subparsers(dest="cmd")

    for name, text in (("install", "interactive deployment wizard"), ("wizard", "same as install")):
        ins = sub.add_parser(name, help=text)
        ins.add_argument("--from-backup", metavar="FILE",
                         help="deploy the state of this backup file without the wizard's questions; "
                              "the panel keeps the backup's password, or gets one that is printed")
        ins.add_argument("--yes", action="store_true",
                         help="with --from-backup: do not ask for a confirmation either")
        ins.set_defaults(func=cmd_install)

    w = sub.add_parser("web", help="run the management panel")
    w.add_argument("--port", type=int, default=None)
    w.add_argument("--bind", default=None)
    w.set_defaults(func=cmd_web)

    a = sub.add_parser("apply", help="generate the config again and apply it")
    a.add_argument("--no-restart", action="store_true",
                   help="write the config without loading it into mihomo (no reload or restart)")
    a.set_defaults(func=cmd_apply)

    s = sub.add_parser("status", help="show service status and the selected exit")
    s.add_argument("--ip", action="store_true", help="also probe the exit IP")
    s.set_defaults(func=cmd_status)

    for act in ("restart", "start", "stop"):
        sp = sub.add_parser(act, help=f"{act} the mihomo service")
        sp.set_defaults(func=cmd_service, action=act)

    cfgp = sub.add_parser("config", help="print the config that would be generated")
    cfgp.add_argument("--with-secrets", action="store_true",
                      help="do not redact node credentials and the controller secret")
    cfgp.add_argument("--diff", action="store_true",
                      help="print the difference between the config on disk and the one applying would "
                           "write, with secrets redacted")
    cfgp.set_defaults(func=cmd_config)

    se = sub.add_parser("settings", help="list the settings, show one, or change one")
    se.add_argument("name", nargs="?", help="the setting to show or change")
    se.add_argument("value", nargs="?",
                    help='the value to store; separate the entries of a list with commas, and give '
                         'an empty list or text as ""')
    se.set_defaults(func=cmd_settings)

    ad = sub.add_parser("add", help="add nodes from links")
    ad.add_argument("link", nargs="?", help="node link (read from standard input when omitted)")
    ad.add_argument("--apply", action="store_true", help="apply right after adding")
    ad.set_defaults(func=cmd_add)

    sb = sub.add_parser("sub", help="manage subscriptions")
    sbs = sb.add_subparsers(dest="sub_action", required=True)
    sbs.add_parser("list", help="list the subscriptions").set_defaults(func=cmd_sub)
    sba = sbs.add_parser("add", help="add a subscription")
    sba.add_argument("url"); sba.add_argument("--name", default="")
    sba.add_argument("--apply", action="store_true"); sba.set_defaults(func=cmd_sub)
    sbu = sbs.add_parser("update", help="update one subscription (by id) or all of them")
    sbu.add_argument("id", nargs="?", default="all")
    sbu.add_argument("--apply", action="store_true"); sbu.set_defaults(func=cmd_sub)
    sbd = sbs.add_parser("del", help="delete a subscription")
    sbd.add_argument("id"); sbd.add_argument("--keep-nodes", action="store_true")
    sbd.add_argument("--apply", action="store_true"); sbd.set_defaults(func=cmd_sub)

    stp = sub.add_parser("selftest", help="self-test of the running deployment")
    stp.add_argument("--quick", action="store_true", help="skip the exit IP probe, which is slow")
    stp.add_argument("--leak", action="store_true",
                     help="check the ways traffic could leave outside the proxy instead")
    stp.set_defaults(func=cmd_selftest)

    rd = sub.add_parser("restore-defaults",
                        help="restore the default settings (nodes, subscriptions and rules stay)")
    rd.add_argument("--apply", action="store_true", help="apply right after restoring")
    rd.set_defaults(func=cmd_restore_defaults)

    un = sub.add_parser("uninstall", help="uninstall")
    un.add_argument("--purge", action="store_true",
                    help="also delete the state, and the mihomo binary and config if exitwarden "
                         "installed them (ones that were there before stay)")
    un.set_defaults(func=cmd_uninstall)

    sub.add_parser("version", help="print the version").set_defaults(func=cmd_version)

    lg = sub.add_parser("logs", help="show exitwarden's own log (for tracing errors)")
    lg.add_argument("-n", type=int, default=200,
                    help="number of lines from the end (default 200, 0 for all)")
    lg.add_argument("--grep", default="",
                    help="keep lines that contain this text (case-insensitive)")
    lg.add_argument("--level", default="",
                    help="keep lines of this level (DEBUG, INFO, WARNING, ERROR or CRITICAL)")
    lg.set_defaults(func=cmd_logs)

    sub.add_parser("backup", help="print the whole state (nodes, subscriptions, rules, settings) "
                                  "to standard output; redirect it to a file for a backup") \
       .set_defaults(func=cmd_backup)
    rs = sub.add_parser("restore", help="restore the state from a backup file")
    rs.add_argument("file", help="path of the backup JSON file")
    rs.add_argument("--apply", action="store_true", help="apply the config right after restoring")
    rs.set_defaults(func=cmd_restore)

    update_text = ("install the mihomo version exitwarden is tested with, in place of a binary of "
                   "another version; to update exitwarden itself, run the install.sh of the version "
                   "to install")
    up = sub.add_parser("update", help=update_text, description=update_text[0].upper() + update_text[1:])
    up.add_argument("--latest", action="store_true",
                    help="install the latest mihomo release instead, verified against the SHA-256 "
                         "that GitHub reports for it")
    up.set_defaults(func=cmd_update)

    imp = sub.add_parser("import-pihy2", help="take over the state of a pi-hy2 installation")
    imp.add_argument("file", nargs="?", default=None,
                     help=f"pi-hy2 state file or backup (default: {paths.PIHY2_STATE})")
    imp.add_argument("--apply", action="store_true", help="apply the imported state right away")
    imp.set_defaults(func=cmd_import_pihy2)

    gd = sub.add_parser("guard", help="kill switch watchdog (run by the exitwarden-guard service)")
    gd.add_argument("--once", action="store_true",
                    help="check the exit node once, move the gate if needed, and print the result")
    gd.set_defaults(func=cmd_guard)

    ks = sub.add_parser("killswitch", help="pause the kill switch, resume it, or show the gate's history")
    kss = ks.add_subparsers(dest="ks_action", required=True)
    ksp = kss.add_parser("pause", help="open the gate and let traffic past the kill switch's firewall "
                                       "part for some minutes")
    ksp.add_argument("minutes", type=int, help="minutes until the kill switch is on again (1 to 1440)")
    ksp.set_defaults(func=cmd_killswitch)
    kss.add_parser("resume", help="end a pause at once").set_defaults(func=cmd_killswitch)
    kss.add_parser("history", help="show the gate's last changes").set_defaults(func=cmd_killswitch)
    sub.add_parser("rotate-secret", help="make a new controller secret and apply it (mihomo restarts; "
                                         "panel sessions stay)").set_defaults(func=cmd_rotate_secret)
    rt = sub.add_parser("rule-test", help="show which routing rule a connection to a domain name or IP "
                                          "address matches first, and its policy")
    rt.add_argument("value", help="a domain name or an IP address")
    rt.add_argument("--udp", action="store_true", help="a UDP connection (default: TCP)")
    rt.add_argument("--port", type=_port_number, default=443, metavar="N", help="the destination port (default 443)")
    rt.set_defaults(func=cmd_rule_test)
    return p


def main(argv=None):
    # Logging is set up before any command runs, so that what the modules log reaches
    # /var/log/exitwarden/exitwarden.log and stderr. EXITWARDEN_LOG_LEVEL=debug gives more detail.
    setup_logging(os.environ.get("EXITWARDEN_LOG_LEVEL", "INFO"))
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return
    try:
        args.func(args)
    except NewerStateError as e:          # the state is left alone; this version cannot use it
        print(e)
        sys.exit(host.EXIT_NEWER_STATE)


if __name__ == "__main__":
    main()
