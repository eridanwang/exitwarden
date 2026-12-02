# Changelog

The releases of exitwarden, newest first. Each entry lists what changed for someone who
uses or deploys it.

## 0.5.0

This version is ready for a first deployment from GitHub on a Raspberry Pi with Raspberry Pi OS:
install.sh installs nftables when it is missing, and the README's quick start shows how to get the
code. The firewall table survives a flush of the ruleset by another program, and the UDP fallback
`front` keeps UDP on the selected exit.

**Before you update**

- **How to update.** Run the `install.sh` of this version: in its unpacked release archive, or in
  your clone after `git pull`. On a deployed host the wizard puts this version into effect first;
  0 leaves its menu.
- **The firewall's unit is `exitwarden-firewall.service`**, and its rules files are
  `/etc/exitwarden/firewall.nft` and `firewall-paused.nft`. Putting this version into effect
  disables and removes `exitwarden-killswitch.service` and the files `killswitch.nft` and
  `killswitch-paused.nft`; commands or scripts of your own that name the unit need the new name.
- **A state of a newer format** makes the commands exit with status 78 instead of 1.

**Changed**

- **install.sh installs nftables** with apt when the `nft` command is missing, and goes on with a
  warning when that fails: without nft the firewall layer, the IPv6 guard included, is missing.
- **UDP fallback `front`.** UDP leaves through the selected exit whenever that exit can carry it,
  like TCP. A rule whose exit cannot carry UDP sends its UDP to a node that can, and for a chained
  exit to its own front node, so that it never falls to a DIRECT rule further down.
- **The firewall loads after `nftables.service`** at boot: that service's `flush ruleset` would
  otherwise remove the table where the system's own nftables rules are enabled.
- **A missing table is reported.** With the kill switch on, `exitwarden status`, the panel and the
  self-test say "firewall table missing" when the firewall's unit is active but its table is not
  loaded; the leak self-test names the missing parts with the kill switch off too.
- **The README's quick start** shows both ways to get the code, a release archive checked with
  `sha256sum -c` or a git clone, and the update by `git pull`.
- **The panel's pause control** for the kill switch is laid out on one line.

**New**

- **The kill switch's watchdog loads the firewall table again** at its next check when another
  program removed it, for example `systemctl restart nftables`, and logs that it did.

**Fixed**

- **UDP fallback `front`** sent UDP through a chained exit's front node also while another node,
  one that carries UDP, was selected; and the UDP of a rule whose exit cannot carry it fell to a
  later DIRECT rule and left with the host's own address. The lab showed both.
- **A state written by a newer exitwarden** made systemd restart the panel and the watchdog every
  5 seconds without end. Their units list the new exit status in `RestartPreventExitStatus=`.

**Development**

- The network lab deploys from a release archive made with `git archive` and from a git clone on a
  machine that never had exitwarden, mihomo downloaded and verified in the first case, and checks
  the clean machine after `uninstall --purge`. It also covers the update of a host that 0.4.0
  deployed, the UDP fallback `front` with a chained exit, and a flush of the whole ruleset.

## 0.4.0

This version closes the ways traffic could still leave outside the proxy, applies a changed config
without restarting mihomo, and gives the panel HTTPS, sessions and new tools. Several defaults
change; read "Before you update" first.

**Before you update**

- **How to update.** Run the `install.sh` of this version (`sudo bash install.sh` in its copy).
  On a deployed host the wizard then puts this version into effect before it shows its menu: it
  writes the units again, restarts the panel and the watchdog, and applies the config. Choose 0
  to leave the menu. `exitwarden update --code` and `--code-only` are gone.
- **Python 3.9** or later is required (0.3.0 accepted 3.7); install.sh stops on an older one.
- **State format 2.** `state.json` carries `"version": 2` and is upgraded when it is first
  loaded, which drops the `mux_enabled` setting. A state of a format newer than the running
  exitwarden knows is left as it is: the commands print why and exit with status 1, and a backup
  of it is not restored.
- **`dns_respect_rules` stays off on an updated host.** A new state has it on, but a state from
  0.3.0 keeps the value it holds, which is off unless you switched it on. To have mihomo's own DNS
  queries follow the rules: `exitwarden settings dns_respect_rules true`, then `exitwarden apply`.
- **Global IPv6 addresses on the LAN.** The IPv6 guard, on after the update, rejects this host's
  own connections to global IPv6 addresses of its LAN. Add the LAN's IPv6 prefix to
  `route_exclude` to reach them.
- **Uninstalling a host deployed by 0.3.0.** What exitwarden installs is recorded from this
  version on (`/etc/exitwarden/installed.json`), and uninstalling removes only what the record or
  the name says is exitwarden's. On a host deployed by 0.3.0 the record starts empty, so
  `exitwarden uninstall --purge` there keeps the mihomo binary and `/etc/mihomo` (without
  exitwarden's config); delete them by hand if you want them gone.

**Changed**

- **IPv6 guard, on by default.** While IPv6 is not proxied (`ipv6` off, the default), IPv6 that
  this host sends or forwards to anything but loopback, fc00::/7, link-local and multicast
  addresses is rejected (`ipv6_guard`).
- **The firewall table on every installation with nft.** The nftables table `inet exitwarden`
  and its boot unit `exitwarden-killswitch` are installed whenever one of their parts is wanted:
  the kill switch's part, the IPv6 guard or the gateway guard. With the IPv6 guard on by default,
  that is every installation where the `nft` command exists, kill switch or not. The boot unit
  loads the table before the network comes up.
- **mihomo's own DNS queries follow the rules** (`dns_respect_rules` on in a new state): DoH
  leaves through the proxy, and the node addresses are resolved by `dns_china` directly.
- **The DNS listener is on loopback only**, 127.0.0.1:1053, also with `allow_lan` or gateway
  mode, where it was 0.0.0.0:1053. Devices that use this host as their gateway are answered
  through the TUN device's DNS hijack; a device that used port 1053 of this host as its resolver
  needs another one.
- **Cloudflare Tunnel coexistence is narrower.** Only the tunnel's port 7844 (TCP and UDP) on
  the edge goes direct, no longer every port of the edge ranges. The ranges are 198.41.192.0/24,
  198.41.200.0/24, 198.41.218.0/24 and 198.41.219.0/24, Cloudflare's US region included, and with
  `ipv6` on four IPv6 ranges of the edge. The edge names get their real addresses from the LAN's
  resolver instead of two fixed `hosts` entries. A cloudflared that runs while coexistence is off
  is warned about in the panel, by an apply and by the self-test.
- **Applies that would send traffic direct are refused.** A node, rule or preset line that mihomo
  rejects is still left out and named, and the rest applied, except where leaving it out would
  send traffic direct. The apply is then refused, naming the item: with the fallback policy
  DIRECT, for a rejected rule or preset line whose policy is not DIRECT or that names a node, and
  for a rejected node that a rule names; and, with the kill switch off, when every node is
  rejected.
- **Reloads instead of restarts.** An apply loads the config into the running mihomo through its
  controller, so open connections keep going; the result says `(mihomo reloaded)`. mihomo is
  restarted when it does not run, after `apply --no-restart`, when the controller's address or
  secret changes, and when the reload fails. When mihomo is not up 30 s later (its controller
  answers and its TUN device exists), the last good config (`config.yaml.last-good`) is put back
  and the apply fails with mihomo's log. The firewall is loaded before mihomo loads a config. One
  apply runs at a time across processes; another one waits for up to 120 s.
- **Panel passwords have at least 10 characters**, typed in the panel or the wizard. A generated
  one has 16 letters and digits without l, 1, I, o, O and 0. A password that is already set keeps
  working. A changed password ends every session, also when the wizard, a restore or a hand edit
  changes it.
- **Malformed panel API requests are refused** with 400 and the reason (413 for a body over
  4 MB). `PUT /api/settings` refuses a key that is not a setting and an invalid value, and saves
  nothing then. A node added or edited in the panel is checked for its protocol: the fields it
  needs, ports, UUIDs, REALITY keys, ciphers, transports, and a front node that exists and is not
  chained itself.
- **The mux switch is gone.** `mux_enabled` rendered keys that mihomo does not read (it reads only
  `smux`), so it had no effect. The panel's API refuses it as an unknown setting.
- **The pinned mihomo is installed.** The wizard installs mihomo v1.19.27, the version exitwarden
  is tested with, instead of the latest release, and checks every download against a SHA-256:
  built in for arm64, amd64, armv7, armv6 and 386, also through a mirror. `exitwarden update`
  installs that version in place of a binary of any other version, a newer one included, and
  puts the binary before back when mihomo does not come up with the new one; `--latest` installs
  the latest release, checked against the digest GitHub reports.
- **The exit IP is looked up through the proxy** (`status --ip`, the panel's status bar, the
  self-test and the wizard), at `exit_ip_url` through mihomo's proxy port, so the lookup never
  leaves directly; while mihomo is not running it fails.
- **`exitwarden guard --once`** prints `Gate:`, `Exit:`, `Exit IP:` and `Moved the gate to` on
  lines of their own. `exitwarden status` prints the panel's address, with HTTPS the
  certificate's fingerprint, and a pause of the kill switch.
- **Uninstalling removes only what exitwarden created.** A mihomo binary, `/etc/mihomo` or
  `mihomo.service` that was there before stays, also with `--purge`; a unit that exitwarden
  replaced comes back, enabled and running if it was; a `mihomo.service` that is not exitwarden's
  is neither stopped nor removed.
- **The wizard** asks whether to switch the kill switch on (yes by default on a first
  installation). It fetches a subscription through the proxy once mihomo is up when share links
  were pasted as well; when the subscription is the only source, it says that the first fetch
  goes out directly from this host and asks first. A failed exit IP lookup says that the address
  could not be looked up, and why.
- **A damaged state is repaired** part by part instead of being reset: the file as it was is kept
  as `state.json.before-repair` (`.before-repair.N` for later repairs, mode 600) and the log names
  each repair. Only a file that is not JSON, or not a JSON object, is set aside as
  `state.json.bad`.
- **The services are sandboxed.** mihomo keeps only the capabilities of mihomo's own service file
  and cannot gain privileges; the firewall unit keeps CAP_NET_ADMIN only. The panel, the watchdog
  and the subscription update cannot gain privileges, load kernel modules, read the kernel log,
  change cgroups, the clock or the host name, and use local, IP and netlink sockets only.
- **Logs are redacted.** A share link loses its userinfo (vmess and the base64 form of ss their
  whole body), and a URL its userinfo, path and query, where subscription and webhook addresses
  carry their tokens.
- **The panel's front end** is a set of ES modules without inline code, so its Content Security
  Policy allows scripts and styles from its own files only. Its icons are SVG, and it has a
  favicon. The dot that selects a node is a button that the keyboard reaches.

**New**

- **Leak protection settings.** The gateway guard keeps a device that uses this host as its
  gateway from being forwarded directly, also with mihomo stopped and the kill switch off. LAN
  names are resolved by the LAN's resolver and kept out of fake-ip (`lan_domains`, `lan_dns`).
  `fake_ip_filter` and `hosts` hold names that get their real or a fixed address; `udp_fallback`
  sends UDP that an exit cannot carry through a node that can (`front`) or drops it (`reject`);
  `route_exclude` holds ranges that bypass the proxy.
- **Kill switch options**: `kill_switch_fails`, `kill_switch_allow_ntp`, `kill_switch_probe_urls`
  and `kill_switch_failover`, which selects another node that answers before blocking.
  `exitwarden killswitch pause MINUTES`, `resume` and `history`, and the same on the panel's Tools
  tab: a pause opens the gate and the firewall's kill switch part until it ends, and the
  firewall ends it on time by itself.
- **Exit identity.** The watchdog looks the exit IP up every `exit_ip_check_minutes` through the
  proxy, and at its next check after the selected exit or `expected_exit` changes; it records the
  IP and reports a change, and outside `expected_exit` it closes the gate.
- **The wizard says that the first mihomo download leaves with the host's own address**, since no
  proxy runs yet, and how to avoid it.
- **The panel's status** looks the exit IP up at most once a minute (and again after an exit is
  selected or the config applied), so it stays quick while the exit does not answer.
- **The leak self-test**: `exitwarden selftest --leak`, or (运行泄漏自检) on the Tools tab.
- **`exitwarden settings`** lists every setting with its value and description, shows one with
  the values it takes and its default, and changes one.
- **HTTPS for the panel** (使用 HTTPS), with a self-signed certificate whose SHA-256 fingerprint
  the panel, `exitwarden status` and the wizard show. (结束所有会话) ends every session.
- **`exitwarden rotate-secret`** and (更换控制器密钥): a new controller secret, applied.
- **`exitwarden config --diff`** and (配置差异): the difference between the config on disk and
  the one applying would write, with secrets redacted.
- **`exitwarden rule-test VALUE [--udp] [--port N]`** and (规则测试): which rule a connection
  matches first, and its policy.
- **Alert formats.** `webhook_format` posts alerts as JSON (with `title`, `message` and `event`)
  or to Slack, Discord, Telegram (with `webhook_chat_id`), ntfy, Feishu, DingTalk or Bark;
  `webhook_events` chooses among `subscription`, `kill_switch`, `exit_ip` and `apply`, and
  (发送测试消息) sends a test message.
- **Subscriptions.** Your edits of a subscription's node survive its refreshes; the panel marks
  such a node (本地修改), and (撤销修改) drops the edits. The traffic and expiry that a provider
  reports are shown on the subscription's card and by `exitwarden sub list`.
- **Transports.** VLESS and VMess over HTTP/2 and over TCP with an HTTP header, and VLESS over
  xhttp, read from links and Clash YAML and written back as links.
- **Deploying a backup**: `exitwarden install --from-backup FILE [--yes]`, also through
  install.sh. The panel keeps the backup's password, or gets a generated one that is printed.
- **Taking over pi-hy2 in place.** On a host where pi-hy2 is installed the wizard offers to import
  its state, stop and disable its panel and timer, and replace its mihomo unit, with one restart
  of mihomo. See "Coming from pi-hy2" in the README.
- **The self-test warns** about a mihomo of another version than the pinned one.

**Fixed**

- **The wizard's menu for an existing deployment** opened on a host with a `mihomo.service` of
  the user's own. It opens for exitwarden's own unit, or for a state with nodes.
- **The wizard overwrote what the panel or the subscription timer saved while it ran.** Each of
  its saves is a read-modify-write under the state lock.
- **A preset whose geodata cannot be downloaded** failed every apply. Its line is left out and
  named, like a node or a rule that mihomo rejects.
- **The self-test's UDP check** rendered the config afresh; it reads the config on disk, which is
  what mihomo runs.
- **Shadowsocks links** are written as SIP002 specifies, and a `+` in the plugin parameter of a
  link is read as a plus sign.
- **The panel's rule preview** agrees with what saving makes of a value (IPv6 zone ids, dotted
  netmasks, whitespace), and sizes and speeds below 1 KB show as whole bytes.

**Development**

- The network lab proves leak protection, reloads and rollback, the takeover of pi-hy2, safe
  uninstalls, the transports, HTTPS, sessions and the panel's tools; its scenarios are modules by
  area, run by order number.
- `node --test tests/web/` tests the panel's modules, and `tests/web/run_browser.py` checks the
  whole panel in a headless Chromium against a stub backend.
- `tests/test_code_quality.py` checks the package's source. CI runs the unit tests on Python 3.13
  and, in the official python:3.9 image, on 3.9, and runs the panel's Node tests and browser check
  next to the lab.
- `tools/release.py` builds a reproducible source archive with its SHA256SUMS and this changelog's
  entry as release notes; a tag `v<version>` publishes them as a GitHub release.

## 0.3.0

**Changed**

- **Language.** Everything outside the panel is English: command-line output, wizard prompts, log
  messages, self-test results, the messages the panel shows from the backend, this README and
  the manual setup guide (`docs/manual-setup.md`). The panel's own text is Chinese throughout.
  The self-test prints `ok`, `warn`, `FAIL` and `skip` instead of symbols, and a node or
  subscription without a name gets an English default name.
- **Code layout.** The module that held everything touching the host is twelve modules, one per
  concern; see "Project layout". The regression suite is a package of `unittest` modules in
  `tests/`.

**Fixed**

- **HTTPUpgrade nodes could not connect.** They were rendered with a network name that mihomo
  does not know and takes for plain TCP. They are rendered as mihomo's WebSocket transport in its
  upgrade mode, and a Clash subscription that describes a node that way is read as HTTPUpgrade.
- **Kill switch after `apply --no-restart`.** The next apply found nothing to change, left mihomo
  alone and loaded the firewall, although mihomo still ran the config from before and so lacked
  the mark the firewall accepts: everything was blocked until mihomo was restarted. The next
  apply now restarts mihomo first. An apply also tries again when a restart had failed.
- **Kill switch watchdog.** It stayed down after mihomo had been stopped and started again, and
  every apply restarted it, which made it forget an outage it was going to report. It starts with
  mihomo, and an apply leaves it running.
- **Wizard with the kill switch on.** After deploying a state that has the kill switch on, such
  as an imported one, the firewall table was not loaded. The wizard applies once more after it
  has started mihomo.
- **Rules that name a chained exit.** Such a rule was still rendered when the exit had been left
  out because its front node could not be built.
- **Smaller things.** A number in the state that is too large to be one falls back to its
  default; a fresh state does not share lists with the built-in defaults; the apply message says
  "mihomo restarted" only when it was; the wizard's gateway hint names the configured proxy port;
  the rule preview in the panel says when saving will refuse a value.

**Lab**

- Every lab node offers each protocol and transport, and a scenario sends TCP and UDP through a
  node of each of the twelve combinations.
- A scenario opens the panel in a headless Chromium and fails on any script error.

## 0.2.0

What this version changes was found by running exitwarden against a real mihomo in the network
lab, which is new in this version (`tests/netlab`, see the development section).

**Fixed**

- **Gateway mode told devices to go around the host.** While mihomo was not running, the host
  forwarded a device's packets back out of the interface they came in on, and the kernel answered
  the device with an ICMP redirect. Devices keep such a redirect for minutes and sent that traffic
  straight to the router, still after mihomo was back. Gateway mode now switches ICMP redirects
  off, and the kill switch firewall drops them.
- **The exit in use after applying.** mihomo restores the selection it last received through its
  controller. An exit chosen while mihomo was stopped, or while it ran a config without that entry
  (AUTO with a single node), was therefore not the one in use after the restart. Applying, and the
  wizard's first start, now set the selector to the exit the state names.
- **Cloudflare Tunnel coexistence with the kill switch firewall.** The firewall did not know the
  edge ranges, so the tunnel went down whenever mihomo was not running. With coexistence on, the
  tunnel's port (7844) on the edge ranges is let through.
- **What mihomo says.** The reason shown for a refused config, or for a node or rule that was left
  out, is mihomo's message without the timestamp, level and quoting of its log line.
- **Wizard.** A mihomo binary placed by hand, the way around a failed download, no longer makes
  the wizard open the menu for an existing deployment.

## 0.1.0

The first version under the name exitwarden. It starts from
[pi-hy2](https://github.com/1439616687/pi-hy2) 1.3.4; the entries below are the differences from
it. For the history before that, see pi-hy2.

**Changed**

- **Name.** The command, the Python package, the systemd units (`exitwarden-web`,
  `exitwarden-sub-update`, `exitwarden-guard`, `exitwarden-killswitch`), the directories
  (`/opt/exitwarden`, `/etc/exitwarden`, `/var/log/exitwarden`) and the environment variables
  (`EXITWARDEN_DIR`, `EXITWARDEN_LOG_DIR`, `EXITWARDEN_LOG_LEVEL`) carry the name exitwarden.
- **License.** exitwarden is released under the MIT License.

**New**

- **Kill switch** (off by default): blocks non-local traffic while the exit node does not answer,
  while mihomo is not running, and when no node is usable. See the section above.
- **AUTO as the exit**: the node list has an AUTO entry that selects the url-test group, so the
  fastest node is used and changes by itself.
- **Cloudflare Tunnel coexistence** (off by default): with the switch on, the config carries
  `hosts` entries and always-direct ranges for the cloudflared edge, so a tunnel on the same host
  keeps its connection next to the TUN.
- **Import from pi-hy2.** `exitwarden import-pihy2` takes over the state file of a pi-hy2
  installation, and the wizard offers it on a host that has one. See "Coming from pi-hy2".
- The panel has controls for opening only the proxy port to the LAN (`allow_lan`) and for the TCP
  keep-alive idle time.

**Fixed**

- **Backup and restore.** The panel's backup file is the state itself and restores to what was
  saved. A file that is not a backup is refused and the state stays untouched. A restore keeps the
  panel's port, address and password when a password is set, keeps the controller secret, and
  leaves the previous state in `state.json.pre-restore`. A panel password that a backup holds as
  plain text is stored as a hash.
- **Subscription refresh.** Nodes that are still offered keep their id, so chained exits, rules
  that name a node and the selected exit survive a refresh.
- **Fetching behind fake-ip.** Subscription, mirror and webhook requests look up the real address
  through mihomo when the system resolver returns a fake-ip placeholder, then validate and pin it.
  Saving settings checks the mirror only when it is being changed.
- **Applying with an entry mihomo rejects.** That node or rule is left out and named in the
  result; the rest is applied. Validation uses mihomo's home directory, so geodata is not
  downloaded again for each check.
- **Rule lines.** A comma in a node name is replaced, numbered names cannot collide, a rule value
  with a comma or whitespace is refused when saving, control characters are escaped in the YAML,
  `PASS-RULE` is a reserved name, and an IPv4-mapped IPv6 address gets `/128`.
- **Share links.** SIP002 links with `/` after the port, the Hysteria 2 port list in the
  authority, VLESS links without `type`, and the `tls` flag of v2ray-plugin are read correctly; a
  TCP transport with an HTTP header disguise is refused.
- **Clash YAML subscriptions.** Escape sequences in double quotes are decoded, and unquoted values
  that look like numbers (`0123456`, `12e4`) keep their text where a string is expected.
- **Panel security.** A request whose `Origin` names no host is treated as cross-site. The panel
  password is stored as a salted PBKDF2 hash. State loaded from disk or a restore has its value
  types cleaned, which also closes a script injection through the subscription count. Static files
  are served from the `web` directory only.
- **UDP with a chained exit.** A chained SOCKS5 exit is rendered with `udp: false`, so its UDP
  takes the `NETWORK,udp` rule like that of an HTTP exit.
- **DNS and LAN.** Names that leave through `DIRECT` are resolved by the domestic resolvers
  (`direct-nameserver`). With the proxy port open to the LAN, only private client addresses are
  accepted (`lan-allowed-ips`).
- **Webhook.** The query string of the URL is sent, and the `Host` header carries a non-default
  port.
- **Smaller things.** A restarted mihomo counts as started only if it is still running 1.5 s
  later; `exitwarden restore --apply` exits non-zero when applying fails; the wizard no longer
  prints a password you typed; the rule preview follows the policy you select.
- **Wizard.** Running the wizard again keeps the bandwidth, the fallback policy and the gateway
  mode: each prompt shows the current value, and Enter keeps it.
- **Tests.** `test_smoke.py` runs entirely in a private temporary directory and answers host
  commands itself, so it can be run as any user without touching the machine.
