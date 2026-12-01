# Changelog

The releases of exitwarden, newest first. Each entry lists what changed for someone who
uses or deploys it.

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
