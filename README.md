# exitwarden

exitwarden deploys and manages a [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta)
transparent proxy gateway on a Raspberry Pi or another Linux host: the traffic of the host, and
optionally of the devices behind it, leaves through a proxy node. It is derived from pi-hy2; see
[Origin and license](#origin-and-license).

A node can be hysteria2, vless, vmess, trojan, shadowsocks or tuic. You do not carry out the setup
steps or write a config file by hand: a wizard asks a few questions, takes the node links you
paste, and deploys everything. After that, nodes and routing rules are managed in a web panel. The
panel's interface is in Chinese; where this README names a tab, a button or a setting, it gives
the on-screen text in parentheses the first time.

Underneath, mihomo runs in TUN mode with fake-ip DNS: names are answered on the host, so DNS does
not depend on the node forwarding UDP and does not stall when that forwarding is unreliable.
[`docs/manual-setup.md`](docs/manual-setup.md) explains the mechanism and goes through the same
setup by hand, step by step.

---

## Features

- **Deployment wizard**: prepares the TUN device, downloads mihomo, generates and validates the
  config, installs the services and enables them at boot, and verifies the exit IP, prompting you
  at each step.
- **Several protocols, read from what you paste**: hysteria2, vless, vmess, trojan, shadowsocks
  and tuic. Paste share links, or the base64 content of a subscription; the protocol is detected
  and the fields are extracted, including REALITY, the WebSocket and gRPC transports, obfuscation
  and port hopping.
- **Subscriptions that update themselves**: enter a subscription URL; its content can be a list
  of links, base64 or Clash YAML. A systemd timer fetches the subscriptions on a schedule, and
  the request is routed by mihomo like the rest of the host's traffic. "Update all" (全部更新) in
  the panel fetches them on demand. An update takes effect as soon as it is fetched.
- **Routing presets**: ready-made rules that a tick switches on: ad blocking; mainland China
  direct; streaming, Telegram and Google through the proxy; Apple's China services direct. They
  are built on GEOSITE and GEOIP.
- **Gateway mode**: one switch (开启全屋网关模式) lets the phones, TVs and computers on the local
  network use the proxy as well. Enter `<host-ip>:7890` as the proxy on a device, or point the
  device's gateway and DNS at the host (IP forwarding is switched on automatically).
- **Traffic view**: the panel shows the current up and down speed, the active connections and the
  recent log, and can close all connections at once.
- **Node management**: add, edit and delete nodes in the panel, reorder them by dragging, test
  their latency, and click a node to make it the selected exit, without a restart where possible.
- **Routing rules**: choose which domains and IP addresses go direct and which go through the
  proxy. **Wildcards are supported** (`*.cn`, `github.com`, `1.2.3.0/24`), and the rule type is
  detected from the value. Private ranges are always direct, **so SSH from the local network
  keeps working**.
- **Chained exit (residential exit)**: on the Nodes tab (节点), "+ Chained exit" (+ 链式代理)
  opens a form for an HTTP or SOCKS5 residential proxy and a front node that is reachable from
  mainland China. Traffic then leaves along `front node -> residential exit`, with a cleaner IP
  address. A residential proxy of this kind cannot be reached directly from mainland China, so it
  can only serve as an exit behind a front node. Underneath this is mihomo's `dialer-proxy`.
- **Settings in the panel**: default bandwidth, TUN stack, log level, DNS, fake-ip range, download
  mirror and more.
- **Self-test, restore defaults, uninstall**: on the panel's Tools tab (工具) or from the command
  line. The **self-test** checks installation, services, config, nodes and exit one by one.
  **Restore defaults** puts the settings back to their defaults and leaves nodes, subscriptions,
  rules and the panel password as they are. **Uninstall** stops the services and removes their
  start at boot and the gateway forwarding setting; with `--purge` it also removes the binary,
  the config and the state.
- **Panel**: the management panel (its interface is in Chinese) is installed with the deployment
  and opens in the browser of a phone or a computer. It is protected by an access password, which
  the wizard always sets, by a limit on failed logins, and by login tokens that expire.
- **Robust and safe**: the first deployment does not depend on downloading geodata, so it works
  out of the box. A download of the pinned mihomo release (arm64 and amd64) is verified against
  its SHA-256, and the binary is put in place atomically. The files that hold secrets and
  passwords have mode `600`.
- **No dependencies**: the Python standard library and the single mihomo binary; no pip, no
  Docker.
- **Kill switch** (optional): blocks all traffic except local-network traffic while the exit node
  does not answer or mihomo is not running, and lifts the block by itself when the node is back.
  See the "Kill switch" section below.

---

## Quick start

On the host, as root:

```bash
# in a copy of this repository (cloned, or unpacked from an archive)
sudo bash install.sh
```

The wizard takes you through these steps:

1. **Paste node links**, one per line and as many as you like. They are parsed and shown for you
   to confirm.
2. Enter the **default bandwidth** (close to the real speed of your line).
3. Optionally add a few **direct or proxy rules**.
4. Choose the **panel's port and access password**.
5. The wizard then installs and verifies everything by itself, and prints the exit IP and the
   panel's address.

When it has finished, open `http://<host-ip>:8088` in a browser to reach the panel (8088 is the
default port). From then on Docker, apt, curl, Claude Code and the other programs on the host all
go through the node, with no proxy settings of their own.

> The first run downloads mihomo straight from GitHub, which can be slow. If the latest release
> cannot be fetched, the pinned release is used instead. A download mirror can be given to the
> wizard, and later in the panel's settings.

---

## Management panel

| Tab | What you can do there |
|-----|-----------------------|
| **Nodes** (节点) | Manage subscriptions (add, delete, update, automatic update interval); add nodes of any supported protocol in bulk by pasting links; edit a node in a form; delete; reorder by dragging or with the up and down buttons; test latency; choose the selected exit |
| **Routing rules** (路由分流) | Tick routing presets; add, edit and delete rules (value, type, and direct, proxy or reject); see a live preview of the mihomo rule each one generates; set the fallback policy |
| **Traffic** (流量) | Current up and down speed, the list of active connections, the recent log, a button that closes all connections |
| **Settings** (设置) | Default bandwidth, mixed port, TUN stack, log level, IPv6, gateway mode, DNS, fake-ip range, download mirror, the panel's port and password |
| **Tools** (工具) | Preview the config that would be generated, export the node links, restart or stop mihomo, **self-test**, **restore defaults**, **uninstall** (optionally with purge) |

After changing anything, press **"Apply and restart"** (应用配置并重启) at the top right to put it
into effect. The config is checked with `mihomo -t` first, and one that fails the check **does not
replace** the config in use.

---

## Command line

After installation the `exitwarden` command is available:

```bash
exitwarden install            # deployment wizard; on a deployed host it starts with a menu (wizard, self-test, status, restore defaults, uninstall)
exitwarden add 'hy2://...'    # add a node from a link (or from a pipe: echo LINK | exitwarden add)
exitwarden add 'hy2://...' --apply   # add it and apply right away
exitwarden sub add 'https://...' --name NAME --apply   # add a subscription (updated on a schedule)
exitwarden sub update all --apply    # update every subscription right away
exitwarden sub list                  # list the subscriptions
exitwarden status --ip        # service status and the exit IP
exitwarden apply              # generate the config again and apply it
exitwarden config             # print the mihomo config that would be generated (secrets redacted)
exitwarden settings           # list the settings with their values and what each one does
exitwarden settings NAME      # show one setting, the values it takes and its default
exitwarden settings NAME VALUE   # change one (a list is comma-separated); exitwarden apply puts it into effect
exitwarden restart            # restart mihomo
exitwarden web --port 8088    # run the panel in the foreground (systemd normally runs it)
exitwarden selftest           # self-test of the deployment: installation, services, config, exit (--quick skips the exit IP probe)
exitwarden logs -n 200        # show exitwarden's own log, for tracing errors (filters: --grep, --level)
exitwarden restore-defaults   # settings back to their defaults; nodes, subscriptions, rules and the panel password stay (--apply applies at once)
exitwarden backup > bak.json  # export the whole state: nodes, subscriptions, rules, settings (node passwords in plain text, keep it safe)
exitwarden restore bak.json --apply   # restore from a backup (cleaned, then written over the state); --apply applies at once
exitwarden update             # install mihomo again if its binary is missing or does not run (--code also updates exitwarden's code; /opt/exitwarden must be a git checkout)
exitwarden uninstall          # uninstall (--purge also deletes the binary, the config and the state in /etc/exitwarden)
exitwarden guard --once       # kill switch: check the exit node once and print the gate's position
exitwarden import-pihy2       # take over the state of a pi-hy2 installation (--apply applies it)
```

---

## Writing routing rules

On the Routing rules tab, each rule takes a **value** (值) and a **policy** (策略): proxy (代理),
direct (直连) or reject (拦截). The type (类型) can stay on "detect automatically" (自动判别):

| What you enter | Detected as | Meaning |
|----------------|-------------|---------|
| `*.cn` or `.cn` | `DOMAIN-SUFFIX,cn` | Every `.cn` domain |
| `github.com` | `DOMAIN-SUFFIX,github.com` | github.com and its subdomains |
| `netflix` | `DOMAIN-KEYWORD,netflix` | Domains that contain the keyword |
| `ex*ple.com` | `DOMAIN-WILDCARD,ex*ple.com` | Wildcard match |
| `1.2.3.0/24` | `IP-CIDR,1.2.3.0/24` | An IP range |
| `CN` (with the type GEOIP) | `GEOIP,CN` | Mainland China IP addresses (needs geodata, see below) |

The built-in default is that **`.cn` domains go direct and everything else goes through the
proxy**. It deliberately has no GEOIP rule, so that the first deployment works out of the box
without downloading geodata. For fuller coverage of mainland China addresses, add a rule with the
value `CN`, the type GEOIP and the policy direct in the panel **once the deployment is finished**:
mihomo is running by then, and the geodata is downloaded through the proxy automatically. Private
ranges (`192.168/16`, `10/8`, `172.16/12` and others) are always direct, so SSH and access from
the local network are not affected.

---

## Chained exit (residential exit)

A chained exit gives you an exit with **a residential IP address in another country**, which is
cleaner and less likely to trip risk controls. A residential HTTP or SOCKS5 proxy of this kind
**cannot be reached directly from mainland China**, so it is used behind another node. On the
Nodes tab, press **"+ Chained exit"** and fill in the form:

1. Choose the **type** (类型), SOCKS5 or HTTP, and enter the residential proxy's **server**
   (服务器), **port** (端口), **user name** (用户名) and **password** (密码). The last two can
   stay empty when the proxy needs no authentication.
2. Choose the **front node** (前置代理), which is required: an ordinary node (hy2, vless, ...)
   that is reachable from mainland China. The residential proxy is reached through it.
3. Once it is added, its entry in the node list carries a tag with the front node's name
   (链式→ and the name). Click the dot in front of the entry to make it the selected exit.

The traffic path is:

```
host -> front node (reachable from mainland China) -> residential exit (abroad) -> internet
```

Only a node that is not itself chained can be chosen as the front node, which rules out loops.
When the front node is deleted, the chained exit is left out of the config, so no broken config
is written.

> A chained exit has no share-link format, so **"Export node links" (导出节点链接) skips it**; add,
> edit and delete chained exits in the panel's forms. Underneath this is mihomo's
> [`dialer-proxy`](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/).

---

## Kill switch

Off by default. Switch it on in the kill switch group (断网保护) of the Settings tab, save the
settings, then use "Apply and restart".

It covers three situations in which traffic could otherwise leave with the host's own address:

- **The exit node does not answer.** A watchdog (the `exitwarden-guard` service) has mihomo fetch
  a test URL through the current exit node every 30 seconds (configurable). After two failed
  checks in a row, every connection that is not local-network traffic is rejected, including
  traffic your rules send direct. The first check that succeeds lifts the block. The panel, SSH
  and the other devices on the local network stay reachable throughout.
- **mihomo is not running** (stopped, restarting during an apply, crashed, or not started yet
  during boot). An nftables table accepts packets to non-local addresses only when they enter the
  tunnel device or come from mihomo itself, and rejects the rest. The one exception is NTP, so
  that a Pi without a battery-backed clock can set its time before the proxy connects. This part
  needs the `nft` command; where it is missing, applying says so and the other two parts still
  work. It has its own switch.
- **There is no usable node.** The config then ends in `MATCH,REJECT` instead of `MATCH,DIRECT`,
  and the node selector has no `DIRECT` entry.

How the first part works: the rendered config puts the rule `MATCH,KILL-SWITCH` directly after the
always-direct rules for local networks. `KILL-SWITCH` is a selector with the members `REJECT` and
`PASS`. mihomo skips a rule whose policy resolves to `PASS`, so the rule does nothing while `PASS`
is selected and ends every connection while `REJECT` is selected. The watchdog moves the selector
through mihomo's controller; its probes go straight through the node, not through the rules, so
the node is still tested while traffic is blocked. mihomo starts with `REJECT` selected the first
time and remembers the selection afterwards.

Things to know:

- "Local network" means the private, link-local and CGNAT ranges that are always direct.
- With Cloudflare Tunnel coexistence switched on, the tunnel keeps its connection in every state:
  the cloudflared edge ranges stay direct while the exit node does not answer, and the firewall
  lets the tunnel's port (7844) on those ranges through while mihomo is not running.
- In gateway mode the same holds for the devices that use this host as their gateway: what the
  host would forward for them is blocked too.
- While traffic is blocked nothing leaves the host, a webhook call included. The webhook is called
  when the outage ends and says how long it lasted. Each webhook call posts a JSON object with
  `title`, `message` and `event`: `kill_switch` for this report, `subscription` for a subscription
  update that failed.
- With the firewall part on, the host has no internet access of its own while mihomo is stopped.
  `exitwarden update` cannot download in that state; switch the kill switch off first.
- Remote access that needs the internet itself (Tailscale, WireGuard to a public peer, a Cloudflare
  Tunnel without coexistence) is cut while mihomo is not running.
- `exitwarden status` shows the gate, the watchdog and the firewall unit;
  `exitwarden guard --once` runs one check by hand; the self-test has a "Kill switch" line.

---

## Project layout

```
LICENSE               MIT License
install.sh            bootstrap script: copies the project to /opt/exitwarden and starts the wizard
exitwarden/
  parser.py           share links and subscriptions to nodes, and nodes back to share links
  values.py           lenient conversions of stored and received values
  yaml_out.py         the dependency-free YAML writer for mihomo's config.yaml
  rules.py            routing rules as mihomo rule lines, the always-direct ranges, the presets
  proxies.py          nodes as mihomo proxies: a builder per protocol, transports, UDP, names
  settings.py         every setting: its kind, default and description; cleaning and validation
  config_gen.py       assembles mihomo's config.yaml from the nodes, the rules and the settings
  store.py            the persisted state (/etc/exitwarden/state.json)
  paths.py            the fixed locations exitwarden uses on the host
  host.py             running commands and controlling services
  controller.py       mihomo's controller API
  net.py              outbound HTTP that cannot be pointed at the local network
  notify.py           alerts: the log, and the webhook when one is set
  mihomo.py           the mihomo binary and its config file
  subscription.py     fetching subscriptions
  killswitch.py       the kill switch outside the mihomo config: firewall table and watchdog unit
  backup.py           backup, restore, and taking over a pi-hy2 state
  deploy.py           the systemd units and the subscription timer, uninstalling, updating
  health.py           what can be observed about a deployment: conflicts, exit IP, self-test
  apply.py            rendering, checking and applying a config
  guard.py            kill switch watchdog (checks the exit node, opens and closes the gate)
  wizard.py           interactive command-line wizard
  webui.py            the panel's HTTP server: login, cross-site guard, static files, routes
  api_state.py        panel API: state, status, config preview, export, backup, restore
  api_nodes.py        panel API: nodes, the selected exit, latency, subscriptions
  api_settings.py     panel API: routing rules, settings, panel access
  api_ops.py          panel API: apply, service, traffic, logs, self-test, defaults, uninstall
  log.py              logging shared by the command line, the panel and the services
  yaml_lite.py        reader for the YAML of Clash subscriptions
  __main__.py         command-line entry point (python3 -m exitwarden)
web/                  the panel's front end (plain HTML, CSS and JavaScript, no framework)
tests/                offline regression suite: unittest modules, with their harness in support.py
tests/netlab/         network lab: exitwarden against a real mihomo in network namespaces
docs/manual-setup.md  the same setup done by hand, step by step, with the mechanism explained
```

At run time, mihomo is at `/usr/local/bin/mihomo`, its config at `/etc/mihomo/config.yaml`, and
exitwarden's state at `/etc/exitwarden/state.json`. The state is the single source of all nodes,
rules and settings; the config is generated from it.

`state.json` carries the number of its format (`version`); a state of an older format is upgraded
when it is loaded or restored. A state that a newer exitwarden wrote is left as it is: the
commands and the panel refuse to use it, and a backup of it is not restored. When parts of a
state cannot be used (after a hand edit, for example), only those parts are replaced or dropped,
the file as it was is kept as `state.json.before-repair` (`.before-repair.1` and so on for later
repairs), and the log names what was repaired. A file that is not JSON, or not a JSON object, is
renamed to `state.json.bad` and a fresh state is used.

---

## Troubleshooting

| Symptom | What to do |
|---------|------------|
| The exit IP is not in the node's region | Look at the config with "Preview the generated config" (预览生成的配置) on the Tools tab, and at the log with `exitwarden status`; make sure the node itself works |
| The log reports a certificate error | Edit the node (编辑), tick "Skip certificate verification" (跳过证书校验), and apply the config |
| TUN does not come up / operation not supported | On the Settings tab, change the TUN stack (TUN 协议栈) to `gvisor`, and apply the config |
| Downloading mihomo is too slow or fails | Give the wizard a download mirror when it asks (the Settings tab holds the same value as "GitHub download mirror prefix", GitHub 下载镜像前缀), or put the binary at `/usr/local/bin/mihomo` yourself and run `exitwarden install` again |
| You want to change the panel password, or forgot it | On the Settings tab under "Panel access" (面板访问), type the password you want and save. To remove the password, set the listen address (监听地址) to `127.0.0.1` and tick "Remove password protection" (取消密码保护); the panel then answers on the host itself only. If you are locked out, run `exitwarden install` again, go on with the wizard, and type a password at its panel step |
| The panel does not open | `systemctl status exitwarden-web`; check the port and `<host-ip>` |

For the underlying mechanism and the equivalent steps by hand, see
[`docs/manual-setup.md`](docs/manual-setup.md).

---

## Security notes

The panel can change the host's proxy setup and runs as a root service. For that reason:

- The wizard **always sets an access password**: leave the prompt empty and one is generated and
  shown. **Without a password the panel listens on `127.0.0.1` only** and is not exposed to the
  local network.
- Failed logins are limited in number and delayed, which hinders password guessing, and login
  tokens expire. `state.json` and `config.yaml` are readable by root only (mode `600`).
- mihomo's controller is restricted to the loopback address, and a download mirror must use
  `https`; this guards against SSRF and against a replaced binary. The pinned mihomo release
  (arm64 and amd64) is verified by its SHA-256.

Use exitwarden on a trusted local network only. It is meant for setting up a lawful proxy on
devices that you own.

---

## Development and testing

There are no runtime dependencies. The regression suite is a package of `unittest` modules in
`tests/`, one for each area of the code, and uses only the standard library; when PyYAML is
installed it also cross-checks against PyYAML, and it skips those tests otherwise:

```bash
python3 -m unittest discover -s tests -t .                     # the whole suite
python3 -m unittest discover -s tests -t . -p test_parser.py   # one module
pip install pyyaml                                             # optional, tests only: enables the cross-checks against PyYAML
```

> The suite in `tests/` is the **offline** regression suite for development and does not touch
> the system: its harness, `tests/support.py`, keeps state, logs and temporary files in a private
> scratch directory, points every host location exitwarden uses there (the kernel's
> `/proc/sys/net/ipv4/conf` and `/dev/net/tun` included), and answers the host's commands itself,
> so it can be run as any user.
> `exitwarden selftest` examines a deployment **at run time**: whether this machine has
> everything installed, whether it is running, and whether its config is valid. The two
> complement each other.

`tests/netlab/run.py` is the network lab: it runs exitwarden against the pinned mihomo release
inside network namespaces. The lab is a home network with the machine under test, a second device
and a router, and an internet with sites, resolvers and proxy nodes that writes down where every
request came from. exitwarden is installed there with `install.sh` and the wizard; the scenarios
then check routing, a node of every protocol and transport, the kill switch (a node that stops
answering; mihomo stopped, restarting, crashed; boot), gateway mode, IPv6, Cloudflare Tunnel
coexistence, chained exits, subscriptions, the panel in a headless Chromium, uninstalling and the
takeover from pi-hy2.

```bash
python3 tests/netlab/run.py            # every scenario, about five minutes
python3 tests/netlab/run.py --list     # the scenario names, in run order
python3 tests/netlab/run.py NAME ...   # only these
```

A scenario is a function in one of the modules `tests/netlab/scen_*.py`, one per area (configs
checked by mihomo, deployment, kill switch, network, panel), registered with
`@scenario(order=N)`; the scenarios run in the order of those numbers. The helpers they share are
in `tests/netlab/common.py`.

Run it as an unprivileged user on Linux. It needs user namespaces and the commands `unshare`,
`nsenter`, `ip`, `nft` and `openssl`, and it downloads mihomo once into `.netlab/`. The panel
scenario uses Chromium or Chrome when one is installed and is skipped otherwise. Everything the
lab sets up lives in namespaces of its own and is gone when it ends; the host's network, firewall
and files are not touched. A weakness that the lab demonstrates and the code does not close yet
is printed as a `gap` line.

CI is defined in [`.github/workflows/test.yml`](.github/workflows/test.yml): it runs the
regression suite on Python 3.13 and, in the official python:3.9 image, on 3.9, the panel's Node
tests and browser check, and the network lab.

---

## Coming from pi-hy2

exitwarden and pi-hy2 manage the same mihomo service, so a host runs one of them. To move a host
over with its nodes, subscriptions, rules and settings:

```bash
sudo pihy2 uninstall      # without --purge: /etc/pihy2/state.json and the mihomo binary stay
sudo bash install.sh      # in a copy of this repository; the wizard offers to import that state
```

Between the two commands mihomo is stopped and the host's traffic leaves directly. The wizard
shows the imported values at each step, and Enter keeps them; the panel then answers on the port
it had under pi-hy2, with the same password. While pi-hy2 is still installed the wizard stops and
says so.

`exitwarden import-pihy2 [FILE]` does the import on its own, from `/etc/pihy2/state.json` or from
the state file or panel backup you name, and `--apply` applies the result where exitwarden is
deployed. The pi-hy2 file is only read. An exitwarden that already has a panel password keeps its
panel access, and the state it had is left in `state.json.pre-restore`.

---

## Origin and license

exitwarden is derived from [pi-hy2](https://github.com/1439616687/pi-hy2) by 1439616687, with the
author's permission, and is released under the [MIT License](LICENSE).

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
