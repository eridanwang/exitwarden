# exitwarden

exitwarden deploys and manages a [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta)
transparent proxy gateway on a Raspberry Pi or another Linux host: the traffic of the host, and
optionally of the devices behind it, leaves through a proxy node. It is derived from pi-hy2; see
[Origin and license](#origin-and-license).

Its purpose is a gateway that does not give away the host's real IP address, while the local
network stays reachable. With the kill switch on, which the wizard suggests, traffic is blocked
instead of leaving directly while the exit node does not answer, while mihomo restarts or is
stopped, and while the host boots. IPv6 that is not proxied is rejected, mihomo's own DNS queries
follow the routing rules, UDP that an exit cannot carry does not go direct, the devices that use
the host as their gateway are never forwarded around the proxy, and an apply that would send
traffic direct because mihomo rejects a node or a rule is refused. What leaves directly is what a
setting allows: rules with the policy direct, address ranges that bypass the proxy, NTP while
mihomo is not running, a Cloudflare Tunnel's connection to its edge, and a kill switch that you
pause.

A node can be hysteria2, vless, vmess, trojan, shadowsocks or tuic, or an HTTP or SOCKS5 exit
chained behind one of them. You do not carry out the setup steps or write a config file by hand:
a wizard asks a few questions, takes the share links or the subscription you give it, and deploys
everything. After that, nodes, routing rules and settings are managed in a web panel or on the
command line. The panel's interface is in Chinese; where this README names a tab, a button or a
setting, it gives the on-screen text in parentheses.

Underneath, mihomo runs in TUN mode with fake-ip DNS: names are answered on the host, so DNS does
not depend on the node forwarding UDP and does not stall when that forwarding is unreliable. An
nftables table of exitwarden's own holds the rules that keep traffic from leaving outside the
proxy. [`docs/manual-setup.md`](docs/manual-setup.md) explains the mechanism and goes through a
minimal version of the setup by hand, step by step.

---

## Features

- **Deployment wizard**: prepares the TUN device, installs mihomo, generates and checks the
  config, installs the services and enables them at boot, and verifies the exit IP, prompting you
  at each step. It takes over a pi-hy2 installation in place, and deploys a backup without its
  questions.
- **Several protocols, read from what you paste**: hysteria2, vless, vmess, trojan, shadowsocks and
  tuic, from share links, the base64 content of a subscription, or Clash YAML. The protocol is
  detected and the fields are extracted, including REALITY, the WebSocket, HTTPUpgrade, gRPC,
  HTTP/2, xhttp and HTTP-header transports, obfuscation and port hopping. A node that the panel
  adds or edits is checked for what its protocol needs before it is saved.
- **Subscriptions that update themselves** on a timer, through the proxy. Your edits of a
  subscription's node survive its refreshes, and the traffic and expiry that the provider reports
  are shown.
- **Routing rules** with wildcards and automatic type detection, ready-made presets, rules that
  send a domain through a node of your choice, and a rule tester that shows which rule a
  connection matches.
- **Gateway mode**: the phones, TVs and computers on the local network can use the proxy as well.
- **Chained exit (residential exit)**: an HTTP or SOCKS5 exit that is reached through a front node.
- **Kill switch**: blocks all traffic except local-network traffic while the exit node does not
  answer, while the exit IP is outside the addresses you expect, or while mihomo is not running,
  and lifts the block by itself. It can switch to another node first, and it can be paused.
- **Leak protection**: the IPv6 guard, the gateway guard, DNS for the local network's names, UDP
  that an exit cannot carry, checks of the exit IP, and a leak self-test.
- **Applies that keep things running**: a config is checked by mihomo before it is written, loaded
  by a reload that keeps open connections going, and replaced by the last good one when mihomo
  does not come up with it. An item that mihomo rejects costs only that item, unless leaving it
  out would send traffic direct.
- **Management panel** in the browser of a phone or a computer, optionally over HTTPS, protected
  by an access password, login sessions and a limit on failed logins. The **command line** covers
  deploying, applying, every setting, subscriptions, the kill switch and the checks.
- **Alerts** to a webhook, as JSON or in the format of Slack, Discord, Telegram, ntfy, Feishu,
  DingTalk or Bark.
- **Self-test, leak self-test, config diff, backup and restore, restore defaults, uninstall**, on
  the panel's Tools tab (工具) or on the command line.
- **No dependencies**: the Python standard library and the single mihomo binary; no pip, no
  Docker. The pinned mihomo release is verified by its SHA-256, and the services run sandboxed.

---

## Requirements

- A Linux host with systemd, the TUN driver (`/dev/net/tun`) and root access. A Raspberry Pi with
  Raspberry Pi OS is the main target: the unit tests and the network lab run on a Raspberry Pi 5
  with Raspberry Pi OS based on Debian 13 (arm64, Python 3.13, nftables 1.1).
  [`docs/hardware-checklist.md`](docs/hardware-checklist.md) lists what only real hardware shows.
- Python 3.9 or later. install.sh installs `python3` with apt when there is none.
- The `nft` command (nftables), for the firewall layer. install.sh installs `nftables` with apt
  when there is none. Without it applying says so: the kill switch's watchdog still works, but
  nothing keeps traffic from leaving while mihomo is not running, and the IPv6 guard and the
  gateway guard are missing.
- The `openssl` command, for HTTPS in the panel.
- mihomo, which the wizard downloads: v1.19.27 for arm64, amd64, armv7, armv6 or 386, checked
  against its built-in SHA-256. A binary that you place at `/usr/local/bin/mihomo` yourself is
  used as it is.

---

## Quick start

Get the code onto the host in one of two ways, then run install.sh as root.

**A release archive.** From the repository's Releases page, download `exitwarden-<version>.tar.gz`
and `SHA256SUMS` into one directory, and there:

```bash
sha256sum -c SHA256SUMS                   # must print: exitwarden-<version>.tar.gz: OK
tar -xzf exitwarden-<version>.tar.gz
cd exitwarden-<version>
sudo bash install.sh
```

**A clone of the repository**, with the address that the repository's Code button shows:

```bash
sudo apt install -y git                   # when git is missing
git clone <repository-address> exitwarden
cd exitwarden
sudo bash install.sh
```

install.sh checks for `python3` and `nft` and installs what is missing with apt, copies the
project to `/opt/exitwarden`, creates the `exitwarden` command and starts the wizard. The
directory that you ran it from is not used afterwards: delete it, or keep the clone to update with
`git pull` (see [Updating](#updating-exitwarden-and-mihomo)). The wizard takes you through these
steps:

1. **Nodes**: a subscription URL, share links (one per line, as many as you like), or both. The
   links are parsed and shown for you to confirm. When there is a link to start with, the
   subscription is fetched through the proxy once mihomo runs; when it is the only source, the
   wizard says that its first fetch goes out directly from this host, and asks first.
2. **Default bandwidth** of the hysteria2 nodes whose links name none, close to the real speed of
   your line.
3. **Routing**: rules of your own, the fallback policy, gateway mode, and the kill switch, which is
   on by default on a first installation.
4. **The panel's port and access password**. A password that you type has at least 10 characters;
   Enter generates one of 16.
5. **Deployment**: the TUN device; mihomo, for which a download mirror can be given; the config,
   generated and checked by mihomo; the services, installed and enabled at boot; mihomo started.
6. **Verification**: the services and the exit IP.

At the end the wizard prints the panel's address, the certificate's fingerprint when the panel
serves HTTPS, and a generated password. Open `http://<host-ip>:8088` in a browser to reach the
panel (8088 is the default port). From then on Docker, apt, curl, Claude Code and the other
programs on the host all go through the node, with no proxy settings of their own.

On a host where exitwarden is deployed, `exitwarden install` starts with a menu: go on with the
wizard (each step shows the current value, and Enter keeps it), run the self-test, show the status
and the panel's address, restore the default settings, uninstall, or quit.

`sudo bash install.sh --from-backup FILE`, or `exitwarden install --from-backup FILE`, deploys the
state of a backup without the wizard's questions, after one confirmation that `--yes` skips. The
panel keeps the backup's password, or this host's, and otherwise gets a generated one that is
printed.

> The first run downloads the pinned mihomo release straight from GitHub and checks it against the
> built-in SHA-256. No proxy runs yet at that point, so GitHub sees this host's own address; the
> wizard says so, and a binary placed at `/usr/local/bin/mihomo` beforehand is used instead. A
> download mirror can be given to the wizard, and later in the settings; what it delivers is
> checked against the same SHA-256.

---

## Management panel

The bar at the top shows whether mihomo runs, the exit IP and, with the kill switch on, its gate:
open (放行), blocked (已断网) or paused (已暂停). A banner under it warns about the host: a DNS
service on port 53, a WireGuard or Tailscale tunnel, or cloudflared without Cloudflare Tunnel
coexistence.

| Tab | What you can do there |
|-----|-----------------------|
| **Nodes** (节点) | Subscriptions (订阅): add one (+ 添加订阅), update one (更新) or all (全部更新), delete one, set the hours between automatic updates (自动更新间隔); a subscription's card shows its node count, its last update, the traffic and expiry that the provider reports, and why its last update failed. Nodes: add nodes of any supported protocol by pasting links (+ 添加节点), add a chained exit (+ 链式代理), test latency (测速), click the dot in front of a node to make it the selected exit (or the AUTO entry, the fastest node), reorder by dragging or with the arrow buttons, edit (编辑) in a form with the fields of the node's protocol, delete (删除). A subscription's node that you edited is marked (本地修改), and (撤销修改) drops your edits |
| **Routing rules** (路由分流) | Tick presets (一键分流预设); add, edit and delete rules (value, type, and a policy: proxy, direct, reject or a node), with a live preview of the mihomo rule each one generates; set the fallback policy (兜底策略); save (保存路由) |
| **Traffic** (流量) | Current up and down speed, totals, the active connections, the recent mihomo log, a button that closes all connections (断开全部连接) |
| **Settings** (设置) | Every setting (see [Settings](#settings)), saved with (保存设置); panel access (面板访问): port, listen address, password, HTTPS and the certificate's fingerprint, saved with (保存面板设置), and a button that ends every session (结束所有会话) |
| **Tools** (工具) | Preview the config (预览生成的配置), export the node links (导出节点链接), show exitwarden's own log (系统日志), restart or stop mihomo, make a new controller secret (更换控制器密钥); the config diff (配置差异); the rule tester (规则测试); the self-test (运行自检), restore defaults (恢复默认设置), download a backup (下载备份) and restore one (从文件恢复); the leak self-test (运行泄漏自检), pausing and resuming the kill switch, and the gate's history (闸门记录); uninstall (卸载 exitwarden), optionally with purge |

A saved change takes effect when you apply: press the button at the top right (应用配置).
The config is checked with `mihomo -t` first, and one that fails the check **does not replace**
the config in use. mihomo then loads the config with a reload through its controller, which keeps
open connections going; despite the button's label it is restarted only when it does not run or
runs a config that was never loaded, when the controller's address or secret changes, or when the
reload fails. When mihomo is not up 30 seconds later (its controller answers and its TUN device
exists), the last good config is put back, mihomo is restarted with it, and the apply reports a
failure with mihomo's log. One apply runs at a time, whether it comes from the panel, the command
line or the subscription timer; another one waits for up to 120 seconds.

---

## Command line

After installation the `exitwarden` command is available; run it as root. `exitwarden --help`
lists the commands, and `exitwarden COMMAND --help` the options of one.

```bash
# Deploying
exitwarden install                        # the deployment wizard; on a deployed host a menu comes first
exitwarden install --from-backup FILE     # deploy the state of a backup without the questions (--yes: without the confirmation either)
exitwarden wizard                         # the same as install
exitwarden update                         # install the mihomo version exitwarden is tested with (--latest: the latest release)
exitwarden uninstall                      # uninstall; the state in /etc/exitwarden stays (--purge: delete it too, with the code, the command and what exitwarden installed of mihomo)
exitwarden import-pihy2 [FILE]            # take over the state of a pi-hy2 installation (--apply: apply it at once)

# Running
exitwarden status                         # services, nodes, the selected exit, the panel's address, the kill switch, mihomo's recent log (--ip: look the exit IP up)
exitwarden apply                          # render, check and apply the config (--no-restart: write it without loading it into mihomo)
exitwarden restart | start | stop         # control the mihomo service
exitwarden rotate-secret                  # a new controller secret, applied (mihomo restarts; panel sessions stay)
exitwarden web                            # the panel in the foreground; the exitwarden-web service runs it (--port PORT, --bind ADDRESS)
exitwarden version                        # print the version

# Nodes, subscriptions and settings
exitwarden add 'hy2://...'                # add nodes from a link, or from standard input: echo LINK | exitwarden add (--apply: apply at once)
exitwarden sub list                       # the subscriptions, with node count, last update, traffic and expiry
exitwarden sub add URL --name NAME        # add a subscription and fetch it (--apply)
exitwarden sub update [ID]                # update one subscription, or all of them without ID (--apply)
exitwarden sub del ID                     # delete a subscription and its nodes (--keep-nodes: keep the nodes; --apply)
exitwarden settings                       # every setting with its value and what it does
exitwarden settings NAME                  # one setting, the values it takes and its default
exitwarden settings NAME VALUE            # change one; list entries separated by commas, "" for an empty list or text
exitwarden restore-defaults               # the settings back to their defaults (--apply)
exitwarden backup > backup.json           # the whole state as JSON, node passwords in plain text: keep it safe
exitwarden restore backup.json            # replace the state with a backup (--apply)

# Checking
exitwarden selftest                       # self-test of the deployment (--quick: without the exit IP lookup)
exitwarden selftest --leak                # leak self-test: the ways traffic could leave outside the proxy
exitwarden config                         # the config that applying would write, secrets redacted (--with-secrets: not redacted)
exitwarden config --diff                  # its difference from the config on disk, secrets redacted
exitwarden rule-test github.com           # which rule a connection matches first (--udp; --port N, 443 by default)
exitwarden logs                           # exitwarden's own log (-n N: lines from the end, 200 by default, 0 for all; --grep TEXT; --level LEVEL)

# Kill switch
exitwarden killswitch pause MINUTES       # pause the kill switch for 1 to 1440 minutes
exitwarden killswitch resume              # end a pause at once
exitwarden killswitch history             # the gate's last changes
exitwarden guard --once                   # check the exit node once, move the gate if needed, print the result
exitwarden guard                          # the watchdog itself; the exitwarden-guard service runs it
```

A command that changes the state holds the state lock while it reads, changes and saves it, so it
does not collide with the panel or the subscription timer. Commands exit with status 1 when they
fail: an apply that fails (also through `--apply`), a restore or an update that fails, a value
that is refused; `exitwarden selftest` exits with status 1 when a check fails.
`EXITWARDEN_LOG_LEVEL=debug` in the environment of a command logs more detail.

---

## Settings

`exitwarden settings` lists every setting with its value and what it does; `exitwarden settings
NAME` shows one with the values it takes and its default; `exitwarden settings NAME VALUE` checks
a value and stores it. A switch takes `true` or `false`, a list its entries separated by commas,
and an empty list or text is given as `""`. In the panel the settings are on the Settings tab,
saved with (保存设置), except the presets and the fallback policy, which are on the Routing rules
tab and saved with (保存路由). Both check each value with the same table: an invalid one is
refused with the reason, and nothing is saved. A saved setting takes effect with the next apply.

The tables give each setting as `exitwarden settings` names it, its default as it prints it, and
its label in the panel.

**Settings tab, proxy and bandwidth (代理与带宽)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `default_up` | `20 Mbps` | (默认上行带宽) | Upload bandwidth of a hysteria2 node whose link names none; values above the line's real speed make the connection less stable |
| `default_down` | `100 Mbps` | (默认下行带宽) | Download bandwidth of such a node |
| `mixed_port` | `7890` | (混合代理端口) | Port of the mixed HTTP and SOCKS5 proxy |

**Performance and UDP (性能 / UDP)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `auto_interval` | `300` | (AUTO 测速间隔) | Seconds between the latency tests of the AUTO group |
| `auto_tolerance` | `50` | (AUTO 容差) | Latency difference in ms below which the AUTO group keeps its node |
| `keep_alive_interval` | `30` | (TCP keep-alive 间隔) | TCP keep-alive interval in seconds (0: mihomo's default) |
| `keep_alive_idle` | `600` | (TCP keep-alive 空闲时间) | TCP keep-alive idle time in seconds (0: mihomo's default) |
| `tcp_concurrent` | `true` | (tcp-concurrent) | Dial all addresses of a host at once, for faster TCP connects |
| `disable_proxy_udp` | `false` | (强制 TCP) | Carry TCP only: no UDP through a proxy that has the switch (not hysteria2 or tuic) |

**TUN and log (TUN / 日志)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `tun_stack` | `system` | (TUN 协议栈) | Network stack of the TUN device: `system`, `gvisor` or `mixed` |
| `log_level` | `warning` | (日志级别) | How much mihomo logs: `silent`, `error`, `warning`, `info` or `debug` |
| `ipv6` | `false` | (启用 IPv6) | Proxy IPv6 too; when off, mihomo answers no AAAA queries, and the IPv6 guard, when on, rejects IPv6 |

**Gateway (全屋网关)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `gateway_mode` | `false` | (开启全屋网关模式) | Be the gateway of the devices on the local network: see [Gateway mode](#gateway-mode) |
| `allow_lan` | `false` | (只把代理端口开放给局域网) | Open the mixed proxy port to the devices on the local network, without forwarding |

**Kill switch (断网保护)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `kill_switch` | `false` | (出口节点不可达时阻断外网流量) | Block all non-LAN traffic while the exit node does not answer |
| `kill_switch_interval` | `30` | (检测间隔) | Seconds between checks of the exit node, 5 to 3600 |
| `kill_switch_firewall` | `true` | (mihomo 自身未运行时也阻断直连流量) | Also block direct traffic while mihomo is not running (nftables) |
| `kill_switch_fails` | `2` | (连续失败几次后阻断) | Failed checks in a row before the kill switch blocks, 1 to 20 |
| `kill_switch_allow_ntp` | `true` | (mihomo 未运行时仍放行 NTP 校时) | Let NTP through the kill switch's firewall, so that the clock can be set |
| `kill_switch_probe_urls` | `http://www.gstatic.com/generate_204,http://cp.cloudflare.com/generate_204` | (检测地址) | Test URLs fetched through the exit node; a check fails when none of them answers |
| `kill_switch_failover` | `false` | (当前节点失效时，先切换到其它能用的节点) | When the exit node fails, select another node that answers before blocking |

**Leak protection (防泄漏)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `ipv6_guard` | `true` | (未代理 IPv6 时，拒绝本机与网关设备直连 IPv6 外网) | While IPv6 is not proxied, reject IPv6 to the internet from this host and from gateway devices (nftables) |
| `udp_fallback` | `front` | (出口不支持 UDP 时) | UDP of an exit that cannot carry it: through a node that can (`front`), or dropped (`reject`) |
| `lan_domains` | `lan,home.arpa,localdomain,internal` | (局域网域名) | Domains of the local network: resolved by its resolver, never given fake-ip addresses |
| `lan_dns` | `""` | (局域网 DNS) | The local network's resolver for those domains (empty: the default gateway, when its address is private) |
| `fake_ip_filter` | `*.lan,*.local,+.pool.ntp.org,time.*.com` | (fake-ip 过滤) | Names that get their real addresses instead of fake-ip ones (the LAN domains are added) |
| `hosts` | `""` | (静态解析) | Fixed addresses for names, as `name=address` |
| `route_exclude` | `""` | (绕过代理的网段) | Address ranges that bypass the proxy and are reached with this host's own address |
| `exit_ip_check_minutes` | `10` | (出口 IP 检查间隔) | Minutes between the watchdog's exit IP lookups through the proxy (0: off) |
| `exit_ip_url` | `https://api.ipify.org` | (出口 IP 查询地址) | Service that answers with the exit IP |
| `expected_exit` | `""` | (预期出口) | Addresses or ranges the exit IP must be in; outside them the kill switch blocks (empty: any) |
| `stun_server` | `stun.l.google.com:19302` | (STUN 服务器) | STUN server of the leak self-test's UDP exit check, as `host:port` |

**DNS**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `fake_ip_range` | `198.18.0.1/16` | (fake-ip 网段) | Addresses that fake-ip DNS answers come from |
| `dns_nameservers` | `https://1.1.1.1/dns-query,https://8.8.8.8/dns-query` | (国外 DNS) | DNS servers for the names that go through the proxy |
| `dns_china` | `223.5.5.5,119.29.29.29` | (国内 DNS) | DNS servers for direct traffic and for the addresses of the nodes |
| `tun_dns_hijack` | `any:53` | (TUN DNS 劫持目标) | DNS traffic the TUN device takes over; change or empty it next to Pi-hole or dnsmasq |
| `tun_auto_redirect` | `true` | (启用 nftables auto-redirect) | Redirect traffic into the TUN device with nftables; off next to Docker or firewalld |
| `dns_respect_rules` | `true` | (DNS 解析走代理规则) | Send mihomo's own DNS queries through the routing rules, so that DoH leaves through the proxy |

**Advanced (高级)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `github_mirror` | `""` | (GitHub 下载镜像前缀) | Download mirror prefix for mihomo, an `https://` URL on a public host (empty: straight from GitHub) |
| `external_controller` | `127.0.0.1:9090` | (clash 外部控制器) | Address of mihomo's controller, a loopback address with a port |
| `cloudflared_coexist` | `false` | (Cloudflare Tunnel 共存) | Keep a Cloudflare Tunnel (cloudflared) on this host working next to the TUN device |

**Notifications (通知)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `webhook_url` | `""` | (告警 Webhook) | The URL on a public host that alerts are posted to (empty: off) |
| `webhook_format` | `json` | (格式) | `json`, or the API of `slack`, `discord`, `telegram`, `ntfy`, `feishu`, `dingtalk` or `bark` |
| `webhook_chat_id` | `""` | (Telegram 会话 ID) | The Telegram chat that alerts go to, with the format `telegram` |
| `webhook_events` | `subscription,kill_switch,exit_ip,apply` | (发送这些事件) | The events whose alerts are posted to the webhook |

**Routing rules tab (路由分流)**

| Setting | Default | Label | What it does |
|---------|---------|-------|--------------|
| `presets` | `""` | (一键分流预设) | The enabled routing presets: `ads`, `streaming`, `google`, `telegram`, `apple_cn`, `cn_direct` |
| `final` | `PROXY` | (兜底策略) | Policy for traffic that no rule matches: `PROXY` or `DIRECT` |

Three things are not settings. The controller secret is made when the state is created; a new one
comes from `exitwarden rotate-secret` or (更换控制器密钥). The panel's own access (port, listen
address, password, HTTPS) is set under (面板访问) or by the wizard. The hours between subscription
updates are set on the Nodes tab.

`exitwarden restore-defaults`, or (恢复默认设置), puts every setting back to its default, the
presets, the fallback policy and the kill switch included; nodes, subscriptions, rules, the panel's
access and the controller secret stay.

---

## Writing routing rules

On the Routing rules tab, each rule takes a **value** (值), a **type** (类型) and a **policy**
(策略): proxy (代理), direct (直连), reject (拦截), or a node you choose (指定节点). Rules are
matched from top to bottom, and the first one that matches decides. The type can stay on "detect
automatically" (自动判别):

| What you enter | Detected as | Meaning |
|----------------|-------------|---------|
| `*.cn` or `.cn` | `DOMAIN-SUFFIX,cn` | Every `.cn` domain |
| `github.com` | `DOMAIN-SUFFIX,github.com` | github.com and its subdomains |
| `netflix` | `DOMAIN-KEYWORD,netflix` | Domains that contain the keyword |
| `ex*ple.com` | `DOMAIN-WILDCARD,ex*ple.com` | Wildcard match |
| `1.2.3.0/24` | `IP-CIDR,1.2.3.0/24` | An IP range |
| `CN` (with the type GEOIP) | `GEOIP,CN` | Mainland China IP addresses (needs geodata, see below) |

The other types are chosen explicitly: an exact domain (精确域名), GEOIP, GEOSITE and a process
name (进程名). The preview column (生成规则) shows the mihomo rule that each rule generates, and
says when saving will refuse a value: a value cannot contain a comma, nor whitespace except in a
process name. Rules are saved with (保存路由) and take effect with the next apply.

The built-in default is that **`.cn` domains go direct and everything else goes through the
proxy**. It deliberately has no GEOIP rule, so that the first deployment works out of the box
without downloading geodata. For fuller coverage of mainland China addresses, add a rule with the
value `CN`, the type GEOIP and the policy direct in the panel **once the deployment is finished**:
mihomo is running by then, and the geodata is downloaded through the proxy automatically. Private
ranges (`192.168/16`, `10/8`, `172.16/12` and others) are always direct, so SSH and access from
the local network are not affected.

The presets (一键分流预设) are ready-made rules that a tick switches on, built on GEOSITE and
GEOIP: ad blocking (`ads`), streaming through the proxy (`streaming`), Google through the proxy
(`google`), Telegram through the proxy (`telegram`), Apple's China services direct (`apple_cn`)
and mainland China direct (`cn_direct`). They too need geodata.

The rules of the config come in this order: the always-direct ranges (private, loopback,
link-local and CGNAT ranges, and with IPv6 on their IPv6 counterparts), the ranges of
`route_exclude`, the Cloudflare Tunnel edge with coexistence on, the kill switch's rule, your
rules, the presets, and last the UDP fallback and the fallback policy.

**The rule tester.** `exitwarden rule-test VALUE [--udp] [--port N]`, or (规则测试) on the Tools
tab, goes through the rules of the config that the state renders, the way mihomo matches them, and
shows line by line which rule a connection to a domain name or an IP address matches first, and
the policy that gives. The connection is TCP to port 443 unless you say otherwise. GEOIP and
GEOSITE rules (they need geodata), PROCESS-NAME rules (they need the program that connects) and IP
rules for a name (mihomo would resolve it) are not evaluated: the tester marks them and goes on
with the next line.

---

## Chained exit (residential exit)

A chained exit gives you an exit with **a residential IP address in another country**, which is
cleaner and less likely to trip risk controls. A residential HTTP or SOCKS5 proxy of this kind
**cannot be reached directly from mainland China**, so it is used behind another node. On the
Nodes tab, press **"+ Chained exit"** (+ 链式代理) and fill in the form:

1. Choose the **type** (类型), SOCKS5 or HTTP, and enter the residential proxy's **server**
   (服务器), **port** (端口), **user name** (用户名) and **password** (密码). The last two can
   stay empty when the proxy needs no authentication.
2. Choose the **front node** (前置代理), which is required: an ordinary node (hy2, vless, ...)
   that is reachable from mainland China. The residential proxy is reached through it, so the
   protocol between this host and the front node is the front node's.
3. Once it is added, its entry in the node list carries a tag with the front node's name. Click
   the dot in front of the entry to make it the selected exit.

The traffic path is:

```
host -> front node (reachable from mainland China) -> residential exit (abroad) -> internet
```

Only a node that is not itself chained can be the front node, a node cannot be its own front, and
a node that is the front of another cannot become chained, which rules out loops. When the front
node is deleted, the chained exit is left out of the config, so no broken config is written. A
chained exit carries TCP only; its UDP takes the way that `udp_fallback` sets (see
[Leak protection](#leak-protection)).

> A chained exit has no share-link format, so **"Export node links" (导出节点链接) skips it**; add,
> edit and delete chained exits in the panel's forms. Underneath this is mihomo's
> [`dialer-proxy`](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/).

---

## Gateway mode

Gateway mode (`gateway_mode`, (开启全屋网关模式) on the Settings tab) lets the other devices on the
local network use the proxy as well, in two ways:

- Set the HTTP or SOCKS5 proxy of a device to `<host-ip>:7890`, the mixed port. This is the most
  reliable way, and works at once.
- Make the host the device's gateway and DNS server. The device's traffic then goes through the
  TUN device like the host's own, and its DNS queries are answered by mihomo.

With gateway mode on, the mixed proxy port accepts clients from private addresses; IP forwarding,
loose reverse-path filtering and no ICMP redirects are set, in
`/etc/sysctl.d/99-exitwarden.conf`, once mihomo runs; and the gateway guard keeps the devices'
traffic from being forwarded around mihomo, also while mihomo is stopped and the kill switch is
off. Switching gateway mode off removes that file and leaves the kernel's running values as they
are, since Docker and other software may rely on forwarding. `allow_lan` (只把代理端口开放给局域网)
opens only the proxy port, without forwarding.

A device that takes IPv6 from the router sends its IPv6 to the router, past this host, where no
guard of exitwarden reaches it. Switch IPv6 off on such a device, or in the router's LAN settings.

---

## Subscriptions

A subscription URL can serve share links (one per line), their base64, or Clash YAML. Add one
with (+ 添加订阅) on the Nodes tab, with `exitwarden sub add URL --name NAME --apply`, or in the
wizard. The URL's host must have a public address: a subscription is fetched by a root process,
which refuses to be pointed at the local network.

- The timer `exitwarden-sub-update.timer` runs `exitwarden sub update all --apply` 10 minutes
  after boot and then every 12 hours; the hours between updates (自动更新间隔) are set on the
  Nodes tab, from 1 to 8760. (全部更新), (更新) on a subscription's card and `exitwarden sub
  update [ID] --apply` update at once. A fetch goes through the proxy like the rest of the host's
  traffic, and the config is applied afterwards.
- An update that fails keeps the nodes that the subscription had, shows why on its card, and sends
  a `subscription` alert.
- A node that is still offered keeps its id, so chained exits, rules that name a node and the
  selected exit survive a refresh.
- When you edit a subscription's node in the panel, the fields you changed are recorded, and a
  refresh gives the node your values again. Such a node is marked (本地修改); (撤销修改) drops
  your edits, and the node takes the subscription's values again.
- When the provider sends a `subscription-userinfo` header, the traffic used, the total and the
  expiry are shown on the subscription's card and by `exitwarden sub list`.
- Deleting a subscription deletes its nodes; `exitwarden sub del ID --keep-nodes` keeps them as
  nodes of your own.

---

## Kill switch

Off in a fresh state; the wizard asks, and suggests it on a first installation. Switch it on in the
kill switch group (断网保护) of the Settings tab, or with `exitwarden settings kill_switch true`,
then apply.

It covers four situations in which traffic could otherwise leave with the host's own address:

- **The exit node does not answer.** A watchdog (the `exitwarden-guard` service) has mihomo fetch
  the test URLs (`kill_switch_probe_urls`) through the current exit node every
  `kill_switch_interval` seconds; a check fails when none of them answers. After
  `kill_switch_fails` failed checks in a row, every connection that is not local-network traffic
  is rejected, including traffic your rules send direct. With `kill_switch_failover` on, the
  watchdog first looks for another node that answers and makes it the exit instead. The first
  check that succeeds lifts the block. The panel, SSH and the other devices on the local network
  stay reachable throughout.
- **The exit IP is outside the addresses you expect** (`expected_exit`; see
  [Leak protection](#leak-protection)).
- **mihomo is not running**: stopped, restarting, crashed, or not started yet during boot. The kill
  switch's part of the firewall table accepts packets to non-local addresses only when they enter
  the TUN device, come from mihomo itself or answer a connection, and rejects the rest. NTP is let
  through (`kill_switch_allow_ntp`), so that a Pi without a battery-backed clock can set its time
  before the proxy connects. This part needs the `nft` command, and has a switch of its own
  (`kill_switch_firewall`).
- **There is no usable node.** The config then ends in `MATCH,REJECT` instead of `MATCH,DIRECT`.

How the gate works: the rendered config puts the rule `MATCH,KILL-SWITCH` right after the rules
that send the local network, the ranges of `route_exclude` and the Cloudflare Tunnel edge direct.
`KILL-SWITCH` is a selector with the members `REJECT` and `PASS`. mihomo skips a rule whose policy
resolves to `PASS`, so the rule does nothing while `PASS` is selected and ends every connection
while `REJECT` is selected. The watchdog moves the selector through mihomo's controller; its probes
go straight through the node, not through the rules, so the node is still tested while traffic is
blocked. mihomo starts with `REJECT` selected the first time and remembers the selection
afterwards. With the kill switch on, the node selector has no `DIRECT` entry, so that nothing can
route around the proxy through it.

**Pausing.** `exitwarden killswitch pause MINUTES`, or (暂停) in the block (泄漏自检) of the Tools
tab, pauses the kill switch for 1 to 1440 minutes: the gate opens, and the firewall's kill switch
part lets traffic pass, so traffic may leave directly with the host's address. The firewall ends
the pause on time by itself, also when no process of exitwarden runs; `exitwarden killswitch
resume`, or (恢复), ends it at once, and a reboot loads the full rules. The IPv6 guard and the
gateway guard stay in force during a pause.

**History and status.** `exitwarden killswitch history`, and the gate's history (闸门记录) on the
Tools tab, list the last 100 changes of the gate with their reasons. `exitwarden status` shows the
gate, the watchdog, the firewall unit and a pause; `exitwarden guard --once` runs one check by hand
and prints the gate, the exit, the exit IP when it was looked up, and a move of the gate; the
self-test has a "Kill switch" line, and the panel's top bar shows the gate.

Things to know:

- "Local network" means the private, loopback, link-local, CGNAT and multicast ranges, and the
  ranges of `route_exclude`.
- With Cloudflare Tunnel coexistence on, the tunnel keeps its connection in every state: its port
  on the edge ranges stays direct while the gate is closed, and the firewall lets it through while
  mihomo is not running.
- In gateway mode the same holds for the devices that use this host as their gateway: what the
  host would forward for them is blocked too.
- While traffic is blocked nothing leaves the host, a webhook call included. The `kill_switch`
  alert is sent when the outage ends and says how long it lasted; a failover sends one at once,
  naming both nodes.
- With the firewall part on, the host has no internet access of its own while mihomo is stopped.
  `exitwarden update` cannot download in that state; pause the kill switch first.
- Remote access that needs the internet itself (Tailscale, WireGuard to a public peer, a Cloudflare
  Tunnel without coexistence) is cut while mihomo is not running.
- `exitwarden restore-defaults` switches the kill switch off, with the other settings.

---

## Leak protection

| Risk | What exitwarden does | Setting |
|------|----------------------|---------|
| IPv6 leaves with the host's address while mihomo does not proxy it | The IPv6 guard rejects it | `ipv6_guard`, on |
| A gateway device is forwarded directly while mihomo is stopped and the kill switch is off | The gateway guard forwards only into the TUN device | `gateway_mode` |
| ICMP redirects tell a device to send its traffic around the host | The firewall drops them, and gateway mode switches them off | |
| mihomo's own DNS queries leave directly | They follow the routing rules | `dns_respect_rules`, on |
| The names of the local network go to public resolvers, or get fake-ip addresses and fail | The LAN's resolver answers them, with real addresses | `lan_domains`, `lan_dns` |
| UDP of an exit that cannot carry it falls through to direct | It goes through a node that can carry it, or is dropped | `udp_fallback` |
| An item that mihomo rejects is left out, and its traffic goes direct | The apply is refused | |
| The exit IP changes, or is not one you expect | It is reported, and outside the expected addresses the gate closes | `exit_ip_check_minutes`, `expected_exit` |
| Traffic leaves directly while the node does not answer or mihomo is not running | The kill switch blocks it | `kill_switch` |

The exceptions are yours to make: rules with the policy direct, `route_exclude`, and a paused kill
switch let traffic leave with the host's address; `fake_ip_filter` and `hosts` give names real or
fixed addresses, and connections to them still go through the TUN device and the rules.

**The firewall layer.** The nftables table `inet exitwarden` holds every rule that keeps traffic
from leaving outside the proxy. It has three parts: the kill switch's (`kill_switch` with
`kill_switch_firewall`), the IPv6 guard (`ipv6_guard` while `ipv6` is off) and the gateway guard
(`gateway_mode`). It is loaded whenever one part is wanted, which with the defaults is every
installation that has the `nft` command, and the unit `exitwarden-firewall` loads it at every
boot, before the network comes up. Destinations of the local network, and the ranges of
`route_exclude`, are accepted first; mihomo's own connections carry a routing mark that the
firewall accepts; ICMP redirects from the host are dropped. An apply loads the table before mihomo
loads a config. `nft list table inet exitwarden` shows it.

The table lives beside the rules of other programs, but a program that flushes the whole ruleset
removes it too: `systemctl restart nftables`, for one, loads `/etc/nftables.conf`, which starts
with `flush ruleset`. At boot `exitwarden-firewall` loads the table after `nftables.service` for
that reason. With the kill switch on, its watchdog loads the table again at its next check (30
seconds with the default `kill_switch_interval`) and logs that it did; otherwise `sudo systemctl
restart exitwarden-firewall`, or an apply, loads it again. The leak self-test reports a missing
part.

**IPv6 guard.** While IPv6 is not proxied (`ipv6` off, the default), mihomo answers no AAAA
queries, and the guard rejects the IPv6 packets that this host sends or forwards to anything but
loopback, unique local (fc00::/7), link-local and multicast addresses: a program that connects to
an IPv6 address directly, or a device behind the host. The host's own connections to global IPv6
addresses of its LAN are rejected too; add the LAN's prefix to `route_exclude` to reach them. With
`ipv6` on, IPv6 goes into the TUN device instead, and the guard is not loaded.

**Gateway guard.** In gateway mode, packets that the host forwards to non-local addresses leave
only through the TUN device, also while mihomo is stopped and the kill switch is off: a device
that uses this host as its gateway is never forwarded directly.

**DNS.** The TUN device takes the DNS queries of the host and of gateway devices over
(`tun_dns_hijack`), and mihomo answers them with fake-ip addresses. mihomo's DNS listener is on
`127.0.0.1:1053` only.

- With `dns_respect_rules` on, mihomo's own queries to `dns_nameservers` follow the routing rules,
  so DoH leaves through the proxy and the ISP does not see which resolver is asked. The addresses
  of the nodes are resolved by `dns_china` directly; `dns_china` also resolves the names that leave
  through DIRECT.
- The names under `lan_domains` are resolved by the local network's resolver, `lan_dns` or else
  the default gateway when its address is private, and never get fake-ip addresses.
- `fake_ip_filter` holds names that get their real addresses instead of fake-ip ones, as mihomo
  writes them: `+.example.com` for the name and every name below it, `.example.com` for every name
  below it, and `*` for one label (`time.*.com`). The LAN domains are added to it, and with
  Cloudflare Tunnel coexistence the tunnel's edge names.
- `hosts` gives names fixed addresses, as `name=address`: one per line in the panel, separated by
  commas on the command line:
  `exitwarden settings hosts "nas.example=192.168.1.5,printer.example=192.168.1.9"`.

**UDP that an exit cannot carry.** A chained HTTP or SOCKS5 exit, and a node whose UDP is switched
off, cannot carry UDP. mihomo passes such UDP on to the next rule, and without a rule for it, it
would end where no rule matches, which is direct. A `NETWORK,udp` rule catches it. With
`udp_fallback` set to `front` (the default) it goes through a node that can carry it: a hysteria2
or tuic node when there is one, the front node of a chained exit first, otherwise another node that
carries UDP, and REJECT when there is none; UDP may then leave from another address than TCP. With
`reject` it is dropped, so that TCP and UDP always leave through the same exit. The self-test's
"UDP leak protection" line checks the config on disk for the rule.

**Items that mihomo rejects.** Before a config is written, mihomo checks it. A node, a rule or a
preset line that mihomo rejects (a cipher it does not know, a preset whose geodata cannot be
downloaded) is left out and named in the apply's result, and the rest is applied, except where
leaving it out would send traffic direct. The apply is then refused, naming the item, and the
config in use stays:

- the fallback policy is DIRECT, and a rejected rule or preset line has another policy than DIRECT
  or names a node;
- the fallback policy is DIRECT, and a rule names a rejected node;
- every node is rejected and the kill switch is off, so that everything would go direct.

Fix or remove the item, set the fallback policy to PROXY, or switch the kill switch on.

**Ranges that bypass the proxy.** `route_exclude` holds address ranges, such as an office network
or the range of a VPN, that bypass the proxy entirely: they are not routed into the TUN device, a
rule sends them direct, and the firewall accepts them like the local network, also while the kill
switch blocks. Whatever you reach there sees the host's real address. A range of `/0` is refused.
A name whose address lies in such a range still gets a fake-ip address and goes through the rules
like any other name; add it to `fake_ip_filter`, so that it resolves to its real address and
bypasses the proxy as well.

**Exit identity.** With the kill switch on, its watchdog looks the exit IP up every
`exit_ip_check_minutes` minutes (0 switches it off) at `exit_ip_url`, a service that answers with
the address as text or as JSON with an `ip` field. The lookup goes through mihomo's mixed proxy
port, so it never leaves directly. The watchdog records the address, which the gate's history on
the Tools tab shows, and sends an `exit_ip` alert when it changes. `expected_exit` lists the
addresses or ranges the exit IP must be in: outside them the gate closes, until a later lookup
finds the exit IP inside again; while it is outside, the lookup runs at every check. Without
expected addresses the lookup is made only while the gate is open, since it goes through the
rules like other traffic. `exitwarden status --ip`, the panel's top bar, the self-test and the
wizard look the exit IP up the same way.

**The leak self-test.** `exitwarden selftest --leak`, or (运行泄漏自检) on the Tools tab, checks
at this moment:

- that IPv4 to a public address is routed into the TUN device (the route is only looked up, no
  packet is sent);
- that IPv6 is routed into the TUN device, with `ipv6` on, or rejected by the IPv6 guard;
- that the system resolver answers a public name with a fake-ip address;
- that the firewall parts the settings want are loaded;
- in gateway mode: IP forwarding, the gateway guard, and no ICMP redirects;
- that the exit IP over TCP (`exit_ip_url` through the proxy) and over UDP (a STUN binding request
  to `stun_server`) is the same, or differs only in the way that `udp_fallback=front` explains.

A check that finds a way out of the proxy fails, and the command exits with status 1.

---

## Cloudflare Tunnel coexistence

A Cloudflare Tunnel (cloudflared) on the same host connects to Cloudflare's edge on port 7844.
Through the proxy that connection is unreliable and keeps reconnecting, and the kill switch cuts
it. Switch on `cloudflared_coexist`, (Cloudflare Tunnel 共存) in the advanced group (高级) of the
Settings tab, and apply. Then:

- only the tunnel's own traffic goes direct: TCP and UDP to port 7844 of 198.41.192.0/24,
  198.41.200.0/24, 198.41.218.0/24 and 198.41.219.0/24 (the ranges of Cloudflare's default
  regions and of its US region), and with `ipv6` on of 2606:4700:a0::/48, 2606:4700:a8::/48,
  2606:4700:a1::/48 and 2606:4700:a9::/48. Cloudflare sees the host's own address on these
  connections;
- the firewall lets the same port through, so that the tunnel stays up while the kill switch
  blocks and while mihomo is not running;
- the edge names (`+.argotunnel.com`, `+.cftunnel.com`) are kept out of fake-ip and get their real
  addresses, from the LAN's resolver or the proxied nameservers.

While cloudflared runs (as a service or a process) with coexistence off, the panel's banner, an
apply and the self-test warn about it.

---

## Notifications

Every alert is logged. With `webhook_url` set, an alert is also posted there, in the format of
`webhook_format`, when its event is among `webhook_events`:

| Event | When |
|-------|------|
| `subscription` | A subscription update failed |
| `kill_switch` | An outage of the exit node ended (with how long traffic was blocked), or the watchdog switched to another node |
| `exit_ip` | The exit IP changed |
| `apply` | An apply failed: the config did not pass the check, or mihomo did not come up with the config written |

| Format | URL | What is posted |
|--------|-----|----------------|
| `json` | Any `http://` or `https://` URL | `{"title", "message", "event"}` |
| `slack` | An incoming webhook, `https://hooks.slack.com/services/...` | `{"text"}` |
| `discord` | A webhook, `https://discord.com/api/webhooks/<id>/<token>` | `{"content"}`, at most 2000 characters |
| `telegram` | `https://api.telegram.org/bot<token>/sendMessage`, or the URL up to the token; `webhook_chat_id` names the chat | `{"chat_id", "text"}`, at most 4096 characters |
| `ntfy` | The topic, `https://ntfy.sh/<topic>` | The message as text, the title in the `Title` header, the event as a tag |
| `feishu` | A custom bot, `https://open.feishu.cn/open-apis/bot/v2/hook/...` | A text message |
| `dingtalk` | A custom robot, `https://oapi.dingtalk.com/robot/send?access_token=...` | A text message |
| `bark` | The device's address that the Bark app shows, `https://api.day.app/<device key>` | `{"device_key", "title", "body", "group"}` to the server's `/push` |

The text of the Slack, Discord, Telegram, Feishu and DingTalk messages begins with "exitwarden",
so a Feishu or DingTalk bot can use the keyword `exitwarden` as its security setting; bots that
need a signature are not supported. The webhook's host must have a public address: an alert to a
host that points into the local network is refused. (发送测试消息) in the notifications group
(通知) of the Settings tab sends a test message with the values in the form, without saving them,
and says whether it got through.

While the kill switch blocks, nothing leaves the host, so an outage is reported when it ends.

---

## HTTPS for the panel

Tick (使用 HTTPS) under panel access (面板访问) on the Settings tab, and save (保存面板设置). The
panel makes a self-signed certificate with the `openssl` command when it has none (an EC P-256 key,
valid for ten years, for the host's name, the name with `.local`, `localhost`, `127.0.0.1` and
`::1`), keeps it as `/etc/exitwarden/panel-cert.pem` and `panel-key.pem` (the key readable by root
only), and makes its listener again at once; the page shows the address at which it answers. Then:

- The panel speaks HTTPS only, TLS 1.2 or later; a plain HTTP connection is closed without an
  answer.
- The browser warns about the self-signed certificate. Compare the SHA-256 fingerprint it shows
  with the one that the panel shows under (面板访问), that `exitwarden status` prints on its
  `Certificate` line, and that the wizard prints at its end.
- No Strict-Transport-Security header is sent, so the panel can go back to plain HTTP.
- When the certificate cannot be loaded at start, the panel listens on `127.0.0.1` only, over plain
  HTTP, and logs why.

Without the `openssl` command, switching HTTPS on is refused with the reason. To have the
certificate made again, delete the two files and run `systemctl restart exitwarden-web`.

Changing the panel's port or listen address takes effect with `systemctl restart exitwarden-web`;
switching HTTPS takes effect at once.

---

## Updating exitwarden and mihomo

**exitwarden** is updated by running the `install.sh` of the version to install. With a release
archive:

```bash
sha256sum -c SHA256SUMS            # next to the archive
tar -xzf exitwarden-<version>.tar.gz
cd exitwarden-<version>
sudo bash install.sh
```

With a clone of the repository:

```bash
cd exitwarden                      # the clone
git pull
sudo bash install.sh
```

install.sh replaces the code in `/opt/exitwarden` (the package, `web/` and `docs/` are removed
before the copy, so that no file of the version before stays behind) and starts the wizard. On a
deployed host whose services run another version, the wizard first puts this version into effect:
it writes the units again, restarts the panel and the kill switch's watchdog, applies the config,
which this version may render differently, and records the version. Then it shows its menu, where
0 quits. Read the version's entry in [CHANGELOG.md](CHANGELOG.md) first: it says which defaults
change.

**mihomo**: `sudo exitwarden update` installs v1.19.27, the version exitwarden is tested with.

- A working binary of that version is kept as it is. A binary of another version, a newer one
  included, is replaced.
- The release is downloaded, through the download mirror when one is set, and checked against its
  built-in SHA-256. It must accept the config in use (`mihomo -t`) before it replaces the binary;
  the binary before is kept until mihomo is up with the new one, and put back when it does not
  come up.
- `sudo exitwarden update --latest` installs the latest release instead, checked against the
  SHA-256 digest that GitHub reports for it; a release without one is refused. A later `exitwarden
  update` without `--latest` installs the pinned version again.
- The self-test warns about a mihomo of another version than the pinned one.
- With the kill switch's firewall part on, the host cannot download while mihomo is stopped: pause
  the kill switch first.

---

## Uninstalling

`sudo exitwarden uninstall`, (卸载 exitwarden) on the Tools tab, or the wizard's menu:

- The firewall table and its unit go first, so that the host is not left blocked.
- exitwarden's services (the panel, the subscription timer, the watchdog) are stopped, disabled
  and removed, and so is `mihomo.service` when it is exitwarden's. A `mihomo.service` that
  exitwarden replaced is put back, and enabled and started again if it was; one that is not
  exitwarden's is left as it is, running or not.
- A `config.yaml` that exitwarden replaced is put back. exitwarden's file that loads the tun module
  at boot and its sysctl file are removed; the running values of IP forwarding and rp_filter are
  not changed back, so that Docker and other software are not affected (reboot, or use
  `sysctl -w`, to reset them).
- The state in `/etc/exitwarden` stays, and installing again picks it up.

With `--purge`, the tick (同时删除 exitwarden 安装的二进制和配置，以及 /etc/exitwarden 状态) in the panel, the state,
`/opt/exitwarden` and the `exitwarden` command go too, and the mihomo binary and `/etc/mihomo`
when exitwarden created them. A binary or a directory that was there before stays, without
exitwarden's files. What exitwarden created is recorded in `/etc/exitwarden/installed.json`; a host
that a version before 0.4.0 deployed has no such record of its mihomo, so a purge there keeps the
mihomo binary and `/etc/mihomo`.

The panel starts the uninstall as a process of its own (through `systemd-run`) and goes offline.

---

## Coming from pi-hy2

exitwarden and pi-hy2 manage the same mihomo service, so a host runs one of them. On a host where
pi-hy2 is installed, run the installer as usual:

```bash
sudo bash install.sh      # in a copy of this repository
```

The wizard finds pi-hy2 (its `pihy2-web.service` or `pihy2-sub-update.timer`) and offers to take
it over in place:

1. It imports pi-hy2's state, `/etc/pihy2/state.json`: nodes, subscriptions, rules and settings,
   and the panel's port, listen address and password, so that the panel answers where pi-hy2's
   did. Each step of the wizard shows the imported values, and Enter keeps them.
2. It stops and disables pi-hy2's panel and subscription timer.
3. It replaces pi-hy2's `mihomo.service` with its own and keeps no copy, so that uninstalling
   exitwarden does not bring pi-hy2's unit back.
4. pi-hy2's mihomo keeps running until the deployment restarts it once, with exitwarden's config.
   That restart is an apply, which loads the kill switch's firewall first: with the kill switch
   on, nothing leaves the host directly during it.
5. pi-hy2's files stay where they are, and the wizard ends with the command that removes them.

Do not run `pihy2 uninstall` after the takeover: it would stop and disable the mihomo service,
which is exitwarden's then, and with `--purge` delete the mihomo binary and `/etc/mihomo`.

When you decline the takeover, the wizard stops. Remove pi-hy2 first with `sudo pihy2 uninstall`
(without `--purge`, so that `/etc/pihy2/state.json` and the mihomo binary stay), then run
`sudo bash install.sh` again: the wizard offers to import that state. Between the two, mihomo is
stopped and the host's traffic leaves directly.

`exitwarden import-pihy2 [FILE]` does the import on its own, from `/etc/pihy2/state.json` or from
the state file or panel backup you name, and `--apply` applies the result where exitwarden is
deployed. The pi-hy2 file is only read. An exitwarden that already has a panel password keeps its
panel access, and the state it had is left in `state.json.pre-restore`.

---

## Troubleshooting

| Symptom | What to do |
|---------|------------|
| The exit IP is not in the node's region | Test the node (测速), look the exit IP up with `exitwarden status --ip`, and the config with (预览生成的配置) or `exitwarden config`; `exitwarden selftest` checks the rest. Make sure the node itself works |
| The log reports a certificate error | Edit the node (编辑), tick (跳过证书校验), save and apply |
| TUN does not come up / operation not supported | Set the TUN stack (TUN 协议栈) to `gvisor` and apply |
| Downloading mihomo is too slow or fails | Give the wizard a download mirror when it asks; it is kept as the setting `github_mirror` (GitHub 下载镜像前缀). Or put the binary at `/usr/local/bin/mihomo` yourself and run `exitwarden install` again |
| An apply is refused because leaving an item out "would send its traffic direct" | Fix or remove the node, rule or preset it names, set the fallback policy (兜底策略) to PROXY, or, when every node is rejected, switch the kill switch on |
| An apply says that another apply holds the lock | An apply of the panel, the subscription timer or a command is still running; try again once it has finished |
| An apply says that mihomo did not come up with the config written | The last good config was put back; the message has mihomo's log. A port in use (9090, 7890 or 1053) is a common cause |
| Everything except the local network is blocked | The kill switch blocks: `exitwarden status` and `exitwarden killswitch history` say why, and `exitwarden guard --once` checks again. `exitwarden killswitch pause 15` lets traffic through while you fix it, directly with the host's address |
| The host cannot reach a device of the LAN at its global IPv6 address | The IPv6 guard rejects it: add the LAN's IPv6 prefix to `route_exclude` (绕过代理的网段) and apply |
| A name of the local network (nas.lan, printer.home.arpa) does not resolve, or gets a 198.18.x.x address | Add its domain to `lan_domains` (局域网域名); when the router is not the LAN's resolver, set `lan_dns` (局域网 DNS); apply |
| A Pi-hole, dnsmasq or systemd-resolved on the host stops working (the banner warns) | Change the TUN DNS hijack targets (TUN DNS 劫持目标), or clear them, and apply |
| cloudflared on the host keeps reconnecting (the banner warns) | Switch on Cloudflare Tunnel coexistence (Cloudflare Tunnel 共存) and apply |
| `exitwarden update` cannot download while mihomo is stopped | With the kill switch on, the host has no direct internet access then: `exitwarden killswitch pause 15`, then update |
| Alerts do not arrive | (发送测试消息) on the Settings tab says why a message did not get through. The webhook's host must have a public address, and a Feishu or DingTalk bot needs the keyword `exitwarden` |
| You want to change the panel password, or forgot it | Under (面板访问) type the password you want (at least 10 characters) and save; this ends every session. To remove the password, set the listen address (监听地址) to `127.0.0.1` and tick (取消密码保护); the panel then answers on the host itself only. If you are locked out, run `exitwarden install` again, go on with the wizard, and type a password at its panel step |
| "Too many failed login attempts" | Wait a minute: eight failed logins in a row lock an address out for 60 seconds |
| The panel does not open | `systemctl status exitwarden-web`; `exitwarden status` prints its address, with `https://` when HTTPS is on (plain HTTP then gets no answer). Without a password the panel answers on the host itself only. With HTTPS on and a certificate that cannot be loaded it listens on `127.0.0.1` only: `exitwarden logs --grep HTTPS` says why |
| The panel shows "Internal server error (ID ...)" | `exitwarden logs --grep <ID>` finds the traceback of that request |
| The state was repaired, or set aside | The log names what was repaired, and the file as it was is kept in `/etc/exitwarden` as `state.json.before-repair` (or `state.json.bad` when it was not JSON) |

For the underlying mechanism and the equivalent steps by hand, see
[`docs/manual-setup.md`](docs/manual-setup.md).

---

## Security notes

The panel can change the host's proxy setup and runs as a root service. For that reason:

- The wizard **always sets an access password**: one that you type has at least 10 characters, and
  one that it generates has 16 letters and digits. **Without a password the panel listens on
  `127.0.0.1` only**, answers only when it is opened by an IP address or as `localhost` (against
  DNS rebinding), and is not exposed to the local network.
- A login gives a token that lasts 12 hours; the panel keeps digests of the tokens only. Eight
  failed logins in a row from one address lock it out for 60 seconds, and each failed login waits
  half a second. A changed password ends every session, whoever changes it, and (结束所有会话)
  ends them on request.
- Every API request but the one that asks whether a login is needed passes a guard against
  cross-site requests and DNS rebinding: its `Origin` or `Referer` must name the panel's host, or
  it must carry `X-Requested-With: exitwarden`. A malformed request is refused with 400 and the
  reason, and uninstalling needs an explicit confirmation. The panel's Content Security Policy
  allows scripts and styles from its own files only, and it has no inline code.
- Without HTTPS the password crosses the local network in plain text; with HTTPS on, compare the
  certificate's fingerprint before you trust the connection.
- mihomo's controller is restricted to a loopback address and needs its secret, which
  `exitwarden rotate-secret` renews. The mixed proxy port has no authentication; opened to the
  local network, it accepts clients from private addresses only.
- Requests to an address that a user or another server names (a subscription, the webhook, the
  download mirror, and their redirects) are refused when the host points into the local network,
  and are pinned to the public addresses that were checked.
- The mihomo binary is checked by SHA-256: the pinned version by checksums built in for arm64,
  amd64, armv7, armv6 and 386, also when it comes through a mirror (which must use `https`), and
  `--latest` by the digest that GitHub reports. It must run before it is put in place.
- `state.json`, `config.yaml` and the panel's key are readable by root only (mode `600`). The state
  holds node passwords and the controller secret in plain text, and so does a backup: keep backups
  safe.
- The log is redacted: share links lose their userinfo (vmess and the base64 form of ss their whole
  body), URLs their userinfo, path and query, and known secret fields their values.
- The services are sandboxed by systemd. mihomo keeps only the capabilities of mihomo's own service
  file (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`, `CAP_SYS_TIME`, `CAP_SYS_PTRACE`,
  `CAP_DAC_READ_SEARCH`, `CAP_DAC_OVERRIDE`) and cannot gain privileges; the firewall unit keeps
  `CAP_NET_ADMIN` only. The panel, the watchdog and the subscription update cannot gain
  privileges, load kernel modules, read the kernel log, change cgroups, the clock or the host name,
  or use sockets other than local, IP and netlink ones.

Use exitwarden on a trusted local network only. It is meant for setting up a lawful proxy on
devices that you own.

---

## Project layout

```
LICENSE                  MIT License
CHANGELOG.md             what changed in each release
install.sh               installer: copies the project to /opt/exitwarden, creates the exitwarden
                         command and starts the wizard, passing --from-backup FILE [--yes] on
exitwarden/
  __init__.py            the version, and the modules in the order they build on each other
  __main__.py            the command line (python3 -m exitwarden)
  parser.py              share links and subscriptions to nodes, and nodes back to share links
  values.py              lenient conversions of stored and received values
  yaml_out.py            the YAML writer for mihomo's config.yaml
  rules.py               routing rules as rule lines, the always-direct ranges, the Cloudflare
                         Tunnel edge, the presets, the names and ranges of leak protection
  proxies.py             nodes as mihomo proxies: a builder per protocol, transports, UDP, names
  settings.py            every setting in one table: kind, default, description, validation
  config_gen.py          assembles mihomo's config.yaml from the nodes, the rules and the settings
  store.py               the state in /etc/exitwarden/state.json: format, migrations, repairs
  paths.py               the fixed locations exitwarden uses on the host
  installed.py           the record of what exitwarden installed, for uninstalling
  host.py                running commands and controlling services; the services' sandboxing
  controller.py          mihomo's controller API
  net.py                 outbound HTTP that cannot be pointed at the local network
  notify.py              alerts: the log, and the webhook in its format for the chosen events
  mihomo.py              the mihomo binary and its config file, reloading mihomo, whether it is up
  subscription.py        fetching subscriptions, with their traffic and expiry figures
  killswitch.py          the firewall layer and its boot unit, the watchdog's unit, the pause,
                         the gate's history
  backup.py              backup, restore, and taking over a pi-hy2 state
  deploy.py              the systemd units and the timer, the takeover from pi-hy2, uninstalling,
                         updating mihomo, putting a newer exitwarden into effect
  health.py              conflicts on the host, the exit IP over TCP and UDP, the self-test and
                         the leak self-test
  apply.py               rendering, checking and applying a config, one apply at a time
  configdiff.py          the difference between the config on disk and the one applying writes
  ruletest.py            which rule of the rendered config a connection matches
  panelcert.py           the panel's self-signed certificate for HTTPS and its fingerprint
  nodecheck.py           checks of a node that the panel adds or edits, per protocol
  wizard.py              the interactive wizard, and deploying from a backup
  webui.py               the panel's HTTP(S) server: login and sessions, the cross-site guard,
                         static files, the routing table of the API
  api_input.py           panel API: the request body and its fields, refused when malformed
  api_state.py           panel API: state, status, config preview and diff, rule tester, export,
                         backup, restore
  api_nodes.py           panel API: nodes, the selected exit, latency, subscriptions
  api_settings.py        panel API: routing rules, settings, panel access, webhook test
  api_ops.py             panel API: apply, controller secret, service, connections, traffic,
                         logs, self-test, restore defaults, uninstall
  api_leak.py            panel API: the leak self-test, the kill switch's pause and history
  guard.py               the kill switch watchdog: checks the exit node and the exit IP, moves
                         the gate
  log.py                 logging shared by the command line, the panel and the services
  yaml_lite.py           reader for the YAML of Clash subscriptions
web/                     the panel: index.html, style.css, favicon.svg and the ES modules in js/
docs/
  manual-setup.md        a minimal version of the setup by hand, with the mechanism explained
  hardware-checklist.md  validating a release on a real Raspberry Pi
tests/                   the unit tests (test_*.py) and their harness, support.py
tests/web/               the panel's Node tests, the stub backend and the browser check
tests/netlab/            the network lab: exitwarden against a real mihomo in network namespaces
tools/release.py         builds the release archive, its SHA256SUMS and the release notes
.github/workflows/       CI (test.yml) and the release build (release.yml)
```

At run time:

| Path | What it is |
|------|------------|
| `/usr/local/bin/mihomo` | The mihomo binary |
| `/etc/mihomo/config.yaml` | The config that exitwarden generates from the state; `config.yaml.last-good` is the one mihomo last came up with |
| `/etc/exitwarden/state.json` | The state: nodes, subscriptions, rules, settings and the panel's access |
| `/etc/exitwarden/installed.json` | What exitwarden installed, for uninstalling, and the version that deployed last |
| `/etc/exitwarden/firewall.nft` | The firewall rules that `exitwarden-firewall.service` loads at boot |
| `/etc/exitwarden/panel-cert.pem`, `panel-key.pem` | The panel's certificate and key, with HTTPS on |
| `/var/log/exitwarden/exitwarden.log` | exitwarden's own log (`exitwarden logs`); the services log to the journal as well |
| `/opt/exitwarden`, `/usr/local/bin/exitwarden` | The installed code and the command |
| `/etc/systemd/system/` | `mihomo.service`, `exitwarden-web.service`, `exitwarden-sub-update.service` and `.timer`; with the kill switch on `exitwarden-guard.service`, and with the firewall layer `exitwarden-firewall.service` |
| `/etc/sysctl.d/99-exitwarden.conf` | The kernel parameters of gateway mode |
| `/etc/modules-load.d/exitwarden-tun.conf` | Loads the tun module at boot |

The state is the single source of all nodes, rules and settings; the config is generated from it.
`state.json` carries the number of its format (`version`); a state of an older format is upgraded
when it is loaded or restored. A state that a newer exitwarden wrote is left as it is: the commands
and the panel refuse to use it, and a backup of it is not restored. When parts of a state cannot be
used (after a hand edit, for example), only those parts are replaced or dropped, the file as it
was is kept as `state.json.before-repair` (`.before-repair.1` and so on for later repairs), and the
log names what was repaired. A file that is not JSON, or not a JSON object, is renamed to
`state.json.bad` and a fresh state is used.

---

## Development and testing

There are no runtime dependencies and no build step. From the top of the repository:

```bash
python3 -m unittest discover -s tests -t .                     # the unit tests
python3 -m unittest discover -s tests -t . -p test_parser.py   # one module of them
node --test tests/web/                                         # the panel's Node tests
unshare --user --map-root-user --net sh -c 'ip link set lo up; python3 tests/web/run_browser.py'   # the panel in a headless browser
python3 tests/netlab/run.py                                    # the network lab
python3 tools/release.py                                       # the release files, in dist/
```

**Unit tests.** `tests/` holds a `unittest` module for each area of the code, and uses only the
standard library; when PyYAML is installed (`pip install pyyaml`, for the tests only) they also
cross-check against it, and skip those checks otherwise. Their harness, `tests/support.py`, keeps
state, logs and temporary files in a private scratch directory, points every host location that
exitwarden uses there (the kernel's `/proc/sys/net/ipv4/conf`, its routing table and
`/dev/net/tun` included), answers the host's commands itself, and stands in for mihomo's
controller, the requests through mihomo's proxy port, the system resolver, STUN and the uninstall
process. The tests can therefore be run as any user, and do not touch the machine. Among them:

- `tests/test_code_quality.py` reads every module of the package with `ast` and `tokenize`: no
  unused import, no local variable that is assigned and never read, `print()` only in the command
  line and the wizard, no line over 120 characters, no tab in the indentation, a docstring in
  every module.
- `tests/test_release.py` checks that `__version__` matches the newest entry of CHANGELOG.md, and
  the license.
- `tests/test_web_rule_cases.py` checks the server's rule classification against
  `tests/web/rule_cases.json`, which the panel's rule preview is tested against as well, so that
  the two cannot drift apart.

> The unit tests are the **offline** counterpart of `exitwarden selftest`, which examines a
> deployment **at run time**: whether this machine has everything installed, whether it is
> running, and whether its config is valid.

**The panel's tests.** `node --test tests/web/` runs the `*.test.mjs` files with Node's built-in
runner (Node 22, as in CI, resolves the directory to `tests/web/index.js`, which loads them all).
They test the pure modules of `web/js/` (escaping, sizes, the rule preview, what the forms send,
the figures of subscriptions and of the leak self-test) and the served files themselves: one
module script, no inline handler or style, nothing put on the global object, icons as SVG symbols
and no emoji.

`tests/web/run_browser.py` serves the panel from `tests/web/stub_server.py`, a stand-in backend
that answers every API request from a state in memory and sends the real panel's security headers
and Content Security Policy, and drives a headless Chromium or Chrome through it: it logs in, opens
every tab and uses every button and form. It fails on a check that does not hold, a script or
console error, a Content Security Policy violation, a file that does not load, an error answer that
no check asked for, and a button that was never used. `--shots DIR` saves screenshots at 1280 and
390 pixels wide. Run it without network as an unprivileged user, as above; it exits with status 2
when no browser can be run. `python3 tests/web/stub_server.py [PORT]` serves the stub on its own,
for working on the panel (the password is `stub-password`).

**The network lab.** `tests/netlab/run.py` runs exitwarden against the pinned mihomo release
inside user and network namespaces. The lab is a home network with the machine under test, a
second device and a router, and an internet with sites, resolvers, proxy nodes, a remote machine,
an NTP address, a STUN server, an office network and the Cloudflare Tunnel edge, which writes down
where every request came from. It answers what exitwarden's defaults name, under their real names
and over HTTPS with a certificate authority of the lab's own that the machine under test trusts:
DNS over HTTPS at 1.1.1.1 and 8.8.8.8, the kill switch's test URLs, the exit IP service, and
GitHub's releases API and downloads (from the lab's copy of the pinned release), with a download
mirror. The home router forwards a port to the machine under test. exitwarden is installed there
with `install.sh` and the wizard; the scenarios then check routing, a node of every protocol and
transport, the kill switch (a node that stops answering; mihomo stopped, restarting, crashed;
boot; a flush of the whole ruleset), gateway mode, IPv6, Cloudflare Tunnel coexistence, chained exits, subscriptions, each part
of leak protection, reloads and rollbacks, HTTPS and sessions, the panel's tools and the panel in a
headless Chromium, inbound connections, backup and restore, mihomo's download, verification and
update, uninstalling, the deployment from a backup, the takeover from pi-hy2, the update of a host
that an earlier version deployed, and a new user's first deployment from a release archive and
from a git clone, through to the clean machine that `uninstall --purge` leaves. A full run takes
about nine minutes on a Raspberry Pi 5.

```bash
python3 tests/netlab/run.py            # every scenario
python3 tests/netlab/run.py --list     # the scenario names, in run order
python3 tests/netlab/run.py NAME ...   # only these (-v: print command output and service logs)
```

A scenario is a function in one of the modules `tests/netlab/scen_*.py`, one per area, registered
with `@scenario(order=N)`; the scenarios run in the order of those numbers. The helpers they share
are in `tests/netlab/common.py`.

Run the lab as an unprivileged user on Linux. It needs user namespaces and the commands `unshare`,
`nsenter`, `setpriv`, `ip`, `nft`, `ping` and `openssl`, and it downloads mihomo once into
`.netlab/`, checked against the pinned SHA-256 on every run. The panel scenarios use Chromium or
Chrome when one is installed and skip the browser otherwise. Everything the lab sets up lives in
namespaces of its own and is gone when it ends; the host's network, firewall and files are not
touched. A weakness that the lab demonstrates and the code does not close yet is printed as a
`gap` line. What the lab cannot show is in
[`docs/hardware-checklist.md`](docs/hardware-checklist.md), a checklist for a real Raspberry Pi.

**CI** is defined in [`.github/workflows/test.yml`](.github/workflows/test.yml): the unit tests on
Python 3.13 with PyYAML and, in the official python:3.9 image, on 3.9, the oldest version that
install.sh accepts; the panel's Node tests and browser check; and the network lab.

**Releases.** The version is `__version__` in `exitwarden/__init__.py`, and every release has an
entry in [CHANGELOG.md](CHANGELOG.md) under a heading with its version. `python3 tools/release.py
[--out DIR]` builds, from a checkout without changes, into `dist/` or `DIR`:

- `exitwarden-<version>.tar.gz`, the tracked files of HEAD under `exitwarden-<version>/`; the same
  commit always gives the same bytes;
- `SHA256SUMS`, in the format that `sha256sum -c` reads;
- `RELEASE_NOTES.md`, the version's entry of CHANGELOG.md.

It refuses a working tree with changes, a tag on HEAD other than `v<version>`, and a version
without a changelog entry. Pushing a tag `v<version>` runs
[`.github/workflows/release.yml`](.github/workflows/release.yml): the unit tests, the build, and a
GitHub release with the archive, its SHA256SUMS and the notes.

---

## Origin and license

exitwarden is derived from [pi-hy2](https://github.com/1439616687/pi-hy2) by 1439616687, with the
author's permission, and is released under the [MIT License](LICENSE).

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
