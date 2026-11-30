# exitwarden

exitwarden deploys and manages a [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta)
transparent proxy gateway on a Raspberry Pi or another Linux host: the traffic of the host, and
optionally of the devices behind it, leaves through a proxy node. It is derived from pi-hy2; see
[Origin and license](#origin-and-license).

> 把树莓派整机流量透明走代理节点（hysteria2 / vless / vmess / trojan / ss / tuic）。**不用手敲命令、不用手写配置**——
> 跟着向导填几项、把节点链接粘进去，就能一键装好；之后用中文 **WebUI** 可视化管理节点和分流。

底层用 **mihomo（Clash Meta）TUN + fake-ip**：DNS 在本地解析掉，不依赖节点 UDP 转发，
稳定不卡（原理与逐步手动做法见 [`docs/手动配置指南.md`](docs/手动配置指南.md)，已逐条实测验证）。

---

## ✨ 功能

- **一键部署向导**：准备 TUN → 下载 mihomo → 生成并校验配置 → 建服务开机自启 → 验证出口 IP，全程提示式。
- **多协议 · 粘贴即解析**：支持 **hysteria2 / vless / vmess / trojan / ss / tuic**，直接贴分享链接
  （或 base64 订阅）即自动识别协议并提取所有字段（含 reality / ws / grpc 传输、混淆、端口跳跃等）。
- **订阅自动更新**：填订阅链接（支持**链接列表 / base64 / Clash YAML** 三种格式），systemd timer **定时拉取更新**（走代理）；面板可手动“全部更新”，更新即生效。
- **一键分流预设**：勾选即用 **广告拦截 / 大陆直连 / 流媒体走代理 / Telegram / Google / Apple国内直连** 等（基于 GEOSITE/GEOIP）。
- **全屋网关模式**：一键让局域网里的手机/电视/电脑也走代理——填代理 `树莓派IP:7890`，或把设备网关/DNS 指向树莓派（自动开 IP 转发）。
- **实时流量面板**：WebUI 实时显示上/下行速度、活动连接列表与最近日志，可一键断开全部连接。
- **多节点管理**：可视化增/删/改、拖动排序、一键测速、点选切换当前出口（尽量免重启）。
- **路由分流**：指定哪些域名/IP 走直连、哪些走代理，**支持通配符**（`*.cn`、`github.com`、`1.2.3.0/24`），
  自动判别规则类型；私有网段始终直连，**保证 SSH 永不掉线**。
- **链式代理（住宅 IP 出口）**：在「节点」页点「+ 链式代理」，手填 HTTP/SOCKS5 住宅 IP 代理并指定一个
  国内可达的「前置代理」，流量即 `前置节点 → 住宅 IP 出口` 链式出网，用更干净的 IP 上网
  （这类住宅代理国内不可直连，故只能挂在前置节点后面作出口；底层用 mihomo 的 `dialer-proxy`）。
- **完整设置**：默认带宽、TUN 协议栈、日志级别、DNS、fake-ip 网段、下载镜像等，界面里改。
- **一键自检 / 恢复默认 / 卸载**：面板「工具」页或命令行即可——**自检**逐项体检安装/服务/配置/节点/出口是否正常；**恢复默认设置**把设置一键回出厂值（不动节点/订阅/规则/面板密码）；**一键卸载**停服务、撤开机自启与网关转发（可选 `--purge` 连二进制/配置/状态一并清除）。
- **WebUI 面板**：部署后自带中文管理面板（强制访问密码、登录限速、token 时效），手机/电脑浏览器即可打开。
- **稳与安全**：首次部署不依赖联网下载地理库（开箱即用）；二进制校验 SHA-256 后原子安装；密钥/密码文件 `600`。
- **零依赖**：纯 Python 标准库 + 单个 mihomo 二进制，不用 pip、不用 docker。
- **Kill switch** (optional): blocks all traffic except local-network traffic while the exit node
  does not answer or mihomo is not running, and lifts the block by itself when the node is back.
  See the "Kill switch" section below.

---

## 🚀 快速开始（树莓派上，root）

```bash
# in a copy of this repository (cloned, or unpacked from an archive)
sudo bash install.sh
```

向导会让你：

1. **粘贴节点链接**（一行一个，支持多个）→ 自动解析并预览确认；
2. 填 **默认带宽**（接近你实际宽带即可）；
3. （可选）加几条 **直连/代理规则**；
4. 设 **WebUI 端口与访问密码**；
5. 自动完成安装与验证，打印出口 IP 和面板地址。

完成后浏览器打开 `http://<树莓派IP>:8088` 即可进入管理面板。
此时 Docker、apt、curl、Claude Code 等全部自动走节点，无需再单独配置。

> 首次会直连 GitHub 下载 mihomo，可能较慢；失败会自动回退到已知可用版本，也可在设置里填下载镜像。

---

## 🖥️ WebUI 面板

| 标签页 | 能做什么 |
|--------|----------|
| **节点** | 订阅管理（增删/更新/自动间隔）、粘贴多协议链接批量添加、表单编辑、删除、拖动/↑↓排序、测速、切换当前出口 |
| **路由分流** | 一键分流预设勾选、增删改规则（值 + 类型 + 直连/代理/拦截）、实时预览生成的 mihomo 规则、设兜底策略 |
| **流量** | 实时上/下行速度、活动连接列表、最近日志、一键断开全部连接 |
| **设置** | 默认带宽、混合端口、TUN 协议栈、日志级别、IPv6、全屋网关、DNS、fake-ip 网段、下载镜像、面板端口/密码 |
| **工具** | 预览将生成的配置、导出节点链接、重启/停止 mihomo、**一键自检**、**恢复默认设置**、**一键卸载**（可选 purge） |

改完任何东西，点右上角 **「应用配置并重启」** 即生效（应用前会用 `mihomo -t` 校验，**校验不过不会覆盖**线上配置）。

---

## ⌨️ 命令行（装好后可用 `exitwarden`）

```bash
exitwarden install            # 部署向导；已部署时会先弹管理菜单（继续向导/自检/状态/恢复默认/卸载）
exitwarden add 'hy2://...'    # 快速加节点（也可管道：echo 链接 | exitwarden add）
exitwarden add 'hy2://...' --apply   # 加完直接应用
exitwarden sub add 'https://订阅URL' --name 机场 --apply   # 添加订阅（定时自动更新）
exitwarden sub update all --apply    # 立即更新全部订阅
exitwarden sub list                  # 查看订阅
exitwarden status --ip        # 查看服务状态 + 出口 IP
exitwarden apply              # 重新生成并应用配置
exitwarden config             # 打印将生成的 mihomo 配置
exitwarden restart            # 重启 mihomo
exitwarden web --port 8088    # 前台启动 WebUI（一般由 systemd 托管）
exitwarden selftest           # 运行期健康自检（安装/服务/配置/出口；--quick 跳过出口探测）
exitwarden logs -n 200        # 查看 exitwarden 系统日志（异常/错误追溯；--grep/--level 过滤）
exitwarden restore-defaults   # 把设置恢复出厂默认（不动节点/订阅/规则/面板密码，--apply 立即生效）
exitwarden backup > bak.json  # 导出完整状态（节点/订阅/规则/设置，含明文密码，妥善保管）
exitwarden restore bak.json --apply   # 从备份恢复（经清洗后覆盖），--apply 立即生效
exitwarden update             # 刷新 mihomo 二进制（--code 同时更新 exitwarden 代码，需 /opt/exitwarden 为 git 仓库）
exitwarden uninstall          # 卸载（--purge 同时删二进制、配置与 /etc/exitwarden 状态）
exitwarden guard --once       # kill switch: check the exit node once and print the gate's position
exitwarden import-pihy2       # take over the state of a pi-hy2 installation (--apply applies it)
```

---

## 🔀 路由规则怎么写

在“路由分流”里每条规则填一个**值**并选**策略**（直连/代理/拦截），类型留“自动判别”即可：

| 你填的值 | 自动识别为 | 含义 |
|----------|-----------|------|
| `*.cn` 或 `.cn` | `DOMAIN-SUFFIX,cn` | 所有 `.cn` 域名 |
| `github.com` | `DOMAIN-SUFFIX,github.com` | github.com 及其子域 |
| `netflix` | `DOMAIN-KEYWORD,netflix` | 含该关键词的域名 |
| `ex*ple.com` | `DOMAIN-WILDCARD,ex*ple.com` | 通配符匹配 |
| `1.2.3.0/24` | `IP-CIDR,1.2.3.0/24` | IP 段 |
| `CN`（类型选 GEOIP） | `GEOIP,CN` | 中国大陆 IP（需地理库，见下） |

默认已内置：**`.cn` 域名直连，其余走代理**（刻意不含 GEOIP，做到“开箱即用、首次部署不依赖联网下载地理库”）。
想要更全面的“大陆 IP 直连”，**部署完成后**在面板加一条 `GEOIP,CN → 直连` 即可——此时 mihomo 已在运行，
会自动通过代理下载地理库。私有网段（`192.168/16`、`10/8`、`172.16/12` 等）始终强制直连，确保 SSH/局域网访问不受影响。

---

## 🔗 链式代理（住宅 IP 出口）

想让出口用上**其他国家家庭原生 IP**（更干净、不易被风控），但这类住宅 HTTP/SOCKS5 代理**从国内不能直连**——
在「节点」页点 **「+ 链式代理」** 手填表单即可：

1. 选 **类型**（SOCKS5 / HTTP），填住宅代理的 **服务器 / 端口 / 用户名 / 密码**（无鉴权可留空）；
2. **前置代理（必选）**：选一个国内可达的普通节点（hy2/vless/…），住宅代理会挂在它后面出网；
3. 添加后，节点列表里会显示 `链式→<前置节点名>` 标记，点圆点把它设为当前出口即可。

流量路径：`树莓派 → 前置节点(国内可达) → 住宅 IP 出口(国外家宽) → 互联网`。前置只能选「非链式」节点，
天然避免循环链；前置节点被删时，该链式出口会自动跳过、不会下发坏配置。

> 链式出口节点没有分享链接格式，**「导出节点链接」会自动跳过它们**——增删改请通过面板表单。
> 底层即 mihomo 的 [`dialer-proxy`](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/)。

---

## 🛡️ Kill switch

Off by default. Switch it on under 设置 → Kill switch, save, then use “应用配置并重启”.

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
  when the outage ends and says how long it lasted.
- With the firewall part on, the host has no internet access of its own while mihomo is stopped.
  `exitwarden update` cannot download in that state; switch the kill switch off first.
- Remote access that needs the internet itself (Tailscale, WireGuard to a public peer, a Cloudflare
  Tunnel without coexistence) is cut while mihomo is not running.
- `exitwarden status` shows the gate, the watchdog and the firewall unit;
  `exitwarden guard --once` runs one check by hand; the self-test has a "Kill switch" line.

---

## 📂 项目结构

```
LICENSE               MIT License
install.sh            一键引导脚本（复制到 /opt/exitwarden 并启动向导）
exitwarden/
  parser.py           节点链接解析（hysteria2/hy2/base64 订阅）
  config_gen.py       生成 mihomo config.yaml（自带零依赖 YAML 序列化）
  store.py            状态持久化（/etc/exitwarden/state.json）
  manager.py          TUN/下载/systemd/应用/状态/clash API
  guard.py            kill switch watchdog (checks the exit node, opens and closes the gate)
  wizard.py           交互式命令行向导
  webui.py            WebUI 服务 + REST API
  __main__.py         命令行入口（python3 -m exitwarden）
web/                  WebUI 前端（原生 HTML/CSS/JS，无框架）
test_smoke.py         offline regression suite
tests/netlab/         network lab: exitwarden against a real mihomo in network namespaces
docs/手动配置指南.md   原始逐步手动配置指南（原理参考）
```

运行期文件：mihomo 在 `/usr/local/bin/mihomo`，配置在 `/etc/mihomo/config.yaml`，
exitwarden 状态在 `/etc/exitwarden/state.json`（所有节点/规则/设置的唯一来源，配置由它生成）。

---

## 🛠️ 排错

| 现象 | 处理 |
|------|------|
| 出口 IP 不是节点地区 | 在“工具”里看配置、`exitwarden status` 看日志；确认节点本身可用 |
| 日志报证书错误 | 编辑节点勾选“跳过证书校验”，应用配置 |
| TUN 起不来 / operation not supported | 设置里把 TUN 协议栈改成 `gvisor`，应用配置 |
| 下载 mihomo 太慢/失败 | 设置里填“GitHub 下载镜像前缀”，或手动放二进制到 `/usr/local/bin/mihomo` 后重跑 `exitwarden install` |
| 忘记/想改面板密码 | 设置→面板访问→输入新密码保存；要取消密码勾选“取消密码保护”（取消后只能本机访问） |
| 面板打不开 | `systemctl status exitwarden-web`；确认端口与 `<树莓派IP>` 正确 |

更底层的原理与手动等价操作，见 [`docs/手动配置指南.md`](docs/手动配置指南.md)。

---

## ⚠️ 安全提示

WebUI 能修改系统级代理并以 root 运行后台服务，因此：

- 向导**强制设置访问密码**（留空会自动生成并显示）；**未设密码时面板只监听 `127.0.0.1`**，不会暴露到局域网。
- 登录有失败次数限制与延时（防爆破），token 有有效期；`state.json` / `config.yaml` 仅 root 可读（`600`）。
- clash 外部控制器被强制限定为本机回环、下载镜像强制 `https`，避免 SSRF 与二进制被替换；固定版本二进制校验 SHA-256。

请只在可信局域网内使用。本工具用于在你自己拥有的设备上配置合法代理。

---

## 🧪 开发 / 测试

零运行时依赖；回归自检只用标准库（装有 PyYAML 时再额外与其交叉校验，没有则自动跳过那部分）：

```bash
python3 test_smoke.py        # 开发期回归自检：协议解析 / 配置生成 / 脱敏 / YAML / 状态迁移 / 维护功能
pip install pyyaml           # 可选：开启与 PyYAML 的交叉校验（仅测试用，非运行时依赖）
```

> `test_smoke.py` 是**离线开发期**回归（不碰系统）；`exitwarden selftest` 是**运行期**体检（查这台机器此刻装好没、跑起来没、配置合不合法），两者互补。

`tests/netlab/run.py` is the network lab: it runs exitwarden against the pinned mihomo release
inside network namespaces. The lab is a home network with the machine under test, a second device
and a router, and an internet with sites, resolvers and proxy nodes that writes down where every
request came from. exitwarden is installed there with `install.sh` and the wizard; the scenarios
then check routing, the kill switch (a node that stops answering; mihomo stopped, restarting,
crashed; boot), gateway mode, IPv6, Cloudflare Tunnel coexistence, chained exits, subscriptions,
uninstalling and the takeover from pi-hy2.

```bash
python3 tests/netlab/run.py            # every scenario, about five minutes
python3 tests/netlab/run.py --list     # the scenario names
python3 tests/netlab/run.py NAME ...   # only these
```

Run it as an unprivileged user on Linux. It needs user namespaces and the commands `unshare`,
`nsenter`, `ip` and `nft`, and it downloads mihomo once into `.netlab/`. Everything it sets up lives
in namespaces of its own and is gone when it ends; the host's network, firewall and files are not
touched. A weakness that the lab demonstrates and the code does not close yet is printed as a
`gap` line.

CI 见 [`.github/workflows/test.yml`](.github/workflows/test.yml)（在 3.8 与 3.12 上跑上面的自检；并运行网络实验环境）。

代码注释里形如 `SEC-*/BUG-*/CONFLICT-*/DC-*/ROBUST-*/FRONT-*/FEAT-*` 的编号，是历次代码审查
发现项的稳定标签：每条注释自带完整说明、用作回归记忆，改动相关逻辑时勿无意回退（对应的逐轮
审查报告未随生产版仓库一起发布）。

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

## 📋 更新日志

### 0.2.0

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

### 0.1.0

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
