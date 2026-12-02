# Hardware checklist

This checklist validates a release of exitwarden on a real Raspberry Pi. The network lab
(`tests/netlab/run.py`) runs exitwarden against a real mihomo, but inside namespaces: its stand-in
for systemctl does not imitate unit ordering, `Restart=`, timers or the sandboxing options other
than `CapabilityBoundingSet=` and `NoNewPrivileges=`, its internet and its nodes are simulated, and
its browser is a headless Chromium. The items below cover what only real hardware shows. A person
works through them in about an hour; an item that needs something you do not have (IPv6 from the
ISP, cloudflared, pi-hy2) is marked as skipped in the sign-off, with the reason.

Each item says what to do, what to look at, and what counts as a pass.

## Before you start

You need:

- A Raspberry Pi with Raspberry Pi OS, on a home network, reachable over SSH. For item 2 it runs
  pi-hy2; otherwise exitwarden is not installed yet.
- The release archive `exitwarden-<version>.tar.gz` and its `SHA256SUMS`.
- Share links or a subscription of every protocol you use.
- A desktop computer and a phone on the same network.

Open a root shell on the Pi with `sudo -i`; every command below runs in it.

Note the home addresses, the ones the internet sees when traffic leaves directly. Run this on the
Pi before exitwarden (or pi-hy2) is installed, or open the two addresses in the browser of a
device that does not use the Pi:

```bash
curl -4 -s -m 10 https://api.ipify.org; echo
curl -6 -s -m 10 https://api64.ipify.org; echo
```

Several items use the watch loop. Start it in a second SSH session, as root:

```bash
while sleep 1; do echo "$(date +%T) $(curl -s -m 3 https://api.ipify.org)"; done
```

It prints the exit IP every second, and only the time while traffic is blocked. With the kill
switch on it must never print a home address.

## 1. Fresh installation (5 minutes)

Skip this item when you do item 2.

Do:

```bash
sha256sum -c SHA256SUMS
tar -xzf exitwarden-<version>.tar.gz
cd exitwarden-<version>
bash install.sh
```

Give the wizard your nodes, keep the defaults with Enter, and answer yes to the kill switch.
Then:

```bash
exitwarden version
exitwarden selftest
exitwarden selftest --leak
```

Look at: the `OK` of `sha256sum`, the exit IP of the wizard's step 6, the panel's address and
password at its end, and the summary line of both self-tests.

Pass: the archive is verified; the exit IP is the node's, not a home address; `exitwarden
version` prints the release's version; both self-tests report 0 failed.

## 2. Taking over a running pi-hy2 (10 minutes)

On a Pi where pi-hy2 runs (its panel answers, its mihomo carries traffic). Skip this item when
you have none, and do item 1 instead.

Do: unpack and verify the archive as in item 1, start the watch loop, then:

```bash
bash install.sh
```

Answer yes to "Take over pi-hy2 in place?", keep the imported values with Enter, and answer yes
to the kill switch. When the wizard has finished:

```bash
systemctl is-enabled pihy2-web.service pihy2-sub-update.timer
systemctl is-active pihy2-web.service
grep Description /etc/systemd/system/mihomo.service
ls /etc/systemd/system/mihomo.service.exitwarden-bak
journalctl -u mihomo --since "-15 min" -o cat | grep -E '^(Stopping|Started)'
exitwarden sub list
```

Look at: the watch loop during the wizard's step 5, the wizard's last lines, and the panel.

Pass:

- pi-hy2's panel and timer are `disabled`, and its panel is `inactive`.
- The unit's description is `mihomo (exitwarden)`, and there is no `.exitwarden-bak` copy.
- The journal shows mihomo stopped and started once.
- The watch loop never printed a home address.
- The panel answers on pi-hy2's port with pi-hy2's password, and shows pi-hy2's nodes,
  subscriptions and rules.
- The wizard's last lines list pi-hy2's files and give an `rm -rf` command for them. Do not run
  `pihy2 uninstall`: it would stop and disable the mihomo service, which belongs to exitwarden
  after the takeover.

## 3. systemd: the units, their sandboxing and their restarts (10 minutes)

Do:

```bash
systemd-analyze verify /etc/systemd/system/mihomo.service /etc/systemd/system/exitwarden-*.service /etc/systemd/system/exitwarden-sub-update.timer
systemctl show -p NoNewPrivileges -p CapabilityBoundingSet -p RestrictAddressFamilies mihomo exitwarden-firewall
grep CapBnd /proc/$(systemctl show -p MainPID --value mihomo)/status
systemctl show -p NoNewPrivileges -p ProtectKernelModules -p ProtectClock -p RestrictAddressFamilies exitwarden-web exitwarden-guard exitwarden-sub-update
```

Pass:

- `systemd-analyze verify` prints nothing about these units (lines about other units of the
  system do not count).
- mihomo has `NoNewPrivileges=yes` and exactly these capabilities: `cap_dac_override`,
  `cap_dac_read_search`, `cap_net_bind_service`, `cap_net_admin`, `cap_net_raw`,
  `cap_sys_ptrace` and `cap_sys_time`; its process shows `CapBnd: 0000000002083406`.
- exitwarden-firewall has `NoNewPrivileges=yes`, `cap_net_admin` only, and the address families
  `AF_UNIX` and `AF_NETLINK` only.
- The panel, the watchdog and the subscription update have `NoNewPrivileges=yes`,
  `ProtectKernelModules=yes`, `ProtectClock=yes`, and the address families `AF_UNIX`, `AF_INET`,
  `AF_INET6` and `AF_NETLINK` only.

The sandboxed services still do their work. Do: in the panel, tick gateway mode (开启全屋网关模式)
on the Settings tab, save (保存设置) and apply (应用配置); then

```bash
sysctl net.ipv4.ip_forward
nft list table inet exitwarden | grep gateway_guard
systemctl start exitwarden-sub-update.service
journalctl -u exitwarden-sub-update -n 10 -o cat
systemctl list-timers exitwarden-sub-update.timer
```

and switch gateway mode off again in the panel, save and apply.

Pass: the apply succeeds; forwarding is `1` and the table has the gateway guard; the subscription
update logs `Processed N subscription(s) and updated M node(s)` without a permission error; the
timer has a next run.

Restarts after a crash. Do, with the watch loop running and the kill switch on:

```bash
systemctl kill -s KILL mihomo; sleep 10; systemctl is-active mihomo; systemctl show -p NRestarts --value mihomo
systemctl kill -s KILL exitwarden-guard; sleep 10; systemctl is-active exitwarden-guard
systemctl kill -s KILL exitwarden-web; sleep 10; systemctl is-active exitwarden-web
exitwarden status
```

Pass: each service is `active` again (each one is started again 5 seconds after it ends: mihomo
and the panel after a failure, the watchdog whenever it ends); mihomo's restart count is at least
1; the watch loop shows a gap of a few seconds and never a home address; `exitwarden status` shows
the kill switch's gate open, the watchdog active and the firewall active.

A firewall table that another program removed. Do, with the kill switch on:

```bash
nft delete table inet exitwarden; sleep 40
nft list table inet exitwarden | grep -c chain
journalctl -u exitwarden-guard --since "-2 min" -o cat | grep 'table was gone'
```

Pass: the table is back with its chains (the count is not 0), and the watchdog's log says that it
loaded it again.

## 4. A real ISP with IPv6 (5 minutes)

Skip when `ip -6 route show default` prints nothing: the ISP gives this network no IPv6.

Do, with IPv6 not proxied (the default):

```bash
curl -6 -s -m 10 https://api64.ipify.org; echo
exitwarden selftest --leak
ip -6 addr show scope global
ping -6 -c 2 <global IPv6 address of another device on the LAN>
exitwarden settings route_exclude <the LAN's prefix, such as 2001:db8:1:2::/64> && exitwarden apply
ping -6 -c 2 <the same address>
exitwarden settings route_exclude "" && exitwarden apply
```

Pass: curl prints no address; the leak self-test's "IPv6 is rejected while it is not proxied" is
ok; the first ping fails (the IPv6 guard rejects it) and the second one answers.

Do, with IPv6 proxied:

```bash
exitwarden settings ipv6 true && exitwarden apply
curl -6 -s -m 10 https://api64.ipify.org; echo
exitwarden selftest --leak
exitwarden settings ipv6 false && exitwarden apply
```

Pass: curl prints the node's IPv6 address, or nothing when the node has no IPv6, never one of the
home prefix; the leak self-test's "IPv6 goes into the TUN device" is ok.

When you use gateway mode: open https://api64.ipify.org on a device that uses the Pi as its
gateway. Pass: it shows no address of the home prefix. A device that takes IPv6 from the router
sends it to the router directly, past the Pi, where no guard of exitwarden can reach it: switch
IPv6 off on that device or in the router's LAN settings.

## 5. Real nodes of each protocol (10 minutes)

For each protocol you use (hysteria2, vless, vmess, trojan, shadowsocks, tuic, a chained exit):

Do: on the Nodes tab (节点) click the dot in front of a node of that protocol, press latency test
(测速), then

```bash
exitwarden status --ip
exitwarden selftest --leak
```

Look at: the `Exit IP` line, and the leak self-test's line "TCP and UDP leave through the same
exit".

Pass: the panel shows a latency for the node; the exit IP is the node's, or for a chained exit the
residential proxy's, never a home address; the TCP and UDP line is ok. For an exit that cannot
carry UDP, such as a chained exit, the line may instead explain that UDP leaves through the node
that `udp_fallback=front` chose, as ok or as a warning, but it does not fail.

## 6. A real cloudflared (5 minutes)

Skip when the Pi runs no Cloudflare Tunnel.

Do:

```bash
exitwarden settings cloudflared_coexist true && exitwarden apply
systemctl restart cloudflared
sleep 30; journalctl -u cloudflared -n 30 --no-pager
exitwarden stop
```

With mihomo stopped, open a page that the tunnel serves on a phone on mobile data; then

```bash
exitwarden start
exitwarden settings cloudflared_coexist false && exitwarden apply
exitwarden selftest | grep -i 'host conflicts'
exitwarden settings cloudflared_coexist true && exitwarden apply
```

Pass: cloudflared's log shows its connections registered and no repeating reconnects; the page
loads also while mihomo is stopped; with coexistence off, the apply, the self-test's "No host
conflicts" line and the panel's banner warn that cloudflared runs without coexistence.

## 7. The panel in a desktop and a phone browser (10 minutes)

Do: open `http://<address of the Pi>:8088` on the desktop computer and on the phone, and log in.
On each: open every tab; select a node; press (测速); change the log level (日志级别), save
(保存设置) and apply (应用配置); move a node, by dragging on the desktop and with the arrow
buttons on the phone; watch the Traffic tab (流量); on the Tools tab (工具) run the self-test
(运行自检) and the leak self-test (运行泄漏自检).

Look at: the Chinese text, the icons, and the layout at the phone's width.

Pass: every text renders in a real font, without boxes or missing characters; the icons show;
nothing on the phone needs sideways scrolling; every action reports success; the Traffic tab
updates every two seconds.

## 8. HTTPS and its certificate warning (5 minutes)

Do: on the Settings tab, under panel access (面板访问), tick (使用 HTTPS) and save (保存面板设置).
The page shows the address at which the panel answers and the certificate's SHA-256 fingerprint.
Then

```bash
exitwarden status | grep Certificate
openssl x509 -in /etc/exitwarden/panel-cert.pem -noout -fingerprint -sha256
curl -s -m 5 http://127.0.0.1:8088/; echo "curl exit status $?"
```

and open `https://<address of the Pi>:8088` on the desktop computer and on the phone. Each browser
warns about the certificate; look at the certificate's SHA-256 fingerprint in the browser before
going on.

Pass: the browser's fingerprint is the one the panel, `exitwarden status` and openssl show; plain
HTTP gets no page (curl exits with a non-zero status and prints nothing); the panel works over
HTTPS on both. Untick (使用 HTTPS) afterwards if you want plain HTTP back, and open the address
the page then shows.

## 9. A power cut with the kill switch on (10 minutes)

Do: make sure the kill switch is on (`exitwarden settings kill_switch` shows
`kill_switch = true`). Pull the Pi's power plug, wait 10 seconds and plug it back in. While it
boots, keep reloading https://api.ipify.org on a device that uses the Pi as its gateway, if you
use gateway mode. As soon as SSH answers:

```bash
for u in nftables.service exitwarden-firewall.service network-pre.target NetworkManager.service mihomo.service exitwarden-guard.service exitwarden-web.service; do printf '%-32s %s\n' "$u" "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$u")"; done
nft list table inet exitwarden | grep chain
timedatectl show -p NTPSynchronized --value
exitwarden status
exitwarden selftest
ls -l /etc/exitwarden
```

On a system whose network is not managed by NetworkManager, put the name of its network service in
the list instead. Ten minutes after the boot:

```bash
journalctl -b -u exitwarden-sub-update -o cat | tail -n 2
```

Pass:

- The firewall unit's time is lower than those of `network-pre.target`, the network service and
  mihomo, and mihomo's is lower than those of the watchdog and the panel: the firewall is in place
  before the network comes up. When `nftables.service` is enabled, its time is lower than the
  firewall unit's (it prints 0 when the service is not enabled).
- The table `inet exitwarden` is loaded with its chains.
- The clock is synchronized (`yes`) within a few minutes: NTP gets through while mihomo is not
  running yet.
- `exitwarden status` shows mihomo active and the kill switch's gate open, watchdog active and
  firewall active; the self-test reports 0 failed.
- `/etc/exitwarden` holds no `state.json.bad`, and no `state.json.before-repair` file dated after
  the power cut.
- The gateway device never showed a home address.
- The subscription update ran ten minutes after the boot.

## 10. Uninstall (5 minutes)

Do:

```bash
exitwarden backup > /root/exitwarden-backup.json
exitwarden uninstall
systemctl list-unit-files 'exitwarden*' mihomo.service
nft list table inet exitwarden
ls -d /etc/exitwarden /usr/local/bin/mihomo /etc/mihomo
curl -s -m 10 https://api.ipify.org; echo
```

Pass: no exitwarden unit is listed; `mihomo.service` is gone when exitwarden wrote it or took it
over from pi-hy2, and back as it was when exitwarden had replaced a unit of the system's own; nft
says that the table does not exist; `/etc/exitwarden` is still there; curl prints the home address,
since traffic leaves directly without exitwarden.

Do:

```bash
exitwarden uninstall --purge
ls -d /etc/exitwarden /opt/exitwarden /usr/local/bin/exitwarden /usr/local/bin/mihomo /etc/mihomo
```

Pass: `/etc/exitwarden`, `/opt/exitwarden` and the `exitwarden` command are gone. The mihomo
binary and `/etc/mihomo` are gone after a fresh installation (item 1), and still there, with the
config they had before exitwarden, when they were there before it (item 2).

## Sign-off

Note the release, the Pi's model, the system and the date, then tick each item or write why it was
skipped:

- [ ] 1. Fresh installation, or 2. Taking over a running pi-hy2
- [ ] 3. systemd: the units, their sandboxing and their restarts
- [ ] 4. A real ISP with IPv6
- [ ] 5. Real nodes of each protocol
- [ ] 6. A real cloudflared
- [ ] 7. The panel in a desktop and a phone browser
- [ ] 8. HTTPS and its certificate warning
- [ ] 9. A power cut with the kill switch on
- [ ] 10. Uninstall

The release passes when every item that was not skipped passed.
