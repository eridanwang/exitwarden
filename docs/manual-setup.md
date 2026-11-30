# Manual setup: mihomo as a system-wide transparent proxy on a Raspberry Pi

This guide sets up by hand what exitwarden's wizard automates: the TUN device, the mihomo binary,
the config file, a systemd service and a check of the exit IP. Its example is a single Hysteria 2
node; exitwarden itself also handles vless, vmess, trojan, shadowsocks and tuic nodes.

> **Environment**: Raspberry Pi 5, Raspberry Pi OS (64-bit, Debian-based), root access.
>
> **Goal**: all traffic of the machine leaves transparently through a Hysteria 2 (hy2) node (TUN,
> system-wide). Once this is set up, Docker, Claude Code, apt, curl and every other program use
> the proxy automatically, **with no proxy settings of their own**.
>
> **Why mihomo and not plain hysteria**: mihomo uses **fake-ip and DNS hijacking**, so DNS is
> answered on the host and does not depend on the node forwarding UDP. The TUN mode of plain
> hysteria forwards DNS into the tunnel as UDP packets, and as soon as the node's UDP forwarding
> is unreliable everything stalls (DNS timeouts). fake-ip is what gets around this weak point,
> and it is also why the Windows clients work well.

---

## 0. Node details (the only place to change when you switch nodes)

| Field | Value |
|-------|-------|
| server | `your-node.example.com` |
| port | `443` |
| password | `your-node-password` (replace it with the password of your node) |
| sni | `your-node.example.com` |
| obfs (obfuscation) | none |

> If the password comes from a `hy2://` share link, turn each `%2F` in the link back into `/`
> before you enter it.
>
> These values belong to the `proxies:` section of the config file below; to switch nodes, change
> those few lines.

---

## 1. Prepare the TUN device

```bash
modprobe tun
echo tun > /etc/modules-load.d/tun.conf
ls -l /dev/net/tun   # fine if /dev/net/tun is listed
```

---

## 2. Install mihomo (ARM64)

> Note: after a reinstall of the system there is no proxy yet at this point, so this step **goes
> straight to GitHub and can be slow (several minutes); be patient**.

```bash
URL=$(curl -fsSL https://api.github.com/repos/MetaCubeX/mihomo/releases/latest \
  | grep browser_download_url \
  | grep 'mihomo-linux-arm64-v' \
  | grep '\.gz"' \
  | grep -vE 'compatible|go12' \
  | head -1 | cut -d'"' -f4)
echo "Downloading: $URL"
curl -fL --http1.1 --retry 5 --retry-delay 2 -o /tmp/mihomo.gz "$URL"
gunzip -f /tmp/mihomo.gz && chmod +x /tmp/mihomo && mv /tmp/mihomo /usr/local/bin/mihomo
mihomo -v   # the installation worked if this prints the version
```

**Two ways out when the download fails or is too slow:**

1. Open mihomo's GitHub releases page on a phone or a computer, download
   `mihomo-linux-arm64-vX.X.X.gz`, copy it to the host with a USB stick or `scp`, `gunzip` it and
   put it at `/usr/local/bin/mihomo`.
2. **The least effort**: keep a backup of the installed binary `/usr/local/bin/mihomo` and of the
   config file from step 3 somewhere **other than the host** (a computer, cloud storage). After a
   reinstall, copy both back and skip the download and the writing of the config.

---

## 3. Write the config file

```bash
mkdir -p /etc/mihomo
cat > /etc/mihomo/config.yaml << 'EOF'
mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
ipv6: false

dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29

tun:
  enable: true
  stack: system
  dns-hijack:
    - any:53
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true

proxies:
  - name: hy2
    type: hysteria2
    server: your-node.example.com
    port: 443
    password: "your-node-password"
    sni: your-node.example.com
    skip-cert-verify: false
    alpn:
      - h3
    up: 20 Mbps
    down: 100 Mbps

rules:
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - MATCH,hy2
EOF
```

What each part does:

- `dns` with `fake-ip`: DNS is resolved locally, which avoids the trouble with the node's UDP
  forwarding.
- `proxy-server-nameserver` (resolvers in mainland China): resolves the node's own name
  `your-node.example.com` over a direct connection. This avoids the deadlock in which resolving
  needs the node and reaching the node needs resolving.
- `dns-hijack: any:53`: intercepts every DNS query of the system and hands it to mihomo.
- The three `IP-CIDR ... DIRECT` rules: local networks go direct, which **keeps SSH to the host
  working**.
- `MATCH,hy2`: all other traffic goes through the node.

Check the syntax before going on:

```bash
mihomo -d /etc/mihomo -t   # fine when it prints "test is successful"
```

---

## 4. Run it as a system service that starts at boot

```bash
cat > /etc/systemd/system/mihomo.service << 'EOF'
[Unit]
Description=mihomo
After=network.target

[Service]
ExecStart=/usr/local/bin/mihomo -d /etc/mihomo
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now mihomo
```

---

## 5. Verify

```bash
sleep 5
journalctl -u mihomo -n 25 --no-pager
curl -m 20 https://api.ipify.org; echo
```

- The log is fine when it contains `Initial configuration complete` and
  `[TUN] default interface ... => wlan0` (or eth0).
- **When curl returns the node's exit IP (an address in your node's region), the whole machine is
  going through the proxy.**

From this point Docker, Claude Code, apt and everything else go through the node automatically,
with nothing further to configure.

---

## 6. (Optional) Deploy Portainer

> Requires Docker. With the proxy in effect, Docker pulls images through the node.

```bash
docker rm -f portainer 2>/dev/null
docker run -d -p 9443:9443 --name portainer --restart=always \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v portainer_data:/data \
  portainer/portainer-ce:latest
```

Open `https://<host-ip>:9443` in a browser, continue past the certificate warning, and set an
administrator password.

---

## 7. Tuning and troubleshooting

| Symptom | What to do |
|---------|------------|
| The speed is disappointing | Set `up` / `down` in the config close to your **actual line speed** (for a 200 Mbit/s line, `down: 200 Mbps`). Values that are too high make the connection unstable. Then `systemctl restart mihomo`. |
| The log reports a certificate error | Set `skip-cert-verify` to `true` and restart mihomo. |
| TUN does not come up / reports operation not supported | Change `stack: system` to `stack: gvisor` and restart. |
| `7890: address already in use` | Harmless. The local mixed proxy port is taken, which does not affect the system-wide TUN. `ss -ltnp \| grep 7890` shows what holds the port. |
| SSH to the host fails | It should not: the private ranges are set to `DIRECT`. If it does happen, make sure the three `IP-CIDR ... DIRECT` rules are still there. |
| You switched nodes | Change only server/port/password/sni in the `proxies:` section and restart mihomo. |

Commands you will use often:

```bash
systemctl restart mihomo          # restart after changing the config
systemctl status mihomo           # see whether it is running
journalctl -u mihomo -f           # follow the log
mihomo -d /etc/mihomo -t          # check the syntax after changing the config, before restarting
```

---

## 8. Disable or uninstall

```bash
systemctl disable --now mihomo   # stop it and remove it from boot (the tunnel closes at once)
rm -f /etc/systemd/system/mihomo.service
rm -rf /etc/mihomo
rm -f /usr/local/bin/mihomo
systemctl daemon-reload
```

---

## Backup checklist (keep these two before a reinstall and restoring is quick)

1. `/usr/local/bin/mihomo` (the binary)
2. `/etc/mihomo/config.yaml` (the config)

After reinstalling the system: prepare the TUN device (step 1), copy the two files back to their
places, create and start the service (step 4), and verify (step 5). This skips the download,
which is the slowest part.
