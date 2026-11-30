#!/usr/bin/env python3
"""exitwarden 回归自检：协议解析 / 配置生成 / 脱敏 / YAML / 状态迁移。

零运行时依赖；装有 PyYAML 时额外与其交叉校验生成与解析结果（没有则自动跳过那部分）。
直接运行： python3 test_smoke.py  —— 任一断言失败即以非零退出码结束，便于 CI 捕获。
"""
import atexit
import base64
import itertools
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# The whole run stays inside one private scratch directory, removed at exit. State, logs and
# temporary files live there; every fixed system path in the paths module points into it; and
# commands that manage the host are answered with "not available". Running the suite, as any
# user including root, leaves the machine exactly as it was.
_ROOT = tempfile.mkdtemp(prefix="exitwarden-test-")
atexit.register(shutil.rmtree, _ROOT, True)
for _d in ("state", "log", "tmp", "mihomo", "systemd", "opt", "misc"):
    os.mkdir(os.path.join(_ROOT, _d))
_TMP = os.path.join(_ROOT, "tmp")
os.chmod(_TMP, 0o1777)                  # like /tmp, so a mode change by the code under test shows
os.environ["EXITWARDEN_DIR"] = os.path.join(_ROOT, "state")
os.environ["EXITWARDEN_LOG_DIR"] = os.path.join(_ROOT, "log")
tempfile.tempdir = _TMP
_serial = itertools.count()


def _tmp(suffix=""):
    """A fresh file path in the scratch directory; nothing is created."""
    return os.path.join(_TMP, f"f{next(_serial)}{suffix}")


from exitwarden import parser, config_gen, yaml_lite, store  # noqa: E402
from exitwarden import paths, host, controller  # noqa: E402
from exitwarden import apply, backup, deploy, health, killswitch, mihomo, net, notify  # noqa: E402

paths.MIHOMO_BIN = os.path.join(_ROOT, "misc", "mihomo")           # stays absent: mihomo "not installed"
paths.MIHOMO_DIR = os.path.join(_ROOT, "mihomo")
paths.MIHOMO_CONFIG = os.path.join(paths.MIHOMO_DIR, "config.yaml")
paths.MIHOMO_SERVICE = os.path.join(_ROOT, "systemd", "mihomo.service")
paths.WEBUI_SERVICE = os.path.join(_ROOT, "systemd", "exitwarden-web.service")
paths.SUB_SERVICE = os.path.join(_ROOT, "systemd", "exitwarden-sub-update.service")
paths.SUB_TIMER = os.path.join(_ROOT, "systemd", "exitwarden-sub-update.timer")
paths.GUARD_SERVICE = os.path.join(_ROOT, "systemd", "exitwarden-guard.service")
paths.KILLSWITCH_SERVICE = os.path.join(_ROOT, "systemd", "exitwarden-killswitch.service")
paths.INSTALL_DIR = os.path.join(_ROOT, "opt", "exitwarden")
paths.CLI_WRAPPER = os.path.join(_ROOT, "misc", "exitwarden")
paths.TUN_MODULE_CONF = os.path.join(_ROOT, "misc", "exitwarden-tun.conf")
paths.SYSCTL_FILE = os.path.join(_ROOT, "misc", "99-exitwarden.conf")
paths.PIHY2_STATE = os.path.join(_ROOT, "misc", "pihy2-state.json")
paths.PIHY2_UNITS = (os.path.join(_ROOT, "systemd", "pihy2-web.service"),
                     os.path.join(_ROOT, "systemd", "pihy2-sub-update.timer"))
_HOST_COMMANDS = {"systemctl", "journalctl", "ip", "sysctl", "modprobe", "git", "nft", "systemd-run"}
_HOST_CALLS = []                         # every host command the code under test asked for
_real_run = host.run


def _run(cmd, check=False, timeout=60):
    if cmd and os.path.basename(str(cmd[0])) in _HOST_COMMANDS:
        _HOST_CALLS.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 1, "", "not available in the test run")
    return _real_run(cmd, check=check, timeout=timeout)


host.run = _run


def _no_controller(*args, **kwargs):
    raise OSError("no mihomo controller in the test run")


controller.request = _no_controller    # a test that needs the controller API installs a fake one
_select_exit = controller.select_exit


def _select_exit_once(settings, attempts=1, pause=0):
    """select_exit without its waiting for a controller, which the test run does not have."""
    return _select_exit(settings, attempts, pause)


controller.select_exit = _select_exit_once

try:
    import yaml as PYYAML
except ImportError:
    PYYAML = None

FAILS = []


def check(name, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond else f": {detail}"))
    if not cond:
        FAILS.append(name)


def section(title):
    print("==", title, "==")


# 1. 六协议 parse -> node_to_link -> parse 往返一致
section("protocol round-trip")
_vmess = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "m", "add": "v.com", "port": "443", "id": "vmid", "aid": "0",
    "net": "ws", "path": "/wp", "host": "wh", "tls": "tls"}).encode()).decode()
_ss = "ss://" + base64.b64encode(b"aes-256-gcm:sspw").decode() + "@ss.com:8388#s"
LINKS = [
    "hysteria2://p%3Aa%23ss@1.2.3.4:443/?sni=h.com&obfs=salamander&obfs-password=op&insecure=1#nm",
    "vless://uuid@[2001:db8::1]:8443?security=reality&pbk=PB&sid=SS&type=ws&path=/x&host=h.com#v",
    _vmess,
    "trojan://pw@t.com:443?sni=s.com&alpn=h2,http/1.1#tj",
    _ss,
    "tuic://id:pp@tu.com:443?congestion_control=bbr&alpn=h3#tu",
]
for link in LINKS:
    n = parser.parse_link(link)
    n2 = parser.parse_link(parser.node_to_link(n))
    same = (n.get("server") == n2.get("server") and n.get("port") == n2.get("port")
            and n.get("password", "") == n2.get("password", "")
            and n.get("uuid", "") == n2.get("uuid", ""))
    check(f"round-trip {n['type']}", same, f"{n} != {n2}")

# 2. 配置生成对脏数据稳健，且规则值无法注入 YAML 结构
section("config generation")
NODES = [
    {"id": "n1", "type": "hysteria2", "name": 'weird: #n "q\' {b}',
     "server": "1.2.3.4", "port": 443, "password": "p:a#s s/+w@rd"},
    {"id": "n2", "type": "vless", "name": "PROXY", "server": "2001:db8::1", "port": 8443,
     "uuid": "uuidsecretZ", "tls": True, "network": "ws", "ws_path": "/p", "ws_host": "a.com"},
    {"id": "n3", "type": "ss", "name": "AUTO", "server": "e.com", "port": 8388,
     "cipher": "aes-256-gcm", "password": "pw"},
]
RULES = [{"value": "*.cn", "policy": "DIRECT", "type": "auto"},
         {"value": 'evil"\ninjected: true\nrules: [x]', "policy": "PROXY", "type": "domain"}]
SETTINGS = dict(config_gen.DEFAULT_SETTINGS)
SETTINGS["secret"] = "deadbeefcafe"
text = config_gen.render(NODES, RULES, SETTINGS)
check("render returns text", bool(text) and "proxies:" in text)
if PYYAML:
    doc = PYYAML.safe_load(text)
    check("output parses as YAML", isinstance(doc, dict))
    check("no top-level YAML injection", "injected" not in doc)
    check("rules stays a list", isinstance(doc.get("rules"), list))
    check("all 3 proxies present", len(doc.get("proxies", [])) == 3, str(len(doc.get("proxies", []))))
    check("reserved name PROXY renamed", all(p["name"] != "PROXY" for p in doc["proxies"]))
    _h2 = [p for p in doc["proxies"] if p["type"] == "hysteria2"][0]
    check("special-char password intact", _h2["password"] == "p:a#s s/+w@rd", repr(_h2["password"]))

# 2b. 链式代理：http/socks5 经 dialer-proxy 挂在前置节点后；前置缺失则跳过
section("chained proxy (dialer-proxy)")
_CHAIN = [
    {"id": "n1", "type": "hysteria2", "name": "relay", "server": "r.com", "port": 443, "password": "p"},
    {"id": "n2", "type": "socks5", "name": "home-exit", "server": "10.0.0.9", "port": 1080,
     "username": "u", "password": "pw", "dialer_proxy": "n1"},
    {"id": "n3", "type": "http", "name": "home-http", "server": "10.0.0.10", "port": 8080,
     "tls": True, "dialer_proxy": "n1"},
    {"id": "n4", "type": "socks5", "name": "dangling", "server": "10.0.0.11", "port": 1080,
     "dialer_proxy": "ghost"},   # 前置不存在 -> 应被跳过
    {"id": "n5", "type": "socks5", "name": "no-front", "server": "10.0.0.12", "port": 1080},  # 缺前置 -> 跳过
]
_ctext = config_gen.render(_CHAIN, [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))
check("chain render has proxies", "proxies:" in _ctext)
check("dialer-proxy emitted in text", "dialer-proxy:" in _ctext)
# 出口节点的 password 在预览/打印时同样脱敏（redact_secrets 按行匹配 password: 键，覆盖 http/socks5）
check("socks5 exit password redacted", "pw" not in config_gen.redact_secrets(_ctext))
if PYYAML:
    _cdoc = PYYAML.safe_load(_ctext)
    _byname = {p["name"]: p for p in _cdoc["proxies"]}
    check("socks5 exit emitted", _byname.get("home-exit", {}).get("type") == "socks5")
    check("http exit emitted", _byname.get("home-http", {}).get("type") == "http")
    check("dialer-proxy resolves to front display name",
          _byname.get("home-exit", {}).get("dialer-proxy") == "relay", str(_byname.get("home-exit")))
    check("dangling-front chain node skipped", "dangling" not in _byname, str(list(_byname)))
    check("missing-front chain node skipped", "no-front" not in _byname, str(list(_byname)))
    check("front relay node still present", "relay" in _byname)
# node_to_link 对 http/socks5 抛错（无分享链接格式）-> 导出跳过
_ne = False
try:
    parser.node_to_link({"type": "socks5", "name": "x", "server": "s", "port": 1080})
except parser.ParseError:
    _ne = True
check("node_to_link refuses http/socks5", _ne)

# 2c. dialer-proxy 引用的显示名必须与 display_names()（面板 clash API 切换/测速用的名字）一致：
# 前置节点名被去重时（两个 relay -> relay / relay #2）渲染端与 API 端仍要对齐，
# 否则面板会按不存在的名字去切换/测速。这是链式代理可用性的关键不变量。
_DEDUP = [
    {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
    {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f2"},
]
_dn = config_gen.display_names(_DEDUP)
if PYYAML:
    _ddoc = PYYAML.safe_load(config_gen.render(_DEDUP, [], dict(config_gen.DEFAULT_SETTINGS, secret="x")))
    _exitp = next(p for p in _ddoc["proxies"] if p["type"] == "socks5")
    check("dialer-proxy matches display_names under dedup",
          _exitp.get("dialer-proxy") == _dn.get("f2") == "relay #2",
          str((_exitp.get("dialer-proxy"), _dn.get("f2"))))

# 3. 脱敏：节点密码/UUID/混淆密码/secret 全部打码且仍是合法 YAML
section("secret redaction")
red = config_gen.redact_secrets(text)
check("password redacted", "p:a#s s/+w@rd" not in red)
check("uuid redacted", "uuidsecretZ" not in red)
check("clash secret redacted", "deadbeefcafe" not in red)
check("mask present", "******" in red)
check("non-secret field intact (server)", "1.2.3.4" in red)
if PYYAML:
    check("redacted still valid YAML", isinstance(PYYAML.safe_load(red), dict))

# 4. yaml_lite 解析 Clash 订阅（嵌套 / 流式映射）与 PyYAML 一致
section("yaml_lite")
CLASH = """proxies:
  - name: a
    type: ss
    server: a.com
    port: 8388
    cipher: aes-256-gcm
    password: "p#1"
  - name: b
    type: vmess
    server: b.com
    port: 443
    uuid: bb
    network: ws
    ws-opts:
      path: /x
      headers: {Host: h.com}
"""
d = yaml_lite.load(CLASH)
check("yaml_lite proxies count", len(d["proxies"]) == 2, str(d))
check("yaml_lite nested header", d["proxies"][1]["ws-opts"]["headers"]["Host"] == "h.com")
ny, ey = parser.parse_clash_yaml(CLASH)
check("parse_clash_yaml nodes", len(ny) == 2, f"{len(ny)} {ey}")
if PYYAML:
    check("yaml_lite agrees with PyYAML", d == PYYAML.safe_load(CLASH), str(d))

# 块标量保留相对缩进（I2 修复点）
BLOCK = "root:\n  text: |\n    line1\n      indented2\n    line3\n"
bd = yaml_lite.load(BLOCK)
check("block scalar keeps relative indent",
      bd["root"]["text"] == "line1\n  indented2\nline3", repr(bd["root"]["text"]))

# 5. 脏 state.json 被非破坏性修复且仍能渲染
section("store migration")
bad = {"nodes": ["x",
                 {"name": 2024, "type": "ss", "server": "a", "port": "443", "id": "n1"},
                 {"type": "ss", "server": "b", "id": "n1"}],
       "settings": "pwned", "webui": ["x"],
       "rules": ["bad", {"value": "a", "policy": "DIRECT"}], "active": "ghost"}
p = _tmp()
with open(p, "w") as f:
    f.write(json.dumps(bad))
st = store.Store(p)
os.remove(p)
check("non-dict nodes dropped", all(isinstance(x, dict) for x in st.data["nodes"]))
check("settings repaired to dict", isinstance(st.data["settings"], dict))
check("webui repaired to dict", isinstance(st.data["webui"], dict))
check("secret regenerated", isinstance(st.data["settings"].get("secret"), str)
      and bool(st.data["settings"]["secret"]))
check("node ids unique", len({x["id"] for x in st.data["nodes"]}) == len(st.data["nodes"]))
rt = st.render_config()
check("repaired state renders", "rules:" in rt)
if PYYAML:
    check("repaired render valid YAML", isinstance(PYYAML.safe_load(rt), dict))

# 6. 向导镜像选填：归一 / 校验 / 架构门控（桩掉真实 DNS 与 input，不打网络）
section("wizard mirror prompt")
from exitwarden import wizard  # noqa: E402

_orig_resolve, _orig_ask = net.resolve_public, wizard.ask


def _fake_resolve(host):
    if host in ("ghproxy.com", "gh.test"):
        return ["1.2.3.4"]
    raise ValueError("blocked/internal/unresolvable")


def _mirror(seq):
    _it = iter(seq)
    wizard.ask = lambda prompt, default="": next(_it)
    return wizard._ask_mirror("")


def _mirror_real(seq, default):
    # 模拟真实 ask 语义：空输入回落 default（_mirror 的桩忽略 default，故另写一个用于验证“回车=默认”路径）
    _it = iter(seq)
    wizard.ask = lambda prompt, d="": (next(_it) or d)
    return wizard._ask_mirror(default)


net.resolve_public = _fake_resolve
try:
    check("mirror empty -> direct", _mirror([""]) == "")
    check("mirror '-' -> direct", _mirror(["-"]) == "")
    check("mirror bare host -> https", _mirror(["ghproxy.com"]) == "https://ghproxy.com")
    check("mirror http rejected then accepts https",
          _mirror(["http://gh.test", "https://gh.test/"]) == "https://gh.test/")
    check("mirror LAN rejected then direct",
          _mirror(["https://192.168.1.2:8080/", "-"]) == "")
    check("arch gate: arm64 supported, armv7 not",
          "arm64" in mihomo.PINNED_SHA256 and "armv7" not in mihomo.PINNED_SHA256)
    # 重新部署死循环修复：带进来的旧默认镜像失效时，连按回车不再卡死——首次失败即清默认，二次回车=直连
    check("stale default mirror does not trap on enter",
          _mirror_real(["", ""], "https://gh-proxy.org/") == "")
    # 回车保留仍有效的旧默认镜像
    check("valid default mirror kept on enter",
          _mirror_real([""], "https://ghproxy.com/") == "https://ghproxy.com/")
finally:
    net.resolve_public, wizard.ask = _orig_resolve, _orig_ask

# 7. 维护功能：恢复默认设置 / 卸载命令构造 / 运行期自检（FEAT-2/3/4）
section("maintenance features")

# restore_default_settings：重置设置但保留 secret 与节点/规则；结果与 DEFAULT_SETTINGS 一致（除 secret）
_sp = _tmp()
_sst = store.Store(_sp)
_sst.add_node({"type": "ss", "name": "x", "server": "a.com", "port": 8388,
               "cipher": "aes-256-gcm", "password": "pw"})
_sst.data["settings"]["mixed_port"] = 1234
_sst.data["settings"]["log_level"] = "debug"
_sst.data["settings"]["github_mirror"] = "https://m.example/"
_old_secret = _sst.data["settings"]["secret"]
_sst.restore_default_settings()
if os.path.exists(_sp):
    os.remove(_sp)
check("restore resets changed setting", _sst.data["settings"]["mixed_port"] == 7890)
check("restore clears mirror", _sst.data["settings"]["github_mirror"] == "")
check("restore keeps clash secret", _sst.data["settings"]["secret"] == _old_secret)
check("restore keeps nodes", len(_sst.data["nodes"]) == 1)
check("restore equals DEFAULT_SETTINGS sans secret",
      {k: v for k, v in _sst.data["settings"].items() if k != "secret"}
      == {k: v for k, v in config_gen.DEFAULT_SETTINGS.items() if k != "secret"})
# 默认值的可变 list 不与模块级 DEFAULT_SETTINGS 共享同一对象（避免原地改写污染下一次恢复）
_sst.data["settings"]["dns_china"].append("8.8.4.4")
check("restore does not alias DEFAULT_SETTINGS lists",
      "8.8.4.4" not in config_gen.DEFAULT_SETTINGS["dns_china"])

# 卸载子进程命令构造：末位带/不带 --purge，且始终含 `-m exitwarden uninstall`
_argv = deploy._uninstall_argv(False)
check("uninstall argv has module entry", _argv[1:4] == ["-m", "exitwarden", "uninstall"])
check("uninstall argv no purge by default", "--purge" not in _argv)
check("uninstall argv purge appends flag", deploy._uninstall_argv(True)[-1] == "--purge")

# self_test：结构完整、状态合法、单项兜底不抛异常（本机通常无 mihomo -> binary 判 fail）
_tp = _tmp()
_tst = store.Store(_tp)
_res = health.self_test(_tst, probe_ip=False)  # probe_ip=False：不打网络，CI 可跑
if os.path.exists(_tp):
    os.remove(_tp)
check("self_test returns non-empty checks", isinstance(_res.get("checks"), list) and bool(_res["checks"]))
check("self_test summary totals match", sum(_res["summary"].values()) == len(_res["checks"]))
check("self_test rows well-formed",
      all({"key", "label", "status", "detail"} <= set(c)
          and c["status"] in ("ok", "warn", "fail", "skip") for c in _res["checks"]))
check("self_test ok flag reflects fails",
      _res["ok"] == (_res["summary"]["fail"] == 0))
check("self_test covers core checks",
      {"binary_installed", "config", "service_active", "egress", "state_perm", "logs", "udp_guard", "geodata"}
      <= {c["key"] for c in _res["checks"]})

# 8. v1.1 加固与可观测性：DNS 显式 ipv6 / respect-rules / redact username /
#    日志(scrub+read_logs) / 去重顺序无关 / 订阅 last_error
section("v1.1 hardening & observability")
from exitwarden import log as _logmod  # noqa: E402

# DNS 段显式 ipv6 跟随顶层；respect-rules 默认关、开启才下发
_d = config_gen.build_config(
    [{"id": "n1", "type": "hysteria2", "name": "x", "server": "1.1.1.1", "port": 443, "password": "p"}],
    [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))
check("dns ipv6 explicit follows top", _d["dns"].get("ipv6") is False)
check("respect-rules omitted by default", "respect-rules" not in _d["dns"])
check("respect-rules emitted when on",
      config_gen.build_config([], [], dict(config_gen.DEFAULT_SETTINGS, secret="x",
                                          dns_respect_rules=True))["dns"].get("respect-rules") is True)

# redact 覆盖 http/socks5 出口的 username（链式出口半敏感凭据）
_red2 = config_gen.redact_secrets(config_gen.render([
    {"id": "n1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080,
     "username": "secretuser", "password": "pw", "dialer_proxy": "n0"},
    {"id": "n0", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "fp"},
], [], dict(config_gen.DEFAULT_SETTINGS, secret="x")))
check("socks5 username redacted", "secretuser" not in _red2)

# 链式 dialer-proxy 引用的显示名与输入顺序无关（_dedup_names 按稳定 id 编号）：
# 打乱顺序，f2 恒为 "relay #2"，c1 的前置仍解析到它（面板切换/测速不会命中错节点）
_or_a = [
    {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
    {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f2"},
]
_dn_a, _dn_b = config_gen.display_names(_or_a), config_gen.display_names(list(reversed(_or_a)))
check("dedup name order-independent (f2)", _dn_a.get("f2") == _dn_b.get("f2") == "relay #2")

# 订阅 last_error：失败记录、成功清空、迁移补默认
_sp2 = _tmp()
_st2 = store.Store(_sp2)
_sub = _st2.add_subscription("s", "https://x.invalid/y")
_st2.mark_subscription_error(_sub["id"], "拉取超时")
_st2.save()
check("sub last_error recorded", store.Store(_sp2).get_subscription(_sub["id"])["last_error"] == "拉取超时")
_st3 = store.Store(_sp2)
_st3.set_subscription_nodes(_sub["id"], [{"type": "ss", "name": "z", "server": "z.com", "port": 8388,
                                          "cipher": "aes-256-gcm", "password": "p"}])
check("sub last_error cleared on success", _st3.get_subscription(_sub["id"])["last_error"] == "")
os.remove(_sp2)
_sp3 = _tmp()
with open(_sp3, "w") as _f:
    json.dump({"nodes": [], "subscriptions": [{"id": "s1", "name": "old", "url": "u", "count": 0, "updated": ""}]}, _f)
check("migrate backfills last_error", "last_error" in store.Store(_sp3).data["subscriptions"][0])
os.remove(_sp3)

# 日志：scrub 已知密钥；read_logs 读取/过滤；setup 不可写时不崩（写到可写临时文件）
_tmplog = _tmp(".log")
_logmod.setup_logging("DEBUG", _tmplog)
_lg = _logmod.get_logger("test")
_lg.warning("probe password=hunter2 uuid=abc")
_lg.error("plain marker-XYZ line")
_logmod.setup_logging("DEBUG", _tmplog)   # 幂等：第二次不应重复挂 handler
with open(_tmplog, "r", encoding="utf-8") as _f:
    _raw = _f.read()
check("log scrubs secret values", "hunter2" not in _raw and "abc" not in _raw)
check("log keeps non-secret text", "marker-XYZ" in _raw)
check("read_logs level filter", any("marker-XYZ" in _l for _l in _logmod.read_logs(0, "ERROR"))
      and not any("probe" in _l for _l in _logmod.read_logs(0, "ERROR")))
check("read_logs grep filter", any("marker-XYZ" in _l for _l in _logmod.read_logs(0, "", "marker-XYZ")))
os.remove(_tmplog)

# 9. v1.2 性能 + UDP 安全
section("v1.2 perf & udp safety")
_S2 = dict(config_gen.DEFAULT_SETTINGS, secret="x")
_N2 = [
    {"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"},
    {"id": "n2", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"},
    {"id": "n3", "type": "vmess", "name": "m", "server": "3.3.3.3", "port": 443, "uuid": "u"},
    {"id": "n4", "type": "ss", "name": "s", "server": "4.4.4.4", "port": 8388,
     "cipher": "aes-256-gcm", "password": "p"},
]
_cfg2 = config_gen.build_config(_N2, [], _S2)
check("tcp-concurrent emitted", _cfg2.get("tcp-concurrent") is True)
check("keep-alive-interval emitted", _cfg2.get("keep-alive-interval") == 30)
check("keep-alive-idle emitted", _cfg2.get("keep-alive-idle") == 600)
_auto = config_gen.build_config(_N2, [], dict(_S2, auto_interval=120, auto_tolerance=10))
_ag = [g for g in _auto["proxy-groups"] if g["name"] == "AUTO"][0]
check("AUTO interval configurable", _ag["interval"] == 120)
check("AUTO tolerance configurable", _ag["tolerance"] == 10)
check("mux absent by default", all("mux" not in p for p in _cfg2["proxies"]))
_vm = [p for p in config_gen.build_config(_N2, [], dict(_S2, mux_enabled=True))["proxies"]
       if p["type"] == "vmess"][0]
check("mux emitted when on", _vm.get("mux") is True and "mux-opts" in _vm)
_by = {p["type"]: p for p in _cfg2["proxies"]}
check("vless udp default true", _by["vless"].get("udp") is True)
check("hysteria2 has no udp field", "udp" not in _by["hysteria2"])
_nby = {p["type"]: p for p in config_gen.build_config(_N2, [], dict(_S2, disable_proxy_udp=True))["proxies"]}
check("force-tcp disables vless udp", _nby["vless"].get("udp") is False)
check("force-tcp disables ss udp", _nby["ss"].get("udp") is False)
check("force-tcp leaves hy2 untouched", "udp" not in _nby["hysteria2"])
_ndudp = config_gen.build_config(
    [{"id": "x", "type": "vless", "name": "x", "server": "9.9.9.9", "port": 443, "uuid": "u", "udp": False}],
    [], _S2)
check("node-level udp:false respected", _ndudp["proxies"][0].get("udp") is False)
check("normalize coerces udp string false", parser.normalize_node({"type": "vless", "udp": "false"}).get("udp") is False)
check("normalize coerces udp string 1", parser.normalize_node({"type": "vless", "udp": "1"}).get("udp") is True)

# 10. v1.3 可运维性：备份/恢复、更新、告警、地理库自检
section("v1.3 operability")
# 备份/恢复往返（隔离临时路径）；恢复经 _migrate 清洗，脏备份（非对象）被拒
_sp4 = _tmp()
_st4 = store.Store(_sp4)
_st4.add_node({"type": "ss", "name": "bk", "server": "bk.com", "port": 8388,
               "cipher": "aes-256-gcm", "password": "p"})
_st4.data["settings"]["mixed_port"] = 9999
_st4.save()
_bk = backup.backup_state(_sp4)
check("backup returns full state", isinstance(_bk, dict) and _bk.get("settings", {}).get("mixed_port") == 9999)
_okr, _msgr = backup.restore_state(_bk, _sp4)
check("restore ok with counts", _okr and "State restored: nodes 1" in _msgr, _msgr)
_okbad, _ = backup.restore_state(["not", "a", "dict"], _sp4)
check("restore rejects non-dict backup", not _okbad)
os.remove(_sp4)
# 更新：no-op 返回 ok；非 git 安装目录被识别（不触发真实 git/下载）
_oku, _msgu = deploy.update(mihomo=False, code=False)
check("update no-op ok", _oku and "Update complete" in _msgu, _msgu)
_okc, _msgc = deploy.update(mihomo=False, code=True)
check("update detects non-git dir", _okc and "git" in _msgc)
# 告警：无 webhook / 内网 webhook / 非 http(s) webhook 都不抛（SSRF 在发送期拦）
notify.notify({}, "t", "m")
notify.notify({"webhook_url": "http://127.0.0.1:9/x"}, "t", "m")
notify.notify({"webhook_url": "ftp://x"}, "t", "m")
check("notify never raises", True)

# 11. v1.3.1 审计修复：scrub URL/bearer 脱敏（H1/H3）+ 新端点鉴权/host 守卫集成测试（L1）
section("v1.3.1 audit fixes")
check("scrub strips URL userinfo", "mypass123" not in _logmod._scrub("fail https://u:mypass123@h/x"))
check("scrub redacts Authorization bearer", "eyJabc" not in _logmod._scrub("Authorization: Bearer eyJabc.def"))
check("scrub still redacts KV", "sekret" not in _logmod._scrub("password=sekret"))

import threading
import urllib.parse
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import exitwarden.store as _sm
import exitwarden.webui as _w
_RealStore = _sm.Store


def _req(method, path, port, headers=None, body=None):
    h = {"X-Requested-With": "exitwarden"}
    if headers:
        h.update(headers)
    data, url = None, f"http://127.0.0.1:{port}{path}"
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        r = urllib.request.urlopen(req, timeout=5)
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def _serve(sp):
    _sm.Store = lambda path=None: _RealStore(sp)
    _w.Store = _sm.Store
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _w.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# A. 设了密码：新端点须鉴权
_spA = _tmp()
_stA = _RealStore(_spA)
_stA.data["webui"]["password"] = "testpw"
_stA.save()
srvA = _serve(_spA)
portA = srvA.server_address[1]
try:
    check("authinfo public", _req("GET", "/api/authinfo", portA)[0] == 200)
    check("syslogs requires auth", _req("GET", "/api/syslogs", portA)[0] == 401)
    check("backup requires auth", _req("GET", "/api/backup", portA)[0] == 401)
    st, b = _req("POST", "/api/login", portA, body={"password": "testpw"})
    token = json.loads(b).get("token", "") if st == 200 else ""
    check("login works", st == 200 and bool(token))
    check("syslogs ok with token", _req("GET", "/api/syslogs", portA, {"Authorization": "Bearer " + token})[0] == 200)
    st, b = _req("GET", "/api/backup", portA, {"Authorization": "Bearer " + token})
    check("backup ok with token", st == 200 and "state" in b)
    st, b = _req("POST", "/api/restore", portA, {"Authorization": "Bearer " + token},
                 body={"state": _RealStore(_spA).data})
    check("restore ok with token", st == 200)
finally:
    srvA.shutdown(); srvA.server_close()
    _sm.Store = _RealStore; _w.Store = _RealStore
    if os.path.exists(_spA):
        os.remove(_spA)

# B. 未设密码 + 域名 Host：rebinding 守卫拒绝；本机 IP 放行
_spB = _tmp()
_RealStore(_spB).save()   # password 空
srvB = _serve(_spB)
portB = srvB.server_address[1]
try:
    check("rebinding host rejected (no pw)", _req("GET", "/api/state", portB, {"Host": "evil.attacker.com"})[0] == 403)
    check("localhost host allowed (no pw)", _req("GET", "/api/state", portB)[0] == 200)
finally:
    srvB.shutdown(); srvB.server_close()
    _sm.Store = _RealStore; _w.Store = _RealStore
    if os.path.exists(_spB):
        os.remove(_spB)

# 12. v1.3.2 第二轮审计修复：scrub 绕过(A1/A2/A4/A8) + 悬空 dialer-proxy(A3) + 恶意 id(A5)
section("v1.3.2 second-audit fixes")
_scr = _logmod._scrub
check("scrub @ in password (A2)", "ss" not in _scr("https://user:p@ss@sub.host/x") and "user:p" not in _scr("https://user:p@ss@sub.host/x"))
check("scrub keeps @ in query (A2 no false+)", "a@b.com" in _scr("GET https://example.com/p?email=a@b.com"))
check("scrub dict repr auth (A1)", "dXNlcjpwYXNz" not in _scr("{'authorization': 'Basic dXNlcjpwYXNz'}"))
check("scrub json repr auth (A1)", "abc.def.ghi" not in _scr('{"Authorization": "Token abc.def.ghi"}'))
check("scrub quoted bare value (A4)", "secret123" not in _scr("ValueError: node password 'secret123' invalid"))
check("scrub no false+ on prose (A4)", "required" in _scr("the password is required"))
check("scrub *_token keys (A8)", "abc123" not in _scr("api_token: abc123") and "xyz" not in _scr("?csrf_token=xyz"))

# A3：前置 build 抛异常被跳过 → 引用它的链式节点一并跳过（不下发悬空 dialer-proxy）
_orig_h2 = config_gen._proxy_hysteria2
config_gen._PROXY_BUILDERS["hysteria2"] = lambda node, settings: (_ for _ in ()).throw(RuntimeError("forced"))
try:
    _a3 = config_gen.build_config([
        {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "p"},
        {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
    ], [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))
    check("dangling-front chain dropped (A3)",
          "exit" not in {p["name"] for p in _a3.get("proxies", [])})
finally:
    config_gen._PROXY_BUILDERS["hysteria2"] = _orig_h2

# A5：恶意备份 id（含引号/括号）经 _migrate 重发为安全模式，挡住 inline onclick XSS
_sp5 = _tmp()
with open(_sp5, "w") as _f:
    json.dump({"nodes": [{"id": "x');evil//", "type": "ss", "name": "bad", "server": "b.com", "port": 8388,
                          "cipher": "aes-256-gcm", "password": "p"}],
               "subscriptions": [{"id": "s';x//", "name": "sub", "url": "u", "count": 0, "updated": ""}]}, _f)
_mig = store.Store(_sp5).data
os.remove(_sp5)
check("malicious node id reissued (A5)",
      all(store._SAFE_ID_RE.fullmatch(str(n["id"])) for n in _mig["nodes"]) and _mig["nodes"][0]["id"] != "x');evil//")
check("malicious sub id reissued (A5)",
      all(store._SAFE_ID_RE.fullmatch(str(s["id"])) for s in _mig["subscriptions"]))

# 13. UDP 防泄漏兜底（UDPLEAK-1）：存在 UDP-incapable 出口（链式 http/socks5、disable_proxy_udp、
#     节点级 udp:false）时，必须在 MATCH 前生成 NETWORK,udp 兜底，否则 UDP 漏到 DIRECT 泄露真实 IP
section("UDP leak guard (NETWORK,udp fallback)")
from exitwarden import config_gen as _cg  # noqa: E402
_S3 = dict(_cg.DEFAULT_SETTINGS, secret="x")

check("http chain exit incapable", _cg.proxy_udp_incapable({"type": "http", "dialer-proxy": "f"}))
check("socks5 chain exit incapable (even udp:true)", _cg.proxy_udp_incapable({"type": "socks5", "dialer-proxy": "f", "udp": True}))
check("hy2 native capable", not _cg.proxy_udp_incapable({"type": "hysteria2"}))
check("tuic native capable", not _cg.proxy_udp_incapable({"type": "tuic"}))
check("vless udp=true capable", not _cg.proxy_udp_incapable({"type": "vless", "udp": True}))
check("vless udp=false incapable", _cg.proxy_udp_incapable({"type": "vless", "udp": False}))

# 链式住宅出口（hy2 前置 + http/socks5 出口）→ NETWORK,udp 指向前置，且在 MATCH 之前
_CH = [
    {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "http", "name": "home-http", "server": "10.0.0.10", "port": 8080, "dialer_proxy": "f1"},
    {"id": "c2", "type": "socks5", "name": "home-socks", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
]
_cC = _cg.build_config(_CH, [], _S3)
_rules = _cC.get("rules", [])
_netudp = [r for r in _rules if r.startswith("NETWORK,udp,")]
check("chained exit emits NETWORK,udp", bool(_netudp), str(_rules))
check("NETWORK,udp targets front node", bool(_netudp) and _netudp[0] == "NETWORK,udp,front", str(_netudp))
check("NETWORK,udp precedes MATCH",
      bool(_netudp) and _rules.index(_netudp[0]) < _rules.index(next(r for r in _rules if r.startswith("MATCH"))), str(_rules))
if PYYAML:
    check("chained+netudp config valid YAML", isinstance(PYYAML.safe_load(_cg.render(_CH, [], _S3)), dict))

# 纯 hy2（无链式、无 disable）→ 不插 NETWORK,udp（零回归）
_pure = _cg.build_config([{"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"}], [], _S3)
check("pure hy2 no NETWORK,udp", not any(r.startswith("NETWORK,udp,") for r in _pure["rules"]), str(_pure["rules"]))

# disable_proxy_udp + 非 hy2 节点 → 兜底（修掉 force-TCP 把 UDP 直连泄露的隐患）
_dp = _cg.build_config([{"id": "n1", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"}], [], dict(_S3, disable_proxy_udp=True))
_dp_netudp = [r for r in _dp["rules"] if r.startswith("NETWORK,udp,")]
check("disable_proxy_udp + vless emits fallback", bool(_dp_netudp), str(_dp["rules"]))
check("no capable node -> REJECT", bool(_dp_netudp) and _dp_netudp[0] == "NETWORK,udp,REJECT", str(_dp_netudp))
_dp2 = _cg.build_config([
    {"id": "n1", "type": "hysteria2", "name": "h", "server": "1.1.1.1", "port": 443, "password": "p"},
    {"id": "n2", "type": "vless", "name": "v", "server": "2.2.2.2", "port": 443, "uuid": "u"},
], [], dict(_S3, disable_proxy_udp=True))
check("disable_proxy_udp + hy2 routes to hy2",
      [r for r in _dp2["rules"] if r.startswith("NETWORK,udp,")] == ["NETWORK,udp,h"], str(_dp2["rules"]))

# 去重前置名（relay #2）也能正确进 NETWORK,udp（与 dialer-proxy 同源名字）
_DD = [
    {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
    {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f2"},
]
_ddrules = _cg.build_config(_DD, [], _S3)["rules"]
check("dedup front name in NETWORK,udp",
      "NETWORK,udp,relay #2" in _ddrules, str([r for r in _ddrules if r.startswith("NETWORK,udp")]))

# 14. 高级分流：规则点名节点（住宅/前置/其它），悬空丢弃，UDP 兜底不被破坏
section("per-domain routing (rule -> specific node)")
_RT = [
    {"id": "f1", "type": "hysteria2", "name": "HK前置", "server": "hk.com", "port": 443, "password": "p"},
    {"id": "c1", "type": "http", "name": "US住宅", "server": "10.0.0.10", "port": 8080, "dialer_proxy": "f1"},
]
_RRULES = [
    {"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "c1"},   # → 住宅(经前置)
    {"value": "github.com", "type": "domain-suffix", "policy": "NODE", "node": "f1"},    # → 前置直出
    {"value": "evil.com", "type": "domain-suffix", "policy": "NODE", "node": "ghost"},   # 悬空 → 丢弃
    {"value": "direct.com", "type": "domain-suffix", "policy": "DIRECT"},                # 普通直连
]
_rc = _cg.build_config(_RT, _RRULES, _S3)
_rrules = _rc["rules"]
check("rule targets residential node", "DOMAIN-SUFFIX,netflix.com,US住宅" in _rrules, str(_rrules))
check("rule targets front node", "DOMAIN-SUFFIX,github.com,HK前置" in _rrules, str(_rrules))
check("dangling node rule dropped", not any("evil.com" in r for r in _rrules), str(_rrules))
check("normal DIRECT rule intact", "DOMAIN-SUFFIX,direct.com,DIRECT" in _rrules, str(_rrules))
_byname2 = {p["name"]: p for p in _rc["proxies"]}
check("residential target still chained", _byname2.get("US住宅", {}).get("dialer-proxy") == "HK前置",
      str(_byname2.get("US住宅")))
# UDP 兜底仍在、且在 MATCH 前（高级分流不能破坏 UDPLEAK-1 修复）
_nu = [r for r in _rrules if r.startswith("NETWORK,udp,")]
_mi = next(i for i, r in enumerate(_rrules) if r.startswith("MATCH"))
check("NETWORK,udp still before MATCH with per-domain rules", bool(_nu) and _rrules.index(_nu[0]) < _mi, str(_rrules))

# 目标节点名被去重（两个同名）→ 规则用去重后的显示名
_dd2rules = _cg.build_config([
    {"id": "f1", "type": "hysteria2", "name": "relay", "server": "a.com", "port": 443, "password": "p"},
    {"id": "f2", "type": "hysteria2", "name": "relay", "server": "b.com", "port": 443, "password": "p"},
], [{"value": "x.com", "type": "domain-suffix", "policy": "NODE", "node": "f2"}], _S3)["rules"]
check("rule uses dedup display name for node target",
      "DOMAIN-SUFFIX,x.com,relay #2" in _dd2rules, str([r for r in _dd2rules if "x.com" in r]))

# rule_to_mihomo：无 id2name 时忽略 node（旧调用方不崩）；有 id2name 时悬空返回 None、有效则解析
check("rule_to_mihomo ignores node without id2name",
      _cg.rule_to_mihomo({"value": "a.com", "type": "domain-suffix", "policy": "PROXY", "node": "f1"}) == "DOMAIN-SUFFIX,a.com,PROXY")
check("rule_to_mihomo None on dangling",
      _cg.rule_to_mihomo({"value": "a.com", "type": "domain-suffix", "node": "ghost"}, {"f1": "节点A"}, {"节点A"}) is None)
check("rule_to_mihomo resolves node target",
      _cg.rule_to_mihomo({"value": "a.com", "type": "domain-suffix", "node": "f1"}, {"f1": "节点A"}, {"节点A"}) == "DOMAIN-SUFFIX,a.com,节点A")

# store.set_rules：node 仅接受非空字符串 id，脏值剥掉（渲染时回落 policy，安全）
from exitwarden import store as _stm2  # noqa: E402
_spR = _tmp()
_stR = _stm2.Store(_spR)
_stR.set_rules([
    {"value": "a.com", "policy": "NODE", "node": "n5"},
    {"value": "b.com", "policy": "NODE", "node": 123},
    {"value": "c.com", "policy": "PROXY"},
])
_rr2 = {r["value"]: r for r in _stR.data["rules"]}
check("set_rules keeps valid node id", _rr2["a.com"].get("node") == "n5", str(_rr2["a.com"]))
check("set_rules strips non-string node", "node" not in _rr2["b.com"], str(_rr2["b.com"]))
check("set_rules leaves no-node rule alone", "node" not in _rr2["c.com"], str(_rr2["c.com"]))
os.path.exists(_spR) and os.remove(_spR)

# 15. Share links written the way their specifications write them
section("share-link formats")


def _refused(link):
    try:
        parser.parse_link(link)
    except parser.ParseError:
        return True
    return False


_n = parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2")
check("SIP002 '/' after the port keeps the port", _n["port"] == 8888 and _n.get("plugin") == "obfs", str(_n))
check("SIP002 trailing '/' without a query",
      parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888/#x")["port"] == 8888)
_vp = parser.parse_link("ss://YWVzLTEyOC1nY206dGVzdA@h.example.com:8443/?plugin=v2ray-plugin"
                        "%3Btls%3Bhost%3Dh.example.com%3Bpath%3D%2Fws#vp")
check("v2ray-plugin tls flag kept", _vp["plugin_opts"].get("tls") is True, str(_vp))
check("v2ray-plugin tls flag survives export",
      parser.parse_link(parser.node_to_link(_vp))["plugin_opts"].get("tls") is True)
_h = parser.parse_link("hysteria2://letmein@example.com:123,5000-6000/?insecure=1&obfs=salamander"
                       "&obfs-password=gawrgura&pinSHA256=deadbeef&sni=real.example.com#cool-server")
check("hysteria2 port list in the authority",
      _h["port"] == 123 and _h["ports"] == "123,5000-6000" and _h["server"] == "example.com", str(_h))
check("hysteria2 single port unchanged", parser.parse_link("hysteria2://p@example.com:8443/#s")["port"] == 8443)
_v = parser.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example.com:443"
                       "?security=reality&pbk=PB&sid=ab&headerType=none#v")
check("vless without type is tcp", _v.get("network") is None and _v["reality_pbk"] == "PB", str(_v))
check("vless tcp with an http header refused", _refused("vless://u@v.example.com:443?type=tcp&headerType=http#h"))
_bn = parser.normalize_node(parser.parse_link("vmess://" + base64.b64encode(
    b'{"v":"2","ps":"bad\\ud83d","add":"v.example.com","port":"443","id":"u","net":"tcp"}').decode()))
check("lone surrogate in a name becomes encodable", "\ud83d" not in _bn["name"] and bool(_bn["name"].encode("utf-8")),
      repr(_bn["name"]))

# 16. yaml_lite: escapes, and scalars that are text
section("yaml_lite escapes and text scalars")
_DOC = r'''proxies:
  - name: "\U0001F1ED\U0001F1F0 \u9999\u6E2F 01"
    type: trojan
    server: a.example.com
    port: 443
    password: "tab\there\x21"
  - name: zero
    type: trojan
    server: b.example.com
    port: 443
    password: 0123456
  - name: reality
    type: vless
    server: c.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    reality-opts: {public-key: PUBKEY, short-id: 12e4}
  - {name: r2, type: vless, server: d.example.com, port: 443, uuid: u, reality-opts: {public-key: K, short-id: 00000000}}
'''
_yn, _ye = parser.parse_clash_yaml(_DOC)
check("all four proxies read", len(_yn) == 4, str(_ye))
check("escapes in double quotes decoded",
      _yn[0]["name"] == "\U0001F1ED\U0001F1F0 香港 01" and _yn[0]["password"] == "tab\there!",
      repr((_yn[0]["name"], _yn[0]["password"])))
check("unquoted password keeps leading zeros", _yn[1]["password"] == "0123456", repr(_yn[1]["password"]))
check("short-id that looks like a float stays text", _yn[2]["reality_sid"] == "12e4", repr(_yn[2]["reality_sid"]))
check("all-zero short-id stays text", _yn[3]["reality_sid"] == "00000000", repr(_yn[3]["reality_sid"]))
check("port is still a number", _yn[0]["port"] == 443 and type(_yn[0]["port"]) is int)
check("nodes from YAML are JSON-serialisable", bool(json.dumps(_yn)))
check("surrogate pair written as two escapes", yaml_lite.load(r'a: "\ud83c\udded"')["a"] == "\U0001F1ED")

# 17. Names and values that end up in comma-separated rule lines and YAML scalars
section("names and values in rule lines")
_S4 = dict(config_gen.DEFAULT_SETTINGS, secret="x")
_F = {"id": "f1", "type": "hysteria2", "name": "US, Los Angeles 01", "server": "f.example.com", "port": 443, "password": "p"}
_E = {"id": "c1", "type": "socks5", "name": "home", "server": "203.0.113.9", "port": 1080, "dialer_proxy": "f1"}
_c = config_gen.build_config([_F, _E], [{"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": "f1"}], _S4)
_names = {p["name"] for p in _c["proxies"]}
check("comma removed from the node name", _names == {"US Los Angeles 01", "home"}, str(_names))
check("every rule line names an existing policy",
      all(r.split(",")[1 if r.startswith("MATCH") else 2] in _names | {"DIRECT", "PROXY", "REJECT"} for r in _c["rules"]),
      str(_c["rules"]))
check("the panel uses the same name", config_gen.display_names([_F, _E])["f1"] == "US Los Angeles 01")
check("chained socks5 exit rendered without UDP",
      next(p for p in _c["proxies"] if p["type"] == "socks5").get("udp") is False)
_dn3 = [p["name"] for p in config_gen.build_config([
    {"id": "n1", "type": "hysteria2", "name": "relay", "server": "a.example.com", "port": 443, "password": "p"},
    {"id": "n2", "type": "hysteria2", "name": "relay #2", "server": "b.example.com", "port": 443, "password": "p"},
    {"id": "n3", "type": "hysteria2", "name": "relay", "server": "c.example.com", "port": 443, "password": "p"}],
    [], _S4)["proxies"]]
check("numbered names never collide", len(set(_dn3)) == 3, str(_dn3))


def _rule_lines(value, rtype="auto", policy="PROXY"):
    return [r for r in config_gen.build_config([_F], [{"value": value, "type": rtype, "policy": policy}], _S4)["rules"]
            if not r.startswith(("IP-CIDR,1", "MATCH")) or value in r]


check("rule value with a comma is left out", not any("a.example" in r for r in _rule_lines("a.example,b.example")))
check("rule value with a space is left out", not any("y.example" in r for r in _rule_lines("x y.example")))
check("a process name may contain a space",
      "PROCESS-NAME,Google Chrome,PROXY" in _rule_lines("Google Chrome", "process-name"))
check("IPv4-mapped IPv6 address gets /128", config_gen.classify_rule("::ffff:1.2.3.4") == ("IP-CIDR", "::ffff:1.2.3.4/128"))
check("policy NODE without a node is left out",
      not any("nonode.example" in r for r in _rule_lines("nonode.example", "domain-suffix", "NODE")))
for _label, _ch in (("DEL", "\x7f"), ("a C1 control", "\x90"), ("NEL", "\x85"), ("a line separator", "\u2028"),
                    ("a byte-order mark", "\ufeff"), ("U+FFFE", "\ufffe")):
    _txt = config_gen.render([dict(_F, name="a%sb" % _ch)], [], _S4)
    check(f"{_label} in a name is written as an escape", _ch not in _txt)
    if PYYAML:
        check(f"{_label} in a name reads back unchanged", PYYAML.safe_load(_txt)["proxies"][0]["name"] == "a%sb" % _ch)
check("a lone surrogate does not break rendering",
      bool(config_gen.render([dict(_F, name="a\ud800b")], [], _S4).encode("utf-8")))
check("key ending in a newline is quoted", config_gen.to_yaml({"o": {"mode\n": "x"}}) == 'o:\n  "mode\\n": "x"',
      repr(config_gen.to_yaml({"o": {"mode\n": "x"}})))
check("keys a YAML reader would retype are quoted",
      config_gen.to_yaml({"o": {"7": 1, "true": 2, "Host": 3}}) == 'o:\n  "7": 1\n  "true": 2\n  Host: 3')

# 18. Defaults that depend on the host, and behaviour the README states
section("host-dependent defaults and documented behaviour")
_b = config_gen.build_config([_F], [], _S4)
check("no cloudflared entries by default", "hosts" not in _b and not any("198.41." in r for r in _b["rules"]))
_bc = config_gen.build_config([_F], [], dict(_S4, cloudflared_coexist=True))
check("cloudflared coexistence adds hosts and direct ranges",
      "region1.v2.argotunnel.com" in _bc.get("hosts", {}) and "IP-CIDR,198.41.192.0/24,DIRECT,no-resolve" in _bc["rules"])
check("names leaving DIRECT use the node-address resolvers",
      _b["dns"].get("direct-nameserver") == _b["dns"]["proxy-server-nameserver"])
check("proxy port closed to the LAN by default", _b["allow-lan"] is False and "lan-allowed-ips" not in _b)
_bg = config_gen.build_config([_F], [], dict(_S4, gateway_mode=True))
check("gateway mode admits private clients only",
      _bg["allow-lan"] is True and "192.168.0.0/16" in _bg["lan-allowed-ips"] and "0.0.0.0/0" not in _bg["lan-allowed-ips"]
      and _bg["dns"]["listen"] == "0.0.0.0:1053")
_two = [dict(_F, id="a1", name="one"), dict(_F, id="a2", name="two", server="g.example.com")]
check("a fixed node is the default exit", config_gen.build_config(_two, [], _S4)["proxy-groups"][0]["proxies"][0] == "one")
check("AUTO is the default exit when selected",
      config_gen.build_config(_two, [], _S4, auto_first=True)["proxy-groups"][0]["proxies"][0] == "AUTO")
for _val, _typ, _want in (("*.cn", "auto", ("DOMAIN-SUFFIX", "cn")), (".cn", "auto", ("DOMAIN-SUFFIX", "cn")),
                          ("github.com", "auto", ("DOMAIN-SUFFIX", "github.com")),
                          ("netflix", "auto", ("DOMAIN-KEYWORD", "netflix")),
                          ("ex*ple.com", "auto", ("DOMAIN-WILDCARD", "ex*ple.com")),
                          ("1.2.3.0/24", "auto", ("IP-CIDR", "1.2.3.0/24")), ("1.2.3.4", "auto", ("IP-CIDR", "1.2.3.4/32")),
                          ("CN", "geoip", ("GEOIP", "CN"))):
    check(f"rule value {_val!r} as {_typ}", config_gen.classify_rule(_val, _typ) == _want,
          str(config_gen.classify_rule(_val, _typ)))
check("presets expand in priority order", config_gen.expand_presets(["cn_direct", "ads"]) == [
    "GEOSITE,category-ads-all,REJECT", "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT"])
check("final policy DIRECT honoured", config_gen.build_config([_F], [], dict(_S4, final="DIRECT"))["rules"][-1] == "MATCH,DIRECT")

# 19. State: a refresh keeps references, shared directories keep their mode, values are cleaned
section("state keeps references and value types")
_sp6 = _tmp()
_st6 = store.Store(_sp6)
_sub6 = _st6.add_subscription("airport", "https://sub.example.net/x")
_SUBN = [{"type": "hysteria2", "name": "HK-01", "server": "hk1.example.net", "port": 443, "password": "p1"},
         {"type": "hysteria2", "name": "JP-01", "server": "jp1.example.net", "port": 443, "password": "p2"}]
_st6.set_subscription_nodes(_sub6["id"], _SUBN)
_front = next(n for n in _st6.data["nodes"] if n["name"] == "HK-01")["id"]
_exit = _st6.add_node({"type": "socks5", "name": "US-res", "server": "203.0.113.9", "port": 1080,
                       "dialer_proxy": _front})["id"]
_st6.set_rules([{"value": "netflix.com", "type": "domain-suffix", "policy": "NODE", "node": _exit},
                {"value": "github.com", "type": "domain-suffix", "policy": "NODE", "node": _front}])
_st6.set_active(_exit)
_st6.set_subscription_nodes(_sub6["id"], _SUBN)
check("refresh with the same nodes keeps their ids",
      next(n for n in _st6.data["nodes"] if n["name"] == "HK-01")["id"] == _front)
check("the subscription's block keeps its place", [n["name"] for n in _st6.data["nodes"]] == ["HK-01", "JP-01", "US-res"])
_cfg6 = config_gen.build_config(_st6.nodes_active_first(), _st6.data["rules"], _st6.data["settings"])
check("chained exit survives a refresh",
      any(p["name"] == "US-res" and p.get("dialer-proxy") == "HK-01" for p in _cfg6["proxies"]))
check("per-node rules survive a refresh",
      "DOMAIN-SUFFIX,netflix.com,US-res" in _cfg6["rules"] and "DOMAIN-SUFFIX,github.com,HK-01" in _cfg6["rules"])
check("the exit stays selected after a refresh",
      _st6.data["active"] == _exit and _cfg6["proxy-groups"][0]["proxies"][0] == "US-res")
_st6.set_subscription_nodes(_sub6["id"], [dict(_SUBN[0], name="HK-01 [x2]"), _SUBN[1]])
check("a renamed node keeps its id",
      next(n for n in _st6.data["nodes"] if n["server"] == "hk1.example.net")["id"] == _front)
_st6.set_subscription_nodes(_sub6["id"], [_SUBN[1]])
check("a node no longer offered is gone", all(n["server"] != "hk1.example.net" for n in _st6.data["nodes"]))
check("its chained exit is left out of the config",
      all(p["name"] != "US-res" for p in config_gen.build_config(
          _st6.nodes_active_first(), _st6.data["rules"], _st6.data["settings"]).get("proxies", [])))
_st6.save()
check("saving a state file leaves a shared directory's mode alone",
      stat.S_IMODE(os.stat(_TMP).st_mode) == 0o1777, oct(stat.S_IMODE(os.stat(_TMP).st_mode)))
_own = os.path.join(_ROOT, "created-for-state", "state.json")
store.Store(_own).save()
check("a directory created for the state is private", stat.S_IMODE(os.stat(os.path.dirname(_own)).st_mode) == 0o700)
_hp = store.hash_password("correct horse")
check("password stored as a salted hash",
      store.password_is_hashed(_hp) and "correct horse" not in _hp and _hp != store.hash_password("correct horse"))
check("the hash verifies the right password only",
      store.verify_password(_hp, "correct horse") and not store.verify_password(_hp, "wrong"))
check("a plain stored password still verifies",
      store.verify_password("legacy", "legacy") and not store.verify_password("legacy", "x"))
check("an empty stored password never verifies", not store.verify_password("", ""))
_sp7 = _tmp()
with open(_sp7, "w") as _f:
    json.dump({"nodes": [{"id": "n1\n", "type": "ss", "name": "a", "server": "a.example.com", "port": 8388,
                          "cipher": "aes-256-gcm", "password": "p"}],
               "subscriptions": [{"id": "s1", "name": "x", "url": "u", "count": "<img src=x onerror=alert(1)>"}],
               "rules": [{"value": 123, "policy": 5}], "webui": {"port": "eighty", "bind": "not-an-ip"},
               "settings": {"dns_nameservers": "1.1.1.1"}, "sub_interval_hours": "soon"}, _f)
_m7 = store.Store(_sp7).data
check("id with a trailing newline reissued", bool(store._SAFE_ID_RE.fullmatch(_m7["nodes"][0]["id"])), repr(_m7["nodes"][0]["id"]))
check("subscription count is a number", _m7["subscriptions"][0]["count"] == 0)
check("rule fields are text", _m7["rules"][0] == {"value": "123", "type": "auto", "policy": "5"}, str(_m7["rules"]))
check("panel port and address are usable", _m7["webui"]["port"] == 8088 and _m7["webui"]["bind"] == "0.0.0.0", str(_m7["webui"]))
check("list settings are lists", _m7["settings"]["dns_nameservers"] == config_gen.DEFAULT_SETTINGS["dns_nameservers"]
      and _m7["sub_interval_hours"] == 12)

# 20. Backup and restore
section("backup and restore")
_sp8 = _tmp()
_st8 = store.Store(_sp8)
_st8.add_node(dict(_F))
_st8.data["webui"]["password"] = store.hash_password("panel-pass")
_st8.data["webui"]["port"] = 9000
_st8.save()
_secret8 = _st8.data["settings"]["secret"]
_good = json.loads(json.dumps(_st8.data))
for _label, _payload in (("an empty object", {}), ("unrelated JSON", {"foo": 1}), ("a list", [1, 2]),
                         ("a node list that is no list", {"nodes": 5, "settings": {}}),
                         ("a wrapper around something else", {"ok": True, "state": {"foo": 1}}), ("nothing", None)):
    _okx, _msgx = backup.restore_state(_payload, _sp8)
    check(f"restore refuses {_label}", not _okx and len(store.Store(_sp8).data["nodes"]) == 1, _msgx)
_other = json.loads(json.dumps(_good))
_other.update(nodes=[], webui={"port": 1234, "bind": "127.0.0.1", "password": ""})
_other["settings"].update(secret="other-secret", mixed_port=7999)
_ok8, _msg8 = backup.restore_state({"ok": True, "state": _other}, _sp8)
_after = store.Store(_sp8).data
check("restore accepts the state wrapped as /api/backup returns it",
      _ok8 and _after["nodes"] == [] and _after["settings"]["mixed_port"] == 7999, _msg8)
check("restore keeps panel access",
      _after["webui"]["port"] == 9000 and store.verify_password(_after["webui"]["password"], "panel-pass"))
check("restore keeps the controller secret", _after["settings"]["secret"] == _secret8)
with open(_sp8 + ".pre-restore") as _f:
    check("the state before the restore is kept next to the file", len(json.load(_f)["nodes"]) == 1)
_sp9 = _tmp()
store.Store(_sp9).save()
backup.restore_state(_good, _sp9)
check("restore brings panel access to a host that has none",
      store.verify_password(store.Store(_sp9).data["webui"]["password"], "panel-pass"))
_sp10 = _tmp()
store.Store(_sp10).save()
backup.restore_state({"nodes": [], "settings": {},
                      "webui": {"port": 8088, "bind": "0.0.0.0", "password": "old-plain"}}, _sp10)
_pw10 = store.Store(_sp10).data["webui"]["password"]
check("a plain panel password in a backup is stored as a hash",
      store.password_is_hashed(_pw10) and store.verify_password(_pw10, "old-plain"), _pw10)

# 21. Panel: login, backup round trip, rule validation, AUTO, cross-site guard, static files
section("panel requests")
_spC = _tmp()
_stC = _RealStore(_spC)
_stC.add_node(dict(_F))
_stC.add_node(dict(_F, name="second", server="g.example.com"))
_stC.data["webui"]["password"] = "plain-pass"
_stC.save()
srvC = _serve(_spC)
portC = srvC.server_address[1]
try:
    st, b = _req("POST", "/api/login", portC, body={"password": "plain-pass"})
    _auth = {"Authorization": "Bearer " + (json.loads(b).get("token", "") if st == 200 else "")}
    check("login with a plain stored password", st == 200)
    check("the plain password is replaced by its hash", store.password_is_hashed(_RealStore(_spC).data["webui"]["password"]))
    check("the hashed password logs in", _req("POST", "/api/login", portC, body={"password": "plain-pass"})[0] == 200)
    check("a wrong password does not", _req("POST", "/api/login", portC, body={"password": "nope"})[0] == 401)
    # The panel saves the "state" member of /api/backup as the file and sends the file back as {"state": ...}.
    st, b = _req("GET", "/api/backup", portC, _auth)
    st, b = _req("POST", "/api/restore", portC, _auth, body={"state": json.loads(b)["state"]})
    check("backup then restore keeps the nodes", st == 200 and len(_RealStore(_spC).data["nodes"]) == 2, b)
    check("backup then restore keeps the panel password", bool(_RealStore(_spC).data["webui"]["password"]))
    st, b = _req("POST", "/api/restore", portC, _auth, body={})
    check("restore without a state is an error", st == 400 and len(_RealStore(_spC).data["nodes"]) == 2, b)
    st, b = _req("PUT", "/api/rules", portC, _auth,
                 body={"rules": [{"value": "a.example,b.example", "type": "auto", "policy": "PROXY"}]})
    check("rule value with a comma refused at save", st == 400 and "comma" in b, b)
    st, b = _req("PUT", "/api/rules", portC, _auth,
                 body={"rules": [{"value": "ok.example", "type": "auto", "policy": "DIRECT"}]})
    check("a valid rule is saved", st == 200 and _RealStore(_spC).data["rules"][0]["value"] == "ok.example", b)
    st, b = _req("POST", "/api/active", portC, _auth, body={"id": "AUTO"})
    check("AUTO can be selected", st == 200 and _RealStore(_spC).data["auto_select"] is True, b)
    st, b = _req("POST", "/api/active", portC, _auth, body={"id": _RealStore(_spC).data["nodes"][0]["id"]})
    check("selecting a node leaves AUTO", st == 200 and _RealStore(_spC).data["auto_select"] is False, b)
    check("state reports auto_select", json.loads(_req("GET", "/api/state", portC, _auth)[1]).get("auto_select") is False)
    st, b = _req("GET", "/api/status", portC, _auth)
    check("status reports the kill switch", st == 200 and json.loads(b).get("kill_switch") == {"enabled": False}, b)
    st, b = _req("PUT", "/api/webui", portC, _auth, body={"password": "new-pass", "bind": "0.0.0.0"})
    check("a password set in the panel is stored hashed",
          st == 200 and store.verify_password(_RealStore(_spC).data["webui"]["password"], "new-pass")
          and "new-pass" not in _RealStore(_spC).data["webui"]["password"], b)
finally:
    srvC.shutdown(); srvC.server_close()
    _sm.Store = _RealStore; _w.Store = _RealStore

_spD = _tmp()
_RealStore(_spD).save()                 # no password: writes rely on the cross-site guard alone
srvD = _serve(_spD)
portD = srvD.server_address[1]
_web_dir = _w.WEB_DIR
try:
    import http.client as _hc
    import socket as _socket

    def _post_node(headers):
        c = _hc.HTTPConnection("127.0.0.1", portD, timeout=5)
        c.request("POST", "/api/nodes", body=json.dumps({"text": "hysteria2://pw@evil.example.com:443#x"}), headers=headers)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    check("request with Origin: null refused", _post_node({"Origin": "null", "Content-Type": "text/plain"}) == 403)
    check("request with an Origin that does not parse refused",
          _post_node({"Origin": "http://[", "Content-Type": "text/plain"}) == 403)
    check("request from another origin refused",
          _post_node({"Origin": "http://evil.example", "Content-Type": "text/plain"}) == 403)
    check("nothing was added by the refused requests", _RealStore(_spD).data["nodes"] == [])
    check("request from the panel's own origin accepted",
          _post_node({"Origin": "http://127.0.0.1:%d" % portD, "Content-Type": "application/json"}) == 200
          and len(_RealStore(_spD).data["nodes"]) == 1)

    _w.WEB_DIR = os.path.join(_ROOT, "web")
    os.mkdir(_w.WEB_DIR)
    os.mkdir(os.path.join(_ROOT, "web-other"))
    for _p, _t in ((os.path.join(_w.WEB_DIR, "index.html"), "INDEX"), (os.path.join(_ROOT, "web-other", "secret.txt"), "SECRET")):
        with open(_p, "w") as _f:
            _f.write(_t)

    def _get_raw(target):
        s = _socket.create_connection(("127.0.0.1", portD), 5)
        s.sendall(("GET %s HTTP/1.0\r\n\r\n" % target).encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        s.close()
        return data

    check("static file served", b"INDEX" in _get_raw("/index.html"))
    _sib = _get_raw("../web-other/secret.txt")
    check("a sibling directory with the same name prefix is not served", b"SECRET" not in _sib and b" 404 " in _sib[:20], repr(_sib[:40]))
finally:
    _w.WEB_DIR = _web_dir
    srvD.shutdown(); srvD.server_close()
    _sm.Store = _RealStore; _w.Store = _RealStore

# 22. Requests the tool makes itself: real addresses behind fake-ip, webhook and Host header
section("outbound requests")
import socket as _sock  # noqa: E402

_orig_gai, _orig_api, _orig_res = _sock.getaddrinfo, controller.request, net.resolve_public
_PLACEHOLDER = {"sub.example.net": "198.18.0.77", "lan.example.net": "198.18.0.78"}
_REAL = {"sub.example.net": "93.184.216.34", "lan.example.net": "192.168.1.9"}


def _gai(host, *a, **k):
    if host in _PLACEHOLDER:
        return [(_sock.AF_INET, _sock.SOCK_STREAM, 6, "", (_PLACEHOLDER[host], 0))]
    return _orig_gai(host, *a, **k)


def _dns_api(method, path, settings, body=None, timeout=10):
    name = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["name"][0]
    return {"Status": 0, "Answer": [{"name": name + ".", "type": 5, "TTL": 1, "data": "alias.example.net."},
                                    {"name": name + ".", "type": 1, "TTL": 1, "data": _REAL[name]}]}


def _unresolved(host, settings):
    try:
        net.resolve_public(host, settings)
    except ValueError:
        return True
    return False


_sock.getaddrinfo, controller.request = _gai, _dns_api
try:
    check("a fake-ip answer is replaced by the real address", net.resolve_public("sub.example.net", _S4) == ["93.184.216.34"])
    check("a real address on the LAN is still refused", _unresolved("lan.example.net", _S4))
    controller.request = _no_controller
    check("no address without the controller", _unresolved("sub.example.net", _S4))
    check("the fake-ip range of the settings is honoured",
          net._is_fake_ip("28.0.0.9", dict(_S4, fake_ip_range="28.0.0.1/8")) and not net._is_fake_ip("28.0.0.9", _S4)
          and net._is_fake_ip("198.18.0.77", {}))
finally:
    _sock.getaddrinfo, controller.request = _orig_gai, _orig_api

_seen = []


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        _seen.append((self.command, self.path, self.headers.get("Host"), self.rfile.read(n)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _any


_hook = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
_hport = _hook.server_address[1]
threading.Thread(target=_hook.serve_forever, daemon=True).start()
net.resolve_public = lambda host, settings=None: ["127.0.0.1"]     # the made-up name points at the capture server
try:
    notify.notify({"webhook_url": "http://hooks.example.test:%d/send?key=K&x=1" % _hport}, "t", "m")
    check("the webhook keeps its query string", bool(_seen) and _seen[-1][:2] == ("POST", "/send?key=K&x=1"), str(_seen[-1:]))
    check("the Host header carries a non-default port",
          bool(_seen) and _seen[-1][2] == "hooks.example.test:%d" % _hport, str(_seen[-1:]))
    check("a subscription is fetched through the pinned connection",
          net.fetch_text("http://hooks.example.test:%d/sub?token=T" % _hport) == "ok" and _seen[-1][1] == "/sub?token=T")
finally:
    net.resolve_public = _orig_res
    _hook.shutdown(); _hook.server_close()
check("the Host header omits a default port and brackets IPv6",
      net.host_header("a.example", 443, "https") == "a.example" and net.host_header("::1", 8080, "http") == "[::1]:8080")

# 23. An entry mihomo rejects costs that entry, not the apply
section("apply leaves out what mihomo rejects")
_spE = _tmp()
_stE = store.Store(_spE)
for _nm in ("good-1", "bad-cipher", "good-2"):
    _stE.add_node({"type": "ss", "name": _nm, "server": _nm + ".example.com", "port": 8388,
                   "cipher": "aes-256-gcm", "password": "p"})
_stE.set_rules([{"value": "ok.example", "type": "domain-suffix", "policy": "PROXY"},
                {"value": "geo-missing", "type": "geosite", "policy": "PROXY"}])
_orig_test = mihomo.test_config


def _fake_mihomo_test(text=None):
    """Answers like `mihomo -t`: names the first proxy or rule it does not accept."""
    doc = yaml_lite.load(text)
    for i, p in enumerate(doc.get("proxies") or []):
        if p["name"] == "bad-cipher":
            return False, 'level=error msg="proxy %d: ss bad-cipher.example.com:8388 cipher: foo initialize error"' % i
    for i, r in enumerate(doc.get("rules") or []):
        if "geo-missing" in r:
            return False, 'level=error msg="rules[%d] [%s] error: geosite: list not found"' % (i, r)
    return True, "configuration file test is successful"


mihomo.test_config = _fake_mihomo_test
try:
    _okE, _textE, _skE, _outE = apply.validated_render(_stE)
    check("valid once the rejected entries are left out",
          _okE and "bad-cipher" not in _textE and "geo-missing" not in _textE, _outE)
    check("everything else is kept", all(x in _textE for x in ("good-1", "good-2", "ok.example")))
    check("what was left out is named",
          [(s["kind"], s["name"]) for s in _skE] == [("node", "bad-cipher"), ("rule", "geo-missing")], str(_skE))
    check("the apply result mentions it", "bad-cipher" in apply.skipped_note(_skE) and apply.skipped_note([]) == "")
    mihomo.test_config = lambda text=None: (False, "yaml: line 3: mapping values are not allowed in this context")
    check("an error that names no entry fails the whole config", apply.validated_render(_stE)[0] is False)
finally:
    mihomo.test_config = _orig_test

with open(paths.MIHOMO_BIN, "w"):
    pass
_cmds = []
host.run = lambda cmd, check=False, timeout=60: (
    _cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "configuration file x test is successful", ""))
try:
    _okT, _ = mihomo.test_config("mixed-port: 7890\n")
    check("validation runs in mihomo's home directory and passes the candidate with -f",
          _okT and _cmds[0][:5] == [paths.MIHOMO_BIN, "-d", paths.MIHOMO_DIR, "-t", "-f"]
          and not os.path.exists(_cmds[0][5]), str(_cmds))
finally:
    host.run = _run
    os.remove(paths.MIHOMO_BIN)

# 24. Kill switch: rendered config, firewall rules, watchdog, system parts
section("kill switch")
from exitwarden import guard as _guard  # noqa: E402

_K = dict(config_gen.DEFAULT_SETTINGS, secret="x", kill_switch=True)
_GATE = "MATCH,%s" % config_gen.KILL_SWITCH_GROUP
_kc = config_gen.build_config(_two, [{"value": "direct.example", "type": "domain-suffix", "policy": "DIRECT"}], _K)
_kr = _kc["rules"]
check("the gate rule is there once", _kr.count(_GATE) == 1, str(_kr))
check("only direct rules for local networks precede the gate",
      all(r.startswith(("IP-CIDR,", "IP-CIDR6,")) and r.split(",")[2] == "DIRECT" for r in _kr[:_kr.index(_GATE)]))
check("user rules come after the gate", _kr.index(_GATE) < _kr.index("DOMAIN-SUFFIX,direct.example,DIRECT"))
_kg = {g["name"]: g for g in _kc["proxy-groups"]}
check("the gate blocks until the watchdog opens it",
      _kg[config_gen.KILL_SWITCH_GROUP] == {"name": config_gen.KILL_SWITCH_GROUP, "type": "select", "proxies": ["REJECT", "PASS"]})
check("the selector offers no DIRECT", "DIRECT" not in _kg["PROXY"]["proxies"])
check("mihomo marks its own traffic for the firewall",
      _kc.get("routing-mark") == config_gen.GUARD_MARK and _kc["tun"].get("device") == config_gen.TUN_DEVICE)
_kn = config_gen.build_config(_two, [], dict(_K, kill_switch_firewall=False))
check("no mark without the firewall layer", "routing-mark" not in _kn and "device" not in _kn["tun"])
check("without nodes traffic is blocked, not sent direct", config_gen.build_config([], [], _K)["rules"][-1] == "MATCH,REJECT")
_koff = config_gen.build_config(_two, [], _S4)
check("off: no gate, no group, DIRECT selectable, no mark",
      _GATE not in _koff["rules"] and all(g["name"] != config_gen.KILL_SWITCH_GROUP for g in _koff["proxy-groups"])
      and "DIRECT" in _koff["proxy-groups"][0]["proxies"] and "routing-mark" not in _koff)
check("a node named like the gate group is renamed",
      config_gen.display_names([dict(_F, id="k1", name=config_gen.KILL_SWITCH_GROUP)])["k1"] != config_gen.KILL_SWITCH_GROUP)
if PYYAML:
    check("the kill switch config is valid YAML", isinstance(PYYAML.safe_load(config_gen.render(_two, [], _K)), dict))

_nft = killswitch.ruleset()
check("firewall rules replace their own table",
      _nft.count("table inet exitwarden") == 3 and "delete table inet exitwarden" in _nft)
check("firewall: tunnel, mihomo's mark, replies and NTP, then reject",
      [ln.strip() for ln in _nft.split("chain wan {")[1].split("}")[0].strip().splitlines()]
      == ['oifname "Meta" accept', "meta mark 0x00007068 accept", "ct direction reply accept",
          "udp dport 123 accept", "reject with icmpx type admin-prohibited"], _nft)
check("firewall: local networks accepted before that",
      "192.168.0.0/16" in _nft.split("chain egress {")[1].split("jump wan")[0] and "fe80::/10" in _nft)
check("firewall: sent and forwarded packets both pass the rules",
      _nft.count("jump egress") == 2 and "hook output priority 0" in _nft and "hook forward priority 0" in _nft)
check("firewall: redirects from this host are dropped before anything is accepted",
      [ln.strip() for ln in _nft.split("chain output {")[1].split("}")[0].strip().splitlines()]
      == ["type filter hook output priority 0; policy accept;", "icmp type redirect drop",
          "icmpv6 type nd-redirect drop", "jump egress"], _nft)
_calls_before = len(_HOST_CALLS)
apply.set_ip_forward(True, log=lambda m: None)
with open(paths.SYSCTL_FILE) as _f:
    _kept = _f.read().split()
_sysctl = [c for c in _HOST_CALLS[_calls_before:] if c[0] == "sysctl"]
check("gateway mode keeps forwarding, loose reverse-path filtering and no redirects across a reboot",
      _kept == ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.all.send_redirects=0",
                "net.ipv4.conf.default.send_redirects=0", "net.ipv4.conf.*.send_redirects=0"], str(_kept))
check("gateway mode turns redirects off for all, default and every interface",
      any({"net/ipv4/conf/all/send_redirects=0", "net/ipv4/conf/default/send_redirects=0",
           "net/ipv4/conf/lo/send_redirects=0"} <= set(c) for c in _sysctl), str(_sysctl))
apply.set_ip_forward(False, log=lambda m: None)
check("switching gateway mode off removes what it keeps across a reboot", not os.path.exists(paths.SYSCTL_FILE))
_nft_edge = killswitch.ruleset({"cloudflared_coexist": True})
check("firewall: with Cloudflare Tunnel coexistence the tunnel port on the edge ranges is accepted",
      all(f"ip daddr {{ 198.41.192.0/24, 198.41.200.0/24 }} {proto} dport 7844 accept" in _nft_edge
          for proto in ("tcp", "udp"))
      and _nft_edge.index("dport 7844") < _nft_edge.index("reject with"), _nft_edge)
check("firewall: without coexistence no edge range is accepted",
      "198.41." not in _nft and "198.41." not in killswitch.ruleset({"cloudflared_coexist": False}))
_rest = "\n".join(ln for ln in _nft_edge.splitlines() if "dport 7844" not in ln) + "\n"
check("firewall: coexistence changes nothing else in the rules", _rest == _nft)
_log_sample = ('time="2026-11-29T23:30:26-09:00" level=error msg="proxy 1: ss s.example.com:8388 cipher: '
               'nope initialize error: unknown method: nope"\n'
               'time="2026-11-29T23:30:27-09:00" level=error msg="can\'t download MMDB: Get '
               '\\"https://example.com/geoip.metadb\\": dns resolve failed"\n'
               'time="2026-11-29T23:30:28-09:00" level=info msg=ready\n'
               'configuration file /tmp/x/config.yaml test failed')
check("mihomo's log lines are reduced to their messages",
      mihomo.messages(_log_sample).splitlines() == [
          "proxy 1: ss s.example.com:8388 cipher: nope initialize error: unknown method: nope",
          'can\'t download MMDB: Get "https://example.com/geoip.metadb": dns resolve failed',
          "ready", "configuration file /tmp/x/config.yaml test failed"], mihomo.messages(_log_sample))


class _FakeMihomo:
    """The controller endpoints the watchdog uses, for one exit node that can be up or down."""

    def __init__(self):
        self.gate, self.node_up, self.has_gate, self.paths = "REJECT", True, True, []
        self.unreachable_site = ""       # a test site this node cannot reach although it is up

    def request(self, method, path, settings, body=None, timeout=10):
        self.paths.append(path)
        name = urllib.parse.unquote(path.split("/")[2].split("?")[0])
        if "/delay" in path:
            if not self.node_up or (self.unreachable_site and self.unreachable_site in urllib.parse.unquote(path)):
                raise OSError("timeout")
            return {"delay": 42}
        if name == "PROXY" and method == "GET":
            return {"name": "PROXY", "now": "node-a"}
        if name == config_gen.KILL_SWITCH_GROUP and self.has_gate:
            if method == "PUT":
                self.gate = body["name"]
                return {}
            return {"name": name, "now": self.gate}
        raise OSError("not found: " + path)


_fm, _notes = _FakeMihomo(), []
controller.request = _fm.request
try:
    _dog = _guard.Watchdog(notify=lambda settings, title, msg: _notes.append(msg), clock=lambda: 1000.0)
    _s = _dog.step(_K)
    check("a node that answers opens the gate", _s["action"] == _guard.OPEN and _fm.gate == "PASS", str(_s))
    _fm.node_up = False
    check("one failed check changes nothing", _dog.step(_K)["action"] is None and _fm.gate == "PASS")
    check("the second failed check in a row blocks", _dog.step(_K)["action"] == _guard.BLOCKED and _fm.gate == "REJECT")
    _fm.paths.clear()
    check("it stays blocked while the node is down", _dog.step(_K)["action"] is None and _fm.gate == "REJECT")
    check("the node is still probed while blocked", any("/delay" in p for p in _fm.paths))
    _fm.node_up = True
    check("the first check that succeeds restores traffic", _dog.step(_K)["action"] == _guard.OPEN and _fm.gate == "PASS")
    check("the outage is reported once, when it ends",
          len(_notes) == 1 and "node-a" in _notes[0] and "blocked for" in _notes[0], str(_notes))
    check("the panel status shows the gate", killswitch.status(_K)["gate"] == "open")
    _fm.unreachable_site = "gstatic.com"
    check("one unreachable test site does not count as the node being down",
          _guard.observe(_K)["healthy"] is True and [_dog.step(_K)["action"] for _ in range(3)] == [None] * 3
          and _fm.gate == "PASS")
    _fm.unreachable_site = ""
    _fm.has_gate = False
    _s = _dog.step(_K)
    check("a running config without the gate is left alone", _s["gate"] is None and _s["action"] is None)
    check("status with the kill switch off", killswitch.status(_S4) == {"enabled": False})
    check("the check interval has a floor",
          _guard.interval({"kill_switch_interval": 1}) == _guard.MIN_INTERVAL and _guard.interval({}) == 30)
finally:
    controller.request = _no_controller

_HOST_CALLS.clear()
killswitch.sync(_S4, log=lambda m: None)
check("off and never set up: no host command is run", _HOST_CALLS == [], str(_HOST_CALLS))
_which, _ran = shutil.which, []
shutil.which = lambda name, *a, **k: "/usr/sbin/nft" if name == "nft" else _which(name, *a, **k)
host.run = lambda cmd, check=False, timeout=60: (_ran.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", ""))
try:
    killswitch.sync(_K, log=lambda m: None)
    with open(paths.GUARD_SERVICE) as _f:
        check("the watchdog unit is written and started",
              "-m exitwarden guard" in _f.read() and ["systemctl", "restart", "exitwarden-guard"] in _ran)
    check("the firewall rules are written and loaded",
          os.path.exists(killswitch.rules_file()) and ["/usr/sbin/nft", "-f", killswitch.rules_file()] in _ran)
    with open(paths.KILLSWITCH_SERVICE) as _f:
        check("the firewall unit loads them before the network is up", "Before=network-pre.target" in _f.read())
    with open(paths.GUARD_SERVICE) as _f:
        _guard_unit = _f.read()
    check("the watchdog starts with every start of mihomo and stops and restarts with it",
          "WantedBy=mihomo.service" in _guard_unit and "PartOf=mihomo.service" in _guard_unit, _guard_unit)
    del _ran[:]
    killswitch.sync(_K, log=lambda m: None)
    check("bringing an unchanged kill switch in line starts the watchdog but does not restart it",
          ["systemctl", "start", "exitwarden-guard"] in _ran and ["systemctl", "restart", "exitwarden-guard"] not in _ran,
          str(_ran))
    killswitch.sync(dict(_K, kill_switch_firewall=False), log=lambda m: None)
    check("the firewall layer can be turned off on its own",
          not os.path.exists(paths.KILLSWITCH_SERVICE) and not os.path.exists(killswitch.rules_file())
          and os.path.exists(paths.GUARD_SERVICE))
    killswitch.sync(_S4, log=lambda m: None)
    check("turning the kill switch off removes its units", not os.path.exists(paths.GUARD_SERVICE))
finally:
    shutil.which, host.run = _which, _run

# apply_config end to end, against a stand-in for mihomo and systemd
_stK = store.Store(_tmp())
for _nd in _two:
    _stK.add_node(dict(_nd))
_stK.data["settings"]["kill_switch"] = True
for _p, _t in ((paths.MIHOMO_BIN, ""), (paths.MIHOMO_SERVICE, "Description=mihomo (exitwarden)\n")):
    with open(_p, "w") as _f:
        _f.write(_t)
_events = []


def _fake_host(cmd, check=False, timeout=60):
    _events.append(" ".join([os.path.basename(str(cmd[0]))] + [str(c) for c in cmd[1:]]))
    return subprocess.CompletedProcess(cmd, 0, "active" if cmd[:2] == ["systemctl", "is-active"] else "", "")


def _config_on_disk():
    with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
        return f.read()


_orig_wait = host.wait_active
host.run, host.wait_active = _fake_host, (lambda *a, **k: True)
mihomo.test_config = lambda text=None: (True, "configuration file test is successful")
shutil.which = lambda name, *a, **k: "/usr/sbin/nft" if name == "nft" else _which(name, *a, **k)
try:
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    check("apply writes the config with the gate and the mark",
          _okA and _GATE in _config_on_disk() and "routing-mark: %d" % config_gen.GUARD_MARK in _config_on_disk(), _msgA)
    _restart = _events.index("systemctl restart mihomo")
    check("the watchdog starts and the firewall loads after mihomo has restarted",
          _restart < _events.index("systemctl restart exitwarden-guard")
          and _restart < _events.index("nft -f " + killswitch.rules_file()), str(_events))
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    check("applying the same state again does not restart mihomo", _okA and "systemctl restart mihomo" not in _events, _msgA)
    check("nor the watchdog", "systemctl restart exitwarden-guard" not in _events, str(_events))
    # A config written without a restart is not what mihomo runs: the firewall waits for it.
    _stK.data["settings"]["mixed_port"] = 7999
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, restart=False, log=lambda m: None)
    check("apply without a restart writes the config and leaves mihomo and the firewall alone",
          _okA and "mixed-port: 7999" in _config_on_disk() and "systemctl restart mihomo" not in _events
          and not any(e.startswith("nft -f") for e in _events), f"{_msgA} {_events}")
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, restart=False, log=lambda m: None)
    check("applying it again without a restart still loads no firewall rules",
          _okA and not any(e.startswith("nft -f") for e in _events), str(_events))
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    check("the next apply restarts mihomo for the config that is waiting, then loads the firewall",
          _okA and "mihomo restarted" in _msgA and "systemctl restart mihomo" in _events
          and _events.index("systemctl restart mihomo") < _events.index("nft -f " + killswitch.rules_file()),
          f"{_msgA} {_events}")
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    check("after that the config counts as loaded", _okA and "systemctl restart mihomo" not in _events, _msgA)
    host.wait_active = lambda *a, **k: False
    _stK.data["settings"]["mixed_port"] = 7998
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    host.wait_active = lambda *a, **k: True
    _events.clear()
    _okB, _msgB = apply.apply_config(_stK, log=lambda m: None)
    check("when mihomo did not start, the next apply tries the restart again",
          not _okA and _okB and "systemctl restart mihomo" in _events, f"{_msgA} / {_msgB}")
    _stK.data["settings"]["kill_switch"] = False
    _events.clear()
    _okA, _msgA = apply.apply_config(_stK, log=lambda m: None)
    check("switching off removes the firewall table before mihomo restarts",
          _okA and _events.index("nft delete table inet exitwarden") < _events.index("systemctl restart mihomo"), str(_events))
    check("switching off removes the units and the gate",
          not os.path.exists(paths.GUARD_SERVICE) and not os.path.exists(paths.KILLSWITCH_SERVICE)
          and _GATE not in _config_on_disk())
finally:
    host.run, host.wait_active, mihomo.test_config = _run, _orig_wait, _orig_test
    shutil.which = _which
    for _p in (paths.MIHOMO_BIN, paths.MIHOMO_SERVICE, paths.MIHOMO_CONFIG, paths.MIHOMO_CONFIG + ".unloaded"):
        if os.path.exists(_p):
            os.remove(_p)

# Transports, rule targets and defaults as mihomo and the state need them.
_hu = parser.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example.com:443"
                        "?security=tls&type=httpupgrade&path=%2Fup&host=h.example.com#hu")
_hu_proxy = config_gen.build_config([dict(_hu, id="n1")], [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))["proxies"][0]
check("HTTPUpgrade is rendered as mihomo's ws transport in its upgrade mode",
      _hu_proxy.get("network") == "ws" and _hu_proxy["ws-opts"] == {
          "path": "/up", "headers": {"Host": "h.example.com"}, "v2ray-http-upgrade": True}, str(_hu_proxy))
_ws = parser.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example.com:443"
                        "?security=tls&type=ws&path=%2Fws#ws")
_ws_proxy = config_gen.build_config([dict(_ws, id="n1")], [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))["proxies"][0]
check("a plain WebSocket node carries no upgrade flag",
      _ws_proxy.get("network") == "ws" and "v2ray-http-upgrade" not in _ws_proxy["ws-opts"], str(_ws_proxy))
_hu_nodes, _hu_errs = parser.parse_clash_yaml(
    "proxies:\n"
    "  - {name: hu, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555,"
    " tls: true, network: ws, ws-opts: {path: /up, v2ray-http-upgrade: true}}\n"
    "  - {name: ws, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555,"
    " tls: true, network: ws, ws-opts: {path: /ws}}\n")
check("a Clash proxy in ws upgrade mode is read as HTTPUpgrade, a plain one as ws",
      [n.get("network") for n in _hu_nodes] == ["httpupgrade", "ws"], f"{_hu_nodes} {_hu_errs}")
check("and comes out of the generator as it went in",
      config_gen.build_config([dict(_hu_nodes[0], id="n1")], [], dict(config_gen.DEFAULT_SETTINGS, secret="x"))
      ["proxies"][0]["ws-opts"].get("v2ray-http-upgrade") is True)

_builder = config_gen._PROXY_BUILDERS["hysteria2"]
config_gen._PROXY_BUILDERS["hysteria2"] = lambda node, settings: (_ for _ in ()).throw(RuntimeError("forced"))
try:
    _dangling = config_gen.build_config([
        {"id": "f1", "type": "hysteria2", "name": "front", "server": "f.example.com", "port": 443, "password": "p"},
        {"id": "c1", "type": "socks5", "name": "exit", "server": "10.0.0.9", "port": 1080, "dialer_proxy": "f1"},
        {"id": "n3", "type": "ss", "name": "plain", "server": "s.example.com", "port": 8388,
         "cipher": "aes-256-gcm", "password": "p"},
    ], [{"value": "a.example.com", "type": "auto", "policy": "NODE", "node": "c1"},
        {"value": "b.example.com", "type": "auto", "policy": "NODE", "node": "n3"}],
        dict(config_gen.DEFAULT_SETTINGS, secret="x"))
finally:
    config_gen._PROXY_BUILDERS["hysteria2"] = _builder
check("a rule that names a chained exit whose front could not be built is left out",
      not any("a.example.com" in r for r in _dangling["rules"])
      and "DOMAIN-SUFFIX,b.example.com,plain" in _dangling["rules"], str(_dangling["rules"]))
check("a number too large to be one is replaced by the default", config_gen._safe_int(10 ** 400, 7) == 7)
_fresh_a, _fresh_b = store._new_state(), store._new_state()
_fresh_a["rules"].append({"value": "x.example", "type": "auto", "policy": "DIRECT"})
_fresh_a["settings"]["dns_china"].append("192.0.2.1")
check("a fresh state shares no list with the defaults or with another fresh state",
      _fresh_b["rules"] == store.DEFAULT_RULES and len(_fresh_a["rules"]) == len(store.DEFAULT_RULES) + 1
      and "192.0.2.1" not in config_gen.DEFAULT_SETTINGS["dns_china"]
      and "192.0.2.1" not in _fresh_b["settings"]["dns_china"])
check("the header of the generated config names exitwarden and the panel",
      config_gen.dump({}).startswith("# Generated by exitwarden. ") and "the panel" in config_gen.dump({}).splitlines()[0])

# The exit that mihomo uses after a start is the one the state names.
_requests = []


def _selector(now, names=("AUTO", "node-a", "node-b"), fail=0):
    """A controller whose PROXY group has `now` selected; its first `fail` answers are errors."""
    state = {"now": now, "left": fail}

    def request(method, path, settings, body=None, timeout=10):
        _requests.append((method, path, body))
        if state["left"] > 0:
            state["left"] -= 1
            raise OSError("not listening yet")
        if method == "PUT":
            state["now"] = body["name"]
            return {}
        return {"now": state["now"], "all": list(names)}

    return request, state


_saved_request = controller.request
try:
    controller.request, _sel = _selector("node-b")
    del _requests[:]
    check("a selection mihomo restored is replaced by the first entry of the selector",
          controller.select_exit({}, pause=0) and _sel["now"] == "AUTO"
          and ("PUT", "/proxies/PROXY", {"name": "AUTO"}) in _requests, str(_requests))
    controller.request, _sel = _selector("AUTO")
    del _requests[:]
    check("a selector that is on its first entry is left alone",
          controller.select_exit({}, pause=0) and [m for m, _p, _b in _requests] == ["GET"], str(_requests))
    controller.request, _sel = _selector("node-b", fail=3)
    check("the controller is asked again until it answers",
          controller.select_exit({}, attempts=5, pause=0) and _sel["now"] == "AUTO")
    controller.request, _sel = _selector("node-b", fail=9)
    check("a controller that never answers is reported", not controller.select_exit({}, attempts=3, pause=0))
finally:
    controller.request = _saved_request

# 25. Taking over the state of a pi-hy2 installation
section("pi-hy2 import")
import contextlib as _contextlib  # noqa: E402
import io as _io  # noqa: E402
from exitwarden import __main__ as _cli  # noqa: E402
from exitwarden import wizard as _wz  # noqa: E402

_pihy2_state = {
    "version": 1,
    "nodes": [{"id": "n1", "type": "hysteria2", "name": "tokyo", "server": "jp.example.com", "port": 443,
               "password": "node-pass"},
              {"id": "n2", "type": "socks5", "name": "home", "server": "res.example.com", "port": 1080,
               "dialer_proxy": "n1"}],
    "subscriptions": [{"id": "s1", "name": "sub", "url": "https://sub.example.com/x", "count": 0, "updated": ""}],
    "rules": [{"value": "example.org", "type": "auto", "policy": "NODE", "node": "n2"}],
    "settings": {"mixed_port": 7891, "gateway_mode": True, "final": "DIRECT", "default_up": "50 Mbps",
                 "secret": "pihy2-secret"},
    "webui": {"port": 9090, "bind": "0.0.0.0", "password": "plain-pass"},
    "active": "n2", "sub_interval_hours": 6, "_seq": 2, "_subseq": 1,
}
_src = _tmp(".json")
with open(_src, "w") as _f:
    json.dump(_pihy2_state, _f)
with open(_src, "rb") as _f:
    _src_bytes = _f.read()

_dst = _tmp()
_oki, _msgi = backup.import_pihy2(_src, _dst)
_imp = store.Store(_dst).data
check("a pi-hy2 state is imported with its nodes, subscriptions and rules",
      _oki and [n["name"] for n in _imp["nodes"]] == ["tokyo", "home"] and len(_imp["subscriptions"]) == 1
      and [r["value"] for r in _imp["rules"]] == ["example.org"], f"{_msgi} {_imp}")
check("the message says where from and how much",
      _src in _msgi and "nodes 2" in _msgi and "subscriptions 1" in _msgi and "rules 1" in _msgi, _msgi)
check("references between the imported entries hold",
      _imp["nodes"][1]["dialer_proxy"] == "n1" and _imp["rules"][0].get("node") == "n2" and _imp["active"] == "n2",
      str(_imp))
check("imported settings are kept",
      _imp["settings"]["mixed_port"] == 7891 and _imp["settings"]["gateway_mode"] is True
      and _imp["settings"]["final"] == "DIRECT" and _imp["settings"]["default_up"] == "50 Mbps"
      and _imp["sub_interval_hours"] == 6, str(_imp["settings"]))
check("what pi-hy2 does not have stays off",
      not _imp["settings"].get("kill_switch") and not _imp["settings"].get("cloudflared_coexist")
      and _imp["auto_select"] is False)
check("the panel answers where it did under pi-hy2, and its password is stored as a hash",
      _imp["webui"]["port"] == 9090 and store.password_is_hashed(_imp["webui"]["password"])
      and store.verify_password(_imp["webui"]["password"], "plain-pass"), str(_imp["webui"]))
with open(_src, "rb") as _f:
    check("the pi-hy2 file is only read", _f.read() == _src_bytes)
_cfgi = store.Store(_dst).render_config()
check("the imported state renders, chained exit included",
      'name: "tokyo"' in _cfgi and 'dialer-proxy: "tokyo"' in _cfgi
      and "DOMAIN-SUFFIX,example.org,home" in _cfgi, _cfgi)

_dst2 = _tmp()
_st2 = store.Store(_dst2)
_st2.add_node(dict(_F))
_st2.data["webui"].update(port=8123, password=store.hash_password("mine"))
_st2.save()
_secret2 = _st2.data["settings"]["secret"]
_oki2, _msgi2 = backup.import_pihy2(_src, _dst2)
_imp2 = store.Store(_dst2).data
check("an exitwarden that is set up keeps its panel access and controller secret",
      _oki2 and _imp2["webui"]["port"] == 8123 and store.verify_password(_imp2["webui"]["password"], "mine")
      and _imp2["settings"]["secret"] == _secret2 and len(_imp2["nodes"]) == 2, _msgi2)
with open(_dst2 + ".pre-restore") as _f:
    check("the state from before the import is kept next to the file",
          [n["name"] for n in json.load(_f)["nodes"]] == [_F["name"]])

_wrapped = _tmp(".json")
with open(_wrapped, "w") as _f:
    json.dump({"ok": True, "state": _pihy2_state}, _f)
_okw, _msgw = backup.import_pihy2(_wrapped, _tmp())
check("a backup downloaded from the pi-hy2 panel is accepted", _okw and "nodes 2" in _msgw, _msgw)

_dst3 = _tmp()
store.Store(_dst3).save()
with open(_dst3, "rb") as _f:
    _before3 = _f.read()
for _label, _content in (("a missing file", None), ("a file that is not JSON", b"{broken"),
                         ("JSON that is no state", b'{"foo": 1}'), ("a file that is not text", b"\xff\xfe\x00")):
    _bad = _tmp(".json")
    if _content is not None:
        with open(_bad, "wb") as _f:
            _f.write(_content)
    _okb, _msgb = backup.import_pihy2(_bad, _dst3)
    with open(_dst3, "rb") as _f:
        check(f"import refuses {_label}, names it and leaves the state alone",
              not _okb and _bad in _msgb and _f.read() == _before3, _msgb)
_okd, _msgd = backup.import_pihy2(None, _dst3)
check("without a file the pi-hy2 state path is the source", not _okd and paths.PIHY2_STATE in _msgd, _msgd)

check("no pi-hy2 unit, no conflict", backup.pihy2_conflict() == "")
open(paths.PIHY2_UNITS[1], "w").close()
_conflict = backup.pihy2_conflict()
check("an installed pi-hy2 unit is named, with the way out",
      "pihy2-sub-update.timer" in _conflict and "pihy2-web.service" not in _conflict
      and "pihy2 uninstall" in _conflict, _conflict)


def _run_import(argv, imported=(True, "imported"), applied=(True, "applied")):
    """Run `exitwarden import-pihy2` with the import and the apply replaced by canned results.
    Returns (exit code, what was printed, the replaced calls in order)."""
    calls = []
    saved = backup.import_pihy2, apply.apply_config
    backup.import_pihy2 = lambda source=None, path=None: calls.append(("import", source)) or imported
    apply.apply_config = lambda st, **kw: calls.append(("apply",)) or applied
    out, code = _io.StringIO(), 0
    try:
        with _contextlib.redirect_stdout(out):
            args = _cli.build_parser().parse_args(["import-pihy2"] + argv)
            args.func(args)
    except SystemExit as e:
        code = e.code or 0
    finally:
        backup.import_pihy2, apply.apply_config = saved
    return code, out.getvalue(), calls


_code, _out, _calls = _run_import(["old.json", "--apply"])
check("with pi-hy2 installed the import is stored but not applied",
      _code == 1 and _calls == [("import", "old.json")] and "pi-hy2 is installed" in _out
      and "not applied" in _out, f"{_code} {_calls} {_out}")
os.remove(paths.PIHY2_UNITS[1])
_code, _out, _calls = _run_import(["--apply"])
check("import --apply applies the imported state", _code == 0 and _calls == [("import", None), ("apply",)]
      and "applied" in _out, f"{_code} {_calls} {_out}")
_code, _out, _calls = _run_import([])
check("import alone stores the state and says how to deploy it",
      _code == 0 and _calls == [("import", None)] and "exitwarden install" in _out, f"{_code} {_calls} {_out}")
_code, _out, _calls = _run_import(["--apply"], imported=(False, "cannot read it"))
check("a refused import exits non-zero and applies nothing",
      _code == 1 and _calls == [("import", None)] and "cannot read it" in _out, f"{_code} {_calls} {_out}")
_code, _out, _calls = _run_import(["--apply"], applied=(False, "mihomo said no"))
check("import --apply exits non-zero when applying fails", _code == 1 and "mihomo said no" in _out, _out)

# The wizard: offers the import on a host with a pi-hy2 state and nothing set up yet, and its
# prompts default to what is already set.
_saved_wz = _wz.ask, _wz._p, _wz.Store, backup.import_pihy2
_asked, _imports = [], []
_wz._p = lambda msg="": None
_reply = [""]


def _wz_ask(prompt, default=""):
    _asked.append(prompt)
    return _reply[0] or default


_wz.ask = _wz_ask
_wz.Store = lambda: "the imported store"
backup.import_pihy2 = lambda source=None, path=None: _imports.append(source) or (True, "imported")
try:
    _fresh = store.Store(_tmp())
    check("no pi-hy2 state: the wizard does not ask", _wz._offer_pihy2_import(_fresh) == (_fresh, False) and not _asked)
    with open(paths.PIHY2_STATE, "w") as _f:
        json.dump(_pihy2_state, _f)
    check("a pi-hy2 state and Enter: the wizard imports and goes on with the imported state",
          _wz._offer_pihy2_import(_fresh) == ("the imported store", True) and _imports == [None] and len(_asked) == 1)
    _reply[0] = "n"
    check("a pi-hy2 state and 'n': nothing is imported",
          _wz._offer_pihy2_import(_fresh) == (_fresh, False) and _imports == [None])
    _busy = store.Store(_tmp())
    _busy.add_node(dict(_F))
    _n_asked = len(_asked)
    check("with nodes already there the wizard does not offer the import",
          _wz._offer_pihy2_import(_busy) == (_busy, False) and len(_asked) == _n_asked)
    backup.import_pihy2 = lambda source=None, path=None: (False, "refused")
    _reply[0] = ""
    check("a refused import leaves the wizard with the state it had",
          _wz._offer_pihy2_import(_fresh) == (_fresh, False))
    check("Enter keeps the bandwidth that is set", _wz._ask_mbps("up", "50 Mbps") == "50 Mbps")
    _reply[0] = "80"
    check("a bare number is taken as Mbps", _wz._ask_mbps("up", "50 Mbps") == "80 Mbps")
    _reply[0] = "1 Gbps"
    check("a value with its own unit is kept as typed", _wz._ask_mbps("up", "50 Mbps") == "1 Gbps")
finally:
    _wz.ask, _wz._p, _wz.Store, backup.import_pihy2 = _saved_wz
    if os.path.exists(paths.PIHY2_STATE):
        os.remove(paths.PIHY2_STATE)

# 26. Release metadata, and the run's own footprint
section("release metadata")
import re as _re  # noqa: E402
import exitwarden as _pkg  # noqa: E402

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "README.md"), encoding="utf-8") as _f:
    _top = _re.search(r"^### (\d+(?:\.\d+)+)$", _f.read(), _re.M)
check("the version matches the newest changelog entry",
      bool(_top) and _top.group(1) == _pkg.__version__, f"{_pkg.__version__} vs {_top.group(1) if _top else None}")
_here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_here, "LICENSE"), encoding="utf-8") as _f:
    _license = _f.read()
with open(os.path.join(_here, "install.sh"), encoding="utf-8") as _f:
    _installer = _f.read()
check("the license is MIT and names both copyright holders",
      _license.startswith("MIT License\n") and "1439616687" in _license and "eridanwang" in _license)
check("the installer copies the license next to the code",
      bool(_re.search(r"^\s*for item in .*\bLICENSE\b.*; do$", _installer, _re.M)))
check("the shared temporary directory kept its mode through the whole run",
      stat.S_IMODE(os.stat(_TMP).st_mode) == 0o1777)

print()
if FAILS:
    print(f"FAILED ({len(FAILS)}): " + ", ".join(FAILS))
    sys.exit(1)
print("ALL PASS" + ("" if PYYAML else "  (PyYAML absent: cross-checks skipped)"))
