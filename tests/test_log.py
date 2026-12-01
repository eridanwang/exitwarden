"""The log: credentials are redacted from every record, and the log file can be read back
filtered."""

import base64
import contextlib
import io
import json
import logging

from tests import support
from exitwarden import log


class ScrubTest(support.TestCase):

    def test_credentials_in_urls_headers_and_key_value_pairs(self):
        self.check("scrub strips URL userinfo", "mypass123" not in log.redact("fail https://u:mypass123@h/x"))
        self.check("scrub redacts Authorization bearer",
                   "eyJabc" not in log.redact("Authorization: Bearer eyJabc.def"))
        self.check("scrub still redacts KV", "sekret" not in log.redact("password=sekret"))

    def test_spellings_that_are_easy_to_miss(self):
        """Credentials in spellings that are easy to miss, and text that only looks like one.

        A password that contains @, an Authorization header inside the repr of a dict or inside
        JSON, a quoted value after the key, and keys that end in _token are redacted."""
        scrub = log.redact
        self.check("scrub @ in password", "ss" not in scrub("https://user:p@ss@sub.host/x")
                   and "user:p" not in scrub("https://user:p@ss@sub.host/x"))
        self.check("an @ in the query is not taken for userinfo: the host stays",
                   scrub("GET https://example.com/p?email=a@b.com") == "GET https://example.com/******")
        self.check("scrub dict repr auth", "dXNlcjpwYXNz" not in scrub("{'authorization': 'Basic dXNlcjpwYXNz'}"))
        self.check("scrub json repr auth", "abc.def.ghi" not in scrub('{"Authorization": "Token abc.def.ghi"}'))
        self.check("scrub quoted bare value",
                   "secret123" not in scrub("ValueError: node password 'secret123' invalid"))
        self.check("scrub no false+ on prose", "required" in scrub("the password is required"))
        self.check("scrub *_token keys",
                   "abc123" not in scrub("api_token: abc123") and "xyz" not in scrub("?csrf_token=xyz"))

    def test_share_links_of_every_kind(self):
        """A share link keeps its scheme, host, port, query and name; its credential goes.

        That is the userinfo before the last @, or, without an @, the whole body before the name:
        vmess carries its fields as base64 JSON, and ss may carry method:password@host:port so."""
        vmess_body = base64.b64encode(json.dumps({"v": "2", "ps": "n", "add": "vm.example.com", "port": "443",
                                                  "id": "11111111-2222-3333-4444-555555555555"}).encode()).decode()
        ss_whole = base64.b64encode(b"aes-256-gcm:ss-secret@s.example.com:8388").decode()
        for label, link, secret, kept in (
                ("hysteria2", "hysteria2://hy-secret@hy.example.com:443/?sni=hy.example.com#HK 01", "hy-secret",
                 "hysteria2://******@hy.example.com:443/?sni=hy.example.com#HK 01"),
                ("hy2 with an obfs password",
                 "hy2://hy-secret@hy.example.com:443?obfs=salamander&obfs-password=ob-secret",
                 "ob-secret", "hy2://******@hy.example.com:443?obfs=salamander&obfs-"),
                ("vless", "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls#v",
                 "11111111", "vless://******@v.example.com:443?security=tls#v"),
                ("vmess", "vmess://" + vmess_body, vmess_body[:16], "vmess://******"),
                ("trojan, a password with @", "trojan://tr@jan-secret@t.example.com:443#t", "jan-secret",
                 "trojan://******@t.example.com:443#t"),
                ("ss, SIP002", "ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0@s.example.com:8388#s", "YWVzLTI1Ni1nY206",
                 "ss://******@s.example.com:8388#s"),
                ("ss, 2022 in plain text", "ss://2022-blake3-aes-128-gcm:a2V5LXNlY3JldA%3D%3D@s.example.com:8388",
                 "a2V5LXNlY3JldA", "ss://******@s.example.com:8388"),
                ("ss, base64 as a whole", "ss://" + ss_whole + "#s", ss_whole[:12], "ss://******#s"),
                ("tuic", "tuic://11111111-2222-3333-4444-555555555555:tu-secret@tu.example.com:443?alpn=h3",
                 "tu-secret", "tuic://******@tu.example.com:443?alpn=h3"),
                ("socks5", "socks5://user:so-secret@203.0.113.9:1080", "so-secret", "socks5://******@203.0.113.9:1080"),
                ("cut off by a parse error", "Parse failed: bad port (link: trojan://tr-secret-without-a-host)",
                 "tr-secret", "(link: trojan://******)")):
            redacted = log.redact(f"node {link} skipped")
            self.check(f"{label}: the credential is gone", secret not in redacted, redacted)
            self.check(f"{label}: the rest is kept", kept in redacted, redacted)

    def test_subscription_urls(self):
        """The path and query of a URL carry a subscription's token; the host stays."""
        for label, url, kept in (
                ("a token in the path", "https://sub.example.com/api/v1/client/0123456789abcdef",
                 "https://sub.example.com/******"),
                ("a token in the query", "https://sub.example.com/sub?token=0123456789abcdef&flag=clash",
                 "https://sub.example.com/******"),
                ("a query without a path", "https://sub.example.com?token=0123456789abcdef",
                 "https://sub.example.com?******"),
                ("a port and userinfo", "http://user:0123456789abcdef@sub.example.com:8080/s",
                 "http://sub.example.com:8080/******")):
            redacted = log.redact(f"Could not fetch the subscription {url}: timed out")
            self.check(f"{label}: the token is gone", "0123456789abcdef" not in redacted, redacted)
            self.check(f"{label}: the host stays, and the text after the URL",
                       f"subscription {kept}: timed out" in redacted, redacted)
        self.check("a URL without a path is left as it is",
                   log.redact("see https://sub.example.com/ and http://[2001:db8::1]:80") ==
                   "see https://sub.example.com/ and http://[2001:db8::1]:80")


class LogFileTest(support.TestCase):

    def set_up_logging(self, path):
        """Set logging up as a process of exitwarden does at its start, with `path` as the log
        file and without its copy of every record on stderr; undone when the test ends."""
        logger = logging.getLogger("exitwarden")
        handlers, level = list(logger.handlers), logger.level

        def undo():
            for handler in [h for h in logger.handlers if h not in handlers]:
                logger.removeHandler(handler)
                handler.close()
            logger.setLevel(level)

        self.patch(log, "_CONFIGURED", False)
        self.patch(log, "_log_file", None)
        self.addCleanup(undo)
        with contextlib.redirect_stderr(io.StringIO()):     # the stream its stderr handler writes to
            log.setup_logging("DEBUG", path)

    def test_records_are_scrubbed_and_read_back_filtered(self):
        path = support.tmp_path(".log")
        self.set_up_logging(path)
        logger = log.get_logger("test")
        logger.warning("probe password=hunter2 uuid=abc")
        logger.error("plain marker-XYZ line")
        log.setup_logging("DEBUG", path)                    # a second call changes nothing
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        self.check("log scrubs secret values", "hunter2" not in raw and "abc" not in raw)
        self.check("log keeps non-secret text", "marker-XYZ" in raw)
        self.check("read_logs level filter", any("marker-XYZ" in line for line in log.read_logs(0, "ERROR"))
                   and not any("probe" in line for line in log.read_logs(0, "ERROR")))
        self.check("read_logs grep filter", any("marker-XYZ" in line for line in log.read_logs(0, "", "marker-XYZ")))
