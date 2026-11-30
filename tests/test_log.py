"""The log: credentials are redacted from every record, and the log file can be read back
filtered."""

import contextlib
import io
import logging

from tests import support
from exitwarden import log


class ScrubTest(support.TestCase):

    def test_credentials_in_urls_headers_and_key_value_pairs(self):
        self.check("scrub strips URL userinfo", "mypass123" not in log._scrub("fail https://u:mypass123@h/x"))
        self.check("scrub redacts Authorization bearer",
                   "eyJabc" not in log._scrub("Authorization: Bearer eyJabc.def"))
        self.check("scrub still redacts KV", "sekret" not in log._scrub("password=sekret"))

    def test_spellings_that_are_easy_to_miss(self):
        """Credentials in spellings that are easy to miss, and text that only looks like one.

        A password that contains @, an Authorization header inside the repr of a dict or inside
        JSON, a quoted value after the key, and keys that end in _token are redacted."""
        scrub = log._scrub
        self.check("scrub @ in password", "ss" not in scrub("https://user:p@ss@sub.host/x")
                   and "user:p" not in scrub("https://user:p@ss@sub.host/x"))
        self.check("scrub keeps @ in query (no false+)",
                   "a@b.com" in scrub("GET https://example.com/p?email=a@b.com"))
        self.check("scrub dict repr auth", "dXNlcjpwYXNz" not in scrub("{'authorization': 'Basic dXNlcjpwYXNz'}"))
        self.check("scrub json repr auth", "abc.def.ghi" not in scrub('{"Authorization": "Token abc.def.ghi"}'))
        self.check("scrub quoted bare value",
                   "secret123" not in scrub("ValueError: node password 'secret123' invalid"))
        self.check("scrub no false+ on prose", "required" in scrub("the password is required"))
        self.check("scrub *_token keys",
                   "abc123" not in scrub("api_token: abc123") and "xyz" not in scrub("?csrf_token=xyz"))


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
