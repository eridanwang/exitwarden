"""The self-test of a deployment, on a host where nothing is deployed."""

from tests import support
from exitwarden import health, paths, store


def check_of(result, key):
    """The row of the self-test result with this key."""
    return next(c for c in result["checks"] if c["key"] == key)


class SelfTestTest(support.TestCase):

    def test_result_is_complete_and_consistent(self):
        """Every probe gives a row, and the summary and the verdict follow from the rows."""
        result = health.self_test(store.Store(support.tmp_path()), probe_ip=False)
        self.check("self_test returns non-empty checks",
                   isinstance(result.get("checks"), list) and bool(result["checks"]))
        self.check("self_test summary totals match", sum(result["summary"].values()) == len(result["checks"]))
        self.check("self_test rows well-formed",
                   all({"key", "label", "status", "detail"} <= set(c)
                       and c["status"] in ("ok", "warn", "fail", "skip") for c in result["checks"]))
        self.check("self_test ok flag reflects fails", result["ok"] == (result["summary"]["fail"] == 0))
        self.check("self_test covers core checks",
                   {"binary_installed", "config", "service_active", "egress", "state_perm", "logs", "udp_guard",
                    "geodata"} <= {c["key"] for c in result["checks"]})

    def test_tun_device(self):
        st = store.Store(support.tmp_path())
        tun = check_of(health.self_test(st, probe_ip=False), "tun")
        self.check("without the device node the self-test warns and names it",
                   tun["status"] == "warn" and paths.TUN_DEVICE_NODE in tun["detail"], str(tun))
        open(paths.TUN_DEVICE_NODE, "w").close()
        tun = check_of(health.self_test(st, probe_ip=False), "tun")
        self.check("with the device node the TUN check passes", tun["status"] == "ok", str(tun))
