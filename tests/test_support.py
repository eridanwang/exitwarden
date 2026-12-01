"""The harness: what it keeps the code under test from reaching, and what it does about a test
that leaves something changed."""

import os
import shutil
import stat
import tempfile
import unittest

from tests import support
from exitwarden import controller, deploy, health, host, killswitch, log, paths, proxies, store


class ProtectionTest(support.TestCase):

    def test_state_log_and_temporary_files_are_in_the_scratch_directory(self):
        for location in (store.STATE_DIR, store.STATE_FILE, store.LOCK_FILE, store.Store().path,
                         killswitch.rules_file(), log.DEFAULT_LOG_DIR, log.DEFAULT_LOG_FILE,
                         tempfile.gettempdir()):
            self.assertTrue(support.inside_scratch(location), location)

    def test_every_location_of_paths_is_in_the_scratch_directory(self):
        locations = {name: value for name, value in vars(paths).items() if name.isupper()}
        self.assertIn("MIHOMO_BIN", locations)
        for name, value in locations.items():
            for location in value if isinstance(value, tuple) else (value,):
                self.assertTrue(support.inside_scratch(location), "%s = %s" % (name, location))

    def test_kernel_locations_are_stand_ins(self):
        """The kernel's IPv4 settings are a fake conf directory, and there is no TUN device."""
        self.check("the conf directory holds all, default and two interfaces",
                   sorted(os.listdir(paths.IPV4_CONF_DIR)) == list(support.INTERFACES)
                   and all(os.path.isfile(os.path.join(paths.IPV4_CONF_DIR, name, "send_redirects"))
                           for name in support.INTERFACES))
        self.check("the TUN device node does not exist", not os.path.exists(paths.TUN_DEVICE_NODE))

    def test_shared_temporary_directory_has_the_mode_of_tmp(self):
        """The scratch `tmp` is world-writable with the sticky bit, like /tmp.

        Code that changes the mode of a directory it does not own shows that way, and every test
        ends with this look at the directory."""
        self.check("the shared temporary directory kept its mode through the whole run",
                   stat.S_IMODE(os.stat(support.TMP).st_mode) == 0o1777)

    def test_command_of_the_host_is_answered_and_recorded(self):
        commands = [["systemctl", "is-active", "mihomo"], ["/usr/sbin/nft", "list", "ruleset"],
                    ["/bin/sh", "-c", "exit 0"]]
        for command in commands:
            answer = host.run(command)
            self.assertEqual((answer.returncode, answer.stdout), (1, ""))
        self.assertEqual(support.HOST_CALLS, commands)

    def test_program_in_the_scratch_directory_is_passed_on_to_be_run(self):
        passed_on = []
        self.patch(support, "_real_run", lambda cmd, check=False, timeout=60: passed_on.append(cmd) or "ran")
        self.assertEqual(host.run([paths.MIHOMO_BIN, "-v"]), "ran")
        self.assertEqual((passed_on, support.HOST_CALLS), ([[paths.MIHOMO_BIN, "-v"]], []))

    def test_command_of_the_host_is_not_run_from_inside_the_scratch_directory(self):
        """A command name is looked up on PATH, wherever the current directory is."""
        passed_on = []
        self.patch(support, "_real_run", lambda cmd, check=False, timeout=60: passed_on.append(cmd) or "ran")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(os.path.dirname(paths.MIHOMO_BIN))
        commands = [["systemctl", "stop", "mihomo"], ["./mihomo", "-v"], [os.path.basename(paths.MIHOMO_BIN)]]
        for command in commands:
            self.assertEqual(host.run(command).returncode, 1)
        self.assertEqual((passed_on, support.HOST_CALLS), ([], commands))

    def test_controller_does_not_answer(self):
        with self.assertRaises(OSError):
            controller.request("GET", "/proxies", support.settings())
        self.assertFalse(controller.select_exit(support.settings()))

    def test_uninstall_process_is_not_started(self):
        with self.assertRaises(AssertionError):
            deploy.spawn_uninstall(purge=False)

    def test_proxy_port_resolver_and_stun_are_not_reached(self):
        """The exit IP lookups go nowhere: the host may run a proxy of its own on the port."""
        self.check("a lookup through the proxy port fails",
                   health.exit_ip(support.settings())[0] == "" and "test run" in health.exit_ip(support.settings())[1])
        self.check("the system resolver answers nothing", health.system_lookup("example.com")[0] == "")
        self.check("the STUN lookup answers nothing", health.stun_exit_ip("stun.example.com:3478")[0] == "")


class AfterTestTest(support.TestCase):
    """Each case runs a small test of its own and looks at how that test ends."""

    def result_of(self, body, set_up=None):
        """The result of a test with this body, and with `set_up` run at the end of its setUp."""
        class Inner(support.TestCase):
            def setUp(self):
                super().setUp()
                if set_up:
                    set_up(self)

            def test(self):
                body(self)

        result = unittest.TestResult()
        Inner("test").run(result)
        return result

    def test_replacement_made_with_patch_is_undone(self):
        def body(test):
            test.patch(host, "run", None)
            test.patch_dict(proxies._PROXY_BUILDERS, {"hysteria2": None})

        builder = proxies._PROXY_BUILDERS["hysteria2"]
        result = self.result_of(body)
        self.assertEqual((result.failures, result.errors), ([], []))
        self.assertEqual(support._protection_gaps(), [])
        self.assertIs(proxies._PROXY_BUILDERS["hysteria2"], builder)

    def test_replacement_left_on_a_module_fails_the_test_and_is_undone(self):
        def body(test):
            host.run = None
            paths.MIHOMO_BIN = os.path.join(support.ROOT, "misc", "another-mihomo")

        result = self.result_of(body)
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("exitwarden.host.run", result.failures[0][1])
        self.assertIn("exitwarden.paths.MIHOMO_BIN", result.failures[0][1])
        self.assertEqual(support._protection_gaps(), [])

    def test_replacement_left_by_a_set_up_that_fails_is_undone(self):
        def set_up(test):
            host.run = None
            raise RuntimeError("no further")

        result = self.result_of(lambda test: None, set_up)
        self.assertEqual((len(result.failures), len(result.errors)), (1, 1))
        self.assertIn("exitwarden.host.run", result.failures[0][1])
        self.assertEqual(support._protection_gaps(), [])

    def test_change_left_in_a_dict_of_a_module_fails_the_test_and_is_undone(self):
        builder = proxies._PROXY_BUILDERS["hysteria2"]
        result = self.result_of(lambda test: proxies._PROXY_BUILDERS.update(hysteria2=None))
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("contents of exitwarden.proxies._PROXY_BUILDERS", result.failures[0][1])
        self.assertIs(proxies._PROXY_BUILDERS["hysteria2"], builder)

    def test_logging_left_set_up_fails_the_test_and_is_undone(self):
        def body(test):
            test.patch(log, "_CONFIGURED", False)
            test.patch(log, "_log_file", None)
            log.setup_logging("ERROR", support.tmp_path(".log"))

        handlers = list(log.get_logger().handlers)
        result = self.result_of(body)
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("exitwarden logger", result.failures[0][1])
        self.assertEqual(log.get_logger().handlers, handlers)

    def test_changed_mode_of_the_shared_temporary_directory_fails_the_test_and_is_undone(self):
        result = self.result_of(lambda test: os.chmod(support.TMP, 0o700))
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("mode 700 on the shared temporary directory", result.failures[0][1])
        self.assertEqual(stat.S_IMODE(os.stat(support.TMP).st_mode), 0o1777)

    def test_fake_conf_directory_is_made_again_for_every_test(self):
        seen = []
        self.result_of(lambda test: shutil.rmtree(os.path.join(paths.IPV4_CONF_DIR, "eth0")))
        self.result_of(lambda test: seen.append(sorted(os.listdir(paths.IPV4_CONF_DIR))))
        self.assertEqual(seen, [list(support.INTERFACES)])

    def test_failed_check_is_reported_and_the_checks_after_it_run(self):
        reached = []

        def body(test):
            test.check("first", False, "why it failed")
            test.check("second", True)
            test.check("third", 0)
            reached.append(True)

        result = self.result_of(body)
        self.assertEqual(reached, [True])
        self.assertEqual((len(result.failures), result.errors), (2, []))
        self.assertIn("[first]", str(result.failures[0][0]))
        self.assertIn("why it failed", result.failures[0][1])
        self.assertIn("[third]", str(result.failures[1][0]))
