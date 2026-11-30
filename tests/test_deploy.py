"""Uninstalling and updating: the command line of the uninstall process, and an update that has
nothing to download or pull."""

from tests import support
from exitwarden import deploy


class UninstallTest(support.TestCase):

    def test_command_line_of_the_uninstall_process(self):
        """The process that the panel starts runs the uninstall of the command line."""
        argv = deploy._uninstall_argv(False)
        self.check("uninstall argv has module entry", argv[1:4] == ["-m", "exitwarden", "uninstall"])
        self.check("uninstall argv no purge by default", "--purge" not in argv)
        self.check("uninstall argv purge appends flag", deploy._uninstall_argv(True)[-1] == "--purge")


class UpdateTest(support.TestCase):

    def test_update_without_mihomo_and_without_a_git_checkout(self):
        """The code is updated only where the installation directory is a git checkout."""
        ok, message = deploy.update(mihomo=False, code=False)
        self.check("update no-op ok", ok and "Update complete" in message, message)
        ok, message = deploy.update(mihomo=False, code=True)
        self.check("update detects non-git dir", ok and "git" in message)
