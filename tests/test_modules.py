"""The modules of the package: each one can be imported first, on its own. Modules that need each
other import one of the two inside the function that uses it, so the order in which they are
first imported does not matter."""

import os
import subprocess
import sys

from tests import support


class ImportTest(support.TestCase):

    def test_every_module_imports_on_its_own(self):
        """Each module is imported first in a fresh interpreter, with the state and log
        directories in the scratch directory. Importing runs no command and touches no file."""
        package = os.path.join(support.REPO, "exitwarden")
        names = sorted(name[:-3] for name in os.listdir(package) if name.endswith(".py"))
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "EXITWARDEN_DIR": os.path.join(support.ROOT, "state"),
                       "EXITWARDEN_LOG_DIR": os.path.join(support.ROOT, "log")}
        for name in names:
            code = "import sys; sys.path.insert(0, %r); import exitwarden.%s" % (support.REPO, name)
            done = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True,
                                  env=environment, cwd=support.TMP, timeout=60)
            self.check("exitwarden.%s imports on its own" % name, done.returncode == 0, done.stderr[-800:])
