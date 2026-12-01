"""The command line: `exitwarden import-pihy2`, with the import and the apply replaced by canned
results; `exitwarden apply`, which does not hold the state lock; and `exitwarden install`, which
deploys a backup without questions."""

import contextlib
import io
import os
import threading
from unittest import mock

try:
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

from tests import support
from exitwarden import __main__ as cli
from exitwarden import apply, backup, paths, store, wizard


class ImportPihy2Test(support.TestCase):

    def run_import(self, argv, imported=(True, "imported"), applied=(True, "applied")):
        """Run `exitwarden import-pihy2` with the arguments `argv`. Returns (exit code, what was
        printed, the replaced calls in order)."""
        calls = []
        out, code = io.StringIO(), 0
        with mock.patch.object(backup, "import_pihy2",
                               lambda source=None, path=None: calls.append(("import", source)) or imported), \
                mock.patch.object(apply, "apply_config", lambda st, **kw: calls.append(("apply",)) or applied), \
                contextlib.redirect_stdout(out):
            try:
                args = cli.build_parser().parse_args(["import-pihy2"] + argv)
                args.func(args)
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue(), calls

    def test_import_while_pihy2_is_installed(self):
        """The imported state is not applied while a unit of pi-hy2 is installed.

        Both tools manage the one mihomo service of a host."""
        open(paths.PIHY2_UNITS[1], "w").close()
        code, out, calls = self.run_import(["old.json", "--apply"])
        self.check("with pi-hy2 installed the import is stored but not applied",
                   code == 1 and calls == [("import", "old.json")] and "pi-hy2 is installed" in out
                   and "not applied" in out, f"{code} {calls} {out}")

    def test_import_and_apply(self):
        code, out, calls = self.run_import(["--apply"])
        self.check("import --apply applies the imported state",
                   code == 0 and calls == [("import", None), ("apply",)] and "applied" in out,
                   f"{code} {calls} {out}")

    def test_import_alone(self):
        code, out, calls = self.run_import([])
        self.check("import alone stores the state and says how to deploy it",
                   code == 0 and calls == [("import", None)] and "exitwarden install" in out,
                   f"{code} {calls} {out}")

    def test_import_that_is_refused(self):
        code, out, calls = self.run_import(["--apply"], imported=(False, "cannot read it"))
        self.check("a refused import exits non-zero and applies nothing",
                   code == 1 and calls == [("import", None)] and "cannot read it" in out,
                   f"{code} {calls} {out}")

    def test_apply_that_fails(self):
        code, out, calls = self.run_import(["--apply"], applied=(False, "mihomo said no"))
        self.check("import --apply exits non-zero when applying fails", code == 1 and "mihomo said no" in out, out)


class ApplyCommandTest(support.TestCase):

    def test_apply_does_not_hold_the_state_lock(self):
        """While the panel holds the state lock to save, `exitwarden apply` runs."""
        if fcntl is None:
            self.skipTest("no fcntl on this system")
        os.makedirs(os.path.dirname(store.LOCK_FILE), exist_ok=True)
        held = open(store.LOCK_FILE, "w")
        self.addCleanup(held.close)
        fcntl.flock(held.fileno(), fcntl.LOCK_EX)
        self.patch(apply, "apply_config", lambda st, restart=True, log=print: (True, "applied"))
        done = []

        def run():
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    args = cli.build_parser().parse_args(["apply"])
                    args.func(args)
                except SystemExit as e:
                    done.append(e.code)

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(5)
        self.check("exitwarden apply finishes while the state lock is held elsewhere", done == [0], str(done))


class InstallCommandTest(support.TestCase):

    def test_from_backup(self):
        calls = []
        self.patch(wizard, "install_from_backup", lambda path, yes=False: calls.append(("backup", path, yes)))
        self.patch(wizard, "run_wizard", lambda: calls.append(("wizard",)))
        for argv in (["install", "--from-backup", "b.json", "--yes"], ["wizard", "--from-backup", "b.json"],
                     ["install"]):
            args = cli.build_parser().parse_args(argv)
            args.func(args)
        self.check("install --from-backup deploys the backup, with --yes without asking; install alone is the wizard",
                   calls == [("backup", "b.json", True), ("backup", "b.json", False), ("wizard",)], str(calls))
