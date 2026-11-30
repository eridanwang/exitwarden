"""Release metadata: the version, the license, and what the installer copies."""

import os
import re

from tests import support
import exitwarden


def text_of(name):
    """The text of a file at the top of the repository."""
    with open(os.path.join(support.REPO, name), encoding="utf-8") as f:
        return f.read()


class ReleaseTest(support.TestCase):

    def test_version(self):
        """The changelog in the README lists the releases newest first, each under its version."""
        newest = re.search(r"^### (\d+(?:\.\d+)+)$", text_of("README.md"), re.M)
        self.check("the version matches the newest changelog entry",
                   bool(newest) and newest.group(1) == exitwarden.__version__,
                   f"{exitwarden.__version__} vs {newest.group(1) if newest else None}")

    def test_license(self):
        license_text = text_of("LICENSE")
        self.check("the license is MIT and names both copyright holders",
                   license_text.startswith("MIT License\n") and "1439616687" in license_text
                   and "eridanwang" in license_text)
        self.check("the installer copies the license next to the code",
                   bool(re.search(r"^\s*for item in .*\bLICENSE\b.*; do$", text_of("install.sh"), re.M)))
