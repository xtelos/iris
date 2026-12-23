"""The pin test every vendoring row reuses (P7-01, phase 7 runner rule 8).

A vendored file ships with its guard in the SAME PR: its manifest entry, a SHA-256 pin test and
its licence. This is the test. Since the cutover the pinned directory is the Rust tree's
`rust/crates/iris-js/assets/` (the one `bin/vendor-check` judges). A change that
vendors `gifenc/gifenc.js` there adds, to its own test module (this file is not collected: discovery only imports
`test*.py`):

    from bin.tests.vendor_pin import VendorPin

    class TestGifencIsPinned(VendorPin, unittest.TestCase):
        PATH = "gifenc/gifenc.js"     # relative to VENDOR_REL
        SHA256 = "<64 lowercase hex, written out here as a LITERAL>"
        LICENSE = "MIT"

Why the hash is a literal in the test AND a value in the manifest: the gate checks the manifest
against the file, so a PR that edits both together passes the gate and changes the vendored code
unseen. The literal in a test file is a second, separate edit a reviewer sees in the diff, and the
test fails whenever the three (file, manifest, literal) disagree. Updating a vendored file is
therefore always three visible changes, never one quiet one.

`ROOT` is overridable so the shape tests itself against a throwaway tree (`test_vendor_pin.py`).
"""
import hashlib
import json
import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: The pinned directory, relative to a tree's root (the same one `bin/vendor-check` judges).
VENDOR_REL = "rust/crates/iris-js/assets"


class VendorPin:
    ROOT = REPO_ROOT
    PATH = None
    SHA256 = None
    LICENSE = None

    def _vendor_dir(self):
        return os.path.join(self.ROOT, *VENDOR_REL.split("/"))

    def _manifest_entry(self):
        with open(os.path.join(self._vendor_dir(), "MANIFEST.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        entries = [e for e in manifest["files"] if e.get("path") == self.PATH]
        self.assertEqual(len(entries), 1, "%s must be listed exactly once in MANIFEST.json"
                         % self.PATH)
        return entries[0]

    def test_the_pin_is_filled_in(self):
        self.assertTrue(self.PATH and self.SHA256 and self.LICENSE,
                        "PATH, SHA256 and LICENSE must all be set as literals")
        self.assertRegex(self.SHA256, r"\A[0-9a-f]{64}\Z")

    def test_the_file_on_disk_is_the_pinned_one(self):
        with open(os.path.join(self._vendor_dir(), self.PATH), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), self.SHA256,
                             "%s changed. If that was on purpose, update the manifest, this "
                             "literal and the licence note together." % self.PATH)

    def test_the_manifest_pins_the_same_hash(self):
        self.assertEqual(self._manifest_entry()["sha256"], self.SHA256)

    def test_the_manifest_declares_the_licence(self):
        self.assertEqual(self._manifest_entry()["license"], self.LICENSE)

    def test_the_gates_own_vendor_check_passes_on_this_tree(self):
        check = os.path.join(REPO_ROOT, "bin", "vendor-check")
        p = subprocess.run([sys.executable, check, self.ROOT], capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
