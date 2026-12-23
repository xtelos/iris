"""The vendor pin shape tests itself on a throwaway tree, good and bad (P7-01).

The shape is `bin/tests/vendor_pin.py::VendorPin`; there is no vendored file yet, so this builds one.
A pin test that has never been seen to fail is unproven, so each way the three facts (file,
manifest, test literal) can disagree is run and must name the test that notices it.
"""
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest

from bin.tests.vendor_pin import VENDOR_REL, VendorPin

_BODY = b"// a vendored file\n"


def _make_tree(body=_BODY, manifest_sha=None, manifest_license="MIT"):
    root = tempfile.mkdtemp(prefix="iris-vendor-pin-")
    vdir = os.path.join(root, *VENDOR_REL.split("/"))
    os.makedirs(vdir)
    with open(os.path.join(vdir, "x.js"), "wb") as fh:
        fh.write(body)
    sha = manifest_sha or hashlib.sha256(body).hexdigest()
    with open(os.path.join(vdir, "MANIFEST.json"), "w") as fh:
        json.dump({"files": [{"path": "x.js", "sha256": sha, "license": manifest_license}]}, fh)
    return root


def _run(root, sha=hashlib.sha256(_BODY).hexdigest(), license="MIT"):
    """Run a VendorPin subclass over `root`; return (ok, names of the tests that failed)."""
    class Pinned(VendorPin, unittest.TestCase):
        ROOT = root
        PATH = "x.js"
        SHA256 = sha
        LICENSE = license
    result = unittest.TextTestRunner(stream=io.StringIO()).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Pinned))
    failed = sorted(t.id().rsplit(".", 1)[-1] for t, _ in result.failures + result.errors)
    return result.wasSuccessful(), failed


class TestTheVendorPinShape(unittest.TestCase):
    def setUp(self):
        self.root = _make_tree()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_a_vendored_file_that_matches_all_three_passes(self):
        self.assertEqual(_run(self.root), (True, []))

    def test_an_edited_file_fails_the_on_disk_pin_and_the_gate_check(self):
        with open(os.path.join(self.root, *VENDOR_REL.split("/"), "x.js"), "ab") as fh:
            fh.write(b"// tampered\n")
        ok, failed = _run(self.root)
        self.assertFalse(ok)
        self.assertIn("test_the_file_on_disk_is_the_pinned_one", failed)
        self.assertIn("test_the_gates_own_vendor_check_passes_on_this_tree", failed)

    def test_a_manifest_edited_to_match_a_tampered_file_still_fails_the_test_literal(self):
        # The case the literal exists for: file and manifest changed together pass the gate.
        root = _make_tree(body=_BODY + b"// tampered\n")
        self.addCleanup(shutil.rmtree, root, True)
        ok, failed = _run(root)
        self.assertFalse(ok)
        self.assertIn("test_the_file_on_disk_is_the_pinned_one", failed)
        self.assertIn("test_the_manifest_pins_the_same_hash", failed)
        self.assertNotIn("test_the_gates_own_vendor_check_passes_on_this_tree", failed)

    def test_a_manifest_that_disagrees_with_the_literal_fails(self):
        root = _make_tree(manifest_sha="0" * 64)
        self.addCleanup(shutil.rmtree, root, True)
        ok, failed = _run(root)
        self.assertFalse(ok)
        self.assertIn("test_the_manifest_pins_the_same_hash", failed)

    def test_a_wrong_licence_fails(self):
        ok, failed = _run(self.root, license="GPL-3.0-only")
        self.assertFalse(ok)
        self.assertEqual(failed, ["test_the_manifest_declares_the_licence"])

    def test_an_unfilled_pin_fails_rather_than_passing_vacuously(self):
        ok, failed = _run(self.root, sha=None)
        self.assertFalse(ok)
        self.assertIn("test_the_pin_is_filled_in", failed)


if __name__ == "__main__":
    unittest.main()
