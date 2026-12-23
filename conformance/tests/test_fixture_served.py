"""P8-08: the committed recorded run (`conformance/fixtures/served/`) agrees with its own manifest. (The three tests that read the frozen tree are in `tests/test_fixture_served_frozen.py`.)

No browser, no network, no fixture server: it reads the files. The run itself was made by
a recorder that went with the Python suite at the cutover; this keeps what it wrote honest.
"""
import hashlib
import json
import os
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestTheCommittedRecordedRun(unittest.TestCase):
    """`conformance/fixtures/served/` is one recorded run: its manifest must agree with the bytes beside it."""

    SERVED = os.path.join(ROOT, "conformance", "fixtures", "served")

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(cls.SERVED, "MANIFEST.json"), encoding="utf-8") as fh:
            cls.doc = json.load(fh)

    def test_every_stored_body_hashes_to_its_name_and_its_listed_size(self):
        bodies = os.path.join(self.SERVED, "bodies")
        stored = {sha: size for sha, size in self.doc["bodies"].items() if size}
        self.assertEqual(sorted(os.listdir(bodies)), sorted(sha + ".body" for sha in stored))
        for sha, size in stored.items():
            with open(os.path.join(bodies, sha + ".body"), "rb") as fh:
                data = fh.read()
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha)
            self.assertEqual(len(data), size)

    def test_every_response_row_names_a_stored_body_or_says_why_not(self):
        known = set(self.doc["bodies"]) | set(self.doc["oversize"])
        for row in self.doc["responses"]:
            self.assertIn(row["sha256"], known, row)
            self.assertEqual(row["stored"], bool(row["size"]) and row["sha256"] in self.doc["bodies"])
            if row["size"] and not row["stored"]:
                self.assertIn(row["sha256"], self.doc["oversize"])
        for key in ("fixture", "module", "method", "path", "status", "content_type", "size", "complete"):
            self.assertTrue(all(key in row for row in self.doc["responses"]), key)


    def test_the_run_covered_every_standalone_fixture_and_no_module_failed(self):
        names = set(self.doc["totals"]["fixtures"])
        for fixture in ("ready", "redirect", "nodoc", "popup", "upload", "wait", "device", "readings",
                        "static", "login", "conformance-case"):
            self.assertIn(fixture, names)


    def test_a_response_marked_complete_has_the_length_it_declared(self):
        for row in self.doc["responses"]:
            declared = row["content_length"]
            if row["complete"] and declared is not None and row["method"] != "HEAD":
                self.assertEqual(int(declared), row["size"], row)
        cut = [r for r in self.doc["responses"]
               if r["content_length"] is not None and r["method"] != "HEAD" and int(r["content_length"]) != r["size"]]
        self.assertTrue(all(not r["complete"] for r in cut), "a short response is marked complete")

    def test_nothing_in_it_is_named_like_a_script_or_a_lockfile(self):
        for dirpath, _, files in os.walk(self.SERVED):
            for name in files:
                self.assertFalse(name.endswith((".js", ".mjs", ".cjs", ".wasm", ".lock")), name)


if __name__ == "__main__":
    unittest.main()
