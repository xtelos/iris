"""`bin/gate_tooling.py`: the driver of the gate's tooling suites, run on small trees of its own, and the floors pinned to the real suites.

What the gate does with its exit codes (the named FAILs) is `bin/tests/test_gate.py`; here the driver is judged alone.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from bin.tests.vendor_pin import REPO_ROOT

DRIVER = os.path.join(REPO_ROOT, "bin", "gate_tooling.py")
PASSING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n"
FAILING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.fail('red')\n"


def run_driver(tree, *extra, suite="bin", floor=1):
    p = subprocess.run([sys.executable, DRIVER, "--tree", tree, "--suite", suite, "--floor", str(floor)] + list(extra),
                       capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


class TestTheDriverNamesWhatWentWrong(unittest.TestCase):
    def tree(self, files):
        d = tempfile.mkdtemp(prefix="iris-tooling-")
        self.addCleanup(shutil.rmtree, d, True)
        for rel, body in files.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(body)
        return d

    def test_exit_codes_each_name_one_outcome(self):
        base = {"bin/tests/__init__.py": ""}
        cases = ((0, {"bin/tests/test_x.py": PASSING}, 1), (1, {"bin/tests/test_x.py": FAILING}, 1),
                 (1, {"bin/tests/test_x.py": "import nothing_by_this_name\n"}, 1), (3, {"bin/tests/test_x.py": "import unittest\n"}, 1),
                 (4, {"bin/tests/test_x.py": PASSING}, 2))
        for want, files, floor in cases:
            with self.subTest(want=want, floor=floor):
                rc, out = run_driver(self.tree(dict(base, **files)), floor=floor)
                self.assertEqual(rc, want, out)

    def test_no_git_variable_of_the_caller_reaches_a_test(self):
        probe = ("import os\nimport unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n"
                 "        self.assertEqual(sorted(k for k in os.environ if k.startswith('GIT_')), [])\n")
        tree = self.tree({"bin/tests/__init__.py": "", "bin/tests/test_x.py": probe})
        env = dict(os.environ, GIT_DIR="/nonexistent/.git", GIT_WORK_TREE="/nonexistent", GIT_INDEX_FILE="/nonexistent/index", GIT_AUTHOR_NAME="x")
        p = subprocess.run([sys.executable, DRIVER, "--tree", tree, "--suite", "bin", "--floor", "1"], env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_a_missing_suite_is_a_refusal(self):
        rc, out = run_driver(self.tree({"README": "x"}))
        self.assertEqual(rc, 2, out)
        self.assertIn("REFUSED tooling-no-suite", out)

    def test_the_replay_module_is_left_out_and_an_exclusion_that_matches_nothing_is_refused(self):
        files = {"conformance/__init__.py": "", "conformance/tests/__init__.py": "", "conformance/tests/test_x.py": PASSING}
        rc, out = run_driver(self.tree(files), suite="conformance")
        self.assertEqual(rc, 2, out)
        self.assertIn("REFUSED tooling-exclusion-matched-nothing", out)
        files["conformance/tests/test_conformance_replay.py"] = FAILING
        rc, out = run_driver(self.tree(files), suite="conformance")
        self.assertEqual(rc, 0, out)
        self.assertIn("ran=1 of=1", out)

    def test_a_skip_is_not_a_run_and_the_fast_tier_drops_only_the_named_slow_module(self):
        skipping = PASSING + "\n    def test_b(self):\n        self.skipTest('x')\n"
        files = {"bin/tests/__init__.py": "", "bin/tests/test_x.py": skipping, "bin/tests/test_gate.py": FAILING}
        rc, out = run_driver(self.tree(files), "--tier", "fast", floor=2)
        self.assertEqual(rc, 4, out)
        self.assertIn("ran=1 of=2 skipped=1", out)
        rc, out = run_driver(self.tree(files), "--tier", "fast", floor=1)
        self.assertEqual(rc, 0, out)
        rc, _out = run_driver(self.tree(files), floor=1)
        self.assertEqual(rc, 1, "the full tier runs the slow module too")

    def test_the_counts_file_carries_the_figures_the_gate_reads(self):
        d = self.tree({"bin/tests/__init__.py": "", "bin/tests/test_x.py": PASSING})
        counts = os.path.join(d, "counts")
        rc, out = run_driver(d, "--counts", counts)
        self.assertEqual(rc, 0, out)
        with open(counts) as fh:
            text = fh.read()
        for key in ("suite=bin", "ran=1", "skipped=0", "floor=1", "ok=1"):
            self.assertRegex(text, r"(?m)^%s$" % re.escape(key))


class TestTheFloorsAreTheRealSuitesCounts(unittest.TestCase):
    """The four tooling floors in bin/gate are the measured counts, no margin: a test added or removed moves them in the PR that does it."""

    def listed(self, suite, tier):
        rc, out = run_driver(REPO_ROOT, "--tier", tier, "--list", suite=suite)
        self.assertEqual(rc, 0, out)
        return int(re.search(r"(?m)^kept=(\d+)$", out).group(1))

    def test_each_floor_is_what_its_suite_discovers(self):
        with open(os.path.join(REPO_ROOT, "bin", "gate")) as fh:
            gate = fh.read()

        def floor(name):
            return int(re.search(r"^%s=(\d+)$" % name, gate, re.M).group(1))

        self.assertEqual(floor("TOOLING_BIN_FLOOR"), self.listed("bin", "full"))
        self.assertEqual(floor("TOOLING_CONF_FLOOR"), self.listed("conformance", "full"))
        self.assertEqual(floor("FAST_TOOLING_BIN_FLOOR"), self.listed("bin", "fast"))
        self.assertEqual(floor("FAST_TOOLING_CONF_FLOOR"), self.listed("conformance", "fast"))


if __name__ == "__main__":
    unittest.main()
