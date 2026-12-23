"""`bin/gate_nextest.py`: the two judgements the gate makes of what cargo-nextest wrote.

`partition` proves the group profiles cover `cargo nextest list` exactly once, and `judge` proves the tests that RAN are the tests
that were listed. Both are fed hand-built list JSON and JUnit XML here, in the shapes nextest 0.9.154 writes (checked against a real
run), so every refusal is seen red without a build. The gate-level controls (a wrapper that doctors the JUnit file, a group filter
that drops a test) are in `bin/tests/test_gate.py`.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from bin.tests.vendor_pin import REPO_ROOT

SCRIPT = os.path.join(REPO_ROOT, "bin", "gate_nextest.py")


def listing(*suites, ignored=(), matching=None):
    """A `cargo nextest list --message-format json` document: `suites` is `(binary_id, [test names])`; `ignored` names tests that are
    `#[ignore]`; `matching` (a set of `(binary_id, name)`) says which tests the profile's filter matches (default: all)."""
    out = {"rust-suites": {}}
    for binary_id, names in suites:
        cases = {}
        for n in names:
            hit = matching is None or (binary_id, n) in matching
            cases[n] = {"kind": "test", "ignored": (binary_id, n) in ignored, "filter-match": {"status": "matches" if hit else "mismatch"}}
        out["rust-suites"][binary_id] = {"binary-id": binary_id, "testcases": cases}
    return out


def junit(*cases, extra=None):
    """A JUnit file: `cases` is `(binary_id, name)`; `extra` maps a `(binary_id, name)` to the child element to put under it."""
    extra = extra or {}
    by = {}
    for b, n in cases:
        by.setdefault(b, []).append(n)
    parts = ['<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="nextest-run" tests="%d">\n' % len(cases)]
    for b, names in by.items():
        parts.append('  <testsuite name="%s" tests="%d">\n' % (b, len(names)))
        for n in names:
            child = extra.get((b, n))
            parts.append('    <testcase name="%s" classname="%s">%s</testcase>\n' % (n, b, child or ""))
        parts.append("  </testsuite>\n")
    parts.append("</testsuites>\n")
    return "".join(parts)


SUITES = (("a", ["t1", "t2"]), ("b", ["t3"]), ("c", ["t4", "t5"]))
ALL = {(b, n) for b, ns in SUITES for n in ns}


class _Tool(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="iris-nextest-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(text if isinstance(text, str) else json.dumps(text))
        return path

    def run_tool(self, *args):
        p = subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr


class TestPartition(_Tool):
    def lists(self, free, browser, quiet, smoke=None, suites=SUITES, ignored=()):
        smoke = browser if smoke is None else smoke
        return [self.write(n, listing(*suites, ignored=ignored, matching=m)) for n, m in
                (("default.json", None), ("free.json", free), ("browser.json", browser), ("quiet.json", quiet), ("smoke.json", smoke))]

    def test_a_clean_partition_counts_what_it_covers(self):
        files = self.lists({("a", "t1"), ("a", "t2")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, smoke={("b", "t3")})
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 0, out)
        self.assertEqual(dict(line.split("=") for line in out.split()), {"listed": "5", "ignored": "0", "free": "2", "browser": "2", "quiet": "1", "smoke": "1"})

    def test_ignored_tests_are_listed_apart_and_need_no_group(self):
        files = self.lists({("a", "t1")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, ignored={("a", "t2")}, smoke={("b", "t3")})
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 0, out)
        self.assertIn("ignored=1", out)
        self.assertIn("listed=4", out)

    def test_a_test_in_no_group_is_refused_by_name(self):
        files = self.lists({("a", "t1")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, smoke={("b", "t3")})
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("in no group: a t2", out)

    def test_a_test_in_two_groups_is_refused_by_name(self):
        files = self.lists({("a", "t1"), ("a", "t2"), ("b", "t3")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, smoke={("b", "t3")})
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("in two groups (free and browser): b t3", out)

    def test_a_smoke_test_outside_the_browser_group_is_refused(self):
        files = self.lists({("a", "t1"), ("a", "t2")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, smoke={("a", "t1")})
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("in smoke but not in browser: a t1", out)

    def test_a_group_that_runs_a_test_the_unfiltered_list_does_not_know_is_refused(self):
        free = listing(*SUITES, matching={("a", "t1"), ("a", "t2")})
        free["rust-suites"]["z"] = {"binary-id": "z", "testcases": {"ghost": {"kind": "test", "ignored": False, "filter-match": {"status": "matches"}}}}
        files = self.lists({("a", "t1")}, {("b", "t3"), ("c", "t4")}, {("c", "t5")}, smoke={("b", "t3")})
        files[1] = self.write("free2.json", free)
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("the unfiltered list does not (free): z ghost", out)

    def test_an_empty_group_is_refused(self):
        files = self.lists({("a", "t1"), ("a", "t2"), ("b", "t3"), ("c", "t4"), ("c", "t5")}, set(), set(), smoke=set())
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("the browser group is empty", out)
        self.assertIn("the quiet group is empty", out)

    def test_a_list_that_names_nothing_is_refused(self):
        files = self.lists(set(), set(), set(), suites=())
        rc, out = self.run_tool("partition", *files)
        self.assertEqual(rc, 1, out)
        self.assertIn("names no test at all", out)


class TestJudge(_Tool):
    def test_the_tests_that_ran_are_the_tests_listed(self):
        lst = self.write("l.json", listing(*SUITES))
        xml = self.write("j.xml", junit(*sorted(ALL)))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.strip(), "ran=5")

    def test_only_what_the_filter_matches_is_expected(self):
        lst = self.write("l.json", listing(*SUITES, matching={("a", "t1")}))
        xml = self.write("j.xml", junit(("a", "t1")))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.strip(), "ran=1")

    def test_a_listed_test_that_did_not_run_is_refused_by_name(self):
        lst = self.write("l.json", listing(*SUITES))
        xml = self.write("j.xml", junit(*sorted(ALL - {("c", "t5")})))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 1, out)
        self.assertIn("listed and did not run: c t5", out)

    def test_a_test_that_ran_and_was_not_listed_is_refused_by_name(self):
        lst = self.write("l.json", listing(*SUITES, matching={("a", "t1")}))
        xml = self.write("j.xml", junit(("a", "t1"), ("a", "t2")))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 1, out)
        self.assertIn("ran and was not listed for this group: a t2", out)

    def test_a_count_that_is_right_over_the_wrong_tests_is_refused(self):
        # Five ran and five were listed, but one is another test: a count alone would pass this.
        lst = self.write("l.json", listing(*SUITES))
        xml = self.write("j.xml", junit(*sorted((ALL - {("c", "t5")}) | {("c", "other")})))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 1, out)
        self.assertIn("listed and did not run: c t5", out)
        self.assertIn("ran and was not listed", out)

    def test_a_test_counted_twice_is_refused(self):
        lst = self.write("l.json", listing(*SUITES))
        xml = self.write("j.xml", junit(*(sorted(ALL) + [("a", "t1")])))
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 1, out)
        self.assertIn("appear more than once", out)

    def test_a_failed_errored_or_skipped_test_is_refused(self):
        lst = self.write("l.json", listing(*SUITES))
        for child, word in (("<failure message='x'/>", "failure"), ("<error message='x'/>", "error"), ("<skipped/>", "skipped")):
            with self.subTest(child=child):
                xml = self.write("j.xml", junit(*sorted(ALL), extra={("a", "t1"): child}))
                rc, out = self.run_tool("judge", lst, xml)
                self.assertEqual(rc, 1, out)
                self.assertIn("a t1: %s" % word, out)

    def test_a_retried_test_is_refused_even_when_it_passed_in_the_end(self):
        # SPEC standing rule 6: never retried into a pass.
        lst = self.write("l.json", listing(*SUITES))
        for child in ("<flakyFailure message='x'/>", "<flakyError message='x'/>", "<rerunFailure message='x'/>"):
            with self.subTest(child=child):
                xml = self.write("j.xml", junit(*sorted(ALL), extra={("b", "t3"): child}))
                rc, out = self.run_tool("judge", lst, xml)
                self.assertEqual(rc, 1, out)
                self.assertIn("retried", out)

    def test_a_list_that_runs_nothing_is_refused(self):
        lst = self.write("l.json", listing(*SUITES, matching=set()))
        xml = self.write("j.xml", junit())
        rc, out = self.run_tool("judge", lst, xml)
        self.assertEqual(rc, 1, out)
        self.assertIn("names no test to run", out)

    def test_an_unreadable_file_is_refused_not_passed(self):
        lst = self.write("l.json", listing(*SUITES))
        for bad in ("", "<testsuites", "not xml"):
            with self.subTest(xml=bad):
                rc, out = self.run_tool("judge", lst, self.write("j.xml", bad))
                self.assertEqual(rc, 1, out)
        rc, out = self.run_tool("judge", lst, os.path.join(self.dir, "missing.xml"))
        self.assertEqual(rc, 1, out)

    def test_a_usage_error_is_two_and_prints_no_count(self):
        rc, out = self.run_tool("judge")
        self.assertEqual(rc, 2, out)
        rc, out = self.run_tool("partition", "only-one")
        self.assertEqual(rc, 2, out)
        self.assertNotRegex(out, r"(?m)^ran=")


if __name__ == "__main__":
    unittest.main()
