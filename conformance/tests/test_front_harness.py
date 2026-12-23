"""P8-20: what the conformance harness learned so that it can run the Rust FRONT binary and read who answered.

The front stamps `rust` or `python` for each invocation. Since the cutover no run reaches the Python: a replay goes through the shipped table (`--front`) or a row's table of NATIVE
rows (`--route-table`, under a conformance build, `--expect-native`), a table under which the build says any argv would be handed over is refused before the case runs
(`TestARouteTableThatHandsAnythingToPythonIsRefused`), and a run stamped `python` is refused after it. These tests hold the harness's half with a stub binary, each with the
control that makes it bite: a stamp of the wrong word, none, or two. The front itself, run for real, is `rust/crates/iris/tests/` (the Rust leg of the gate); the whole suite
through it is the PR's quoted summary.
"""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from conformance.harness import execute
from conformance.harness import schema
from conformance.harness import suite
from conformance.tests.test_conformance_harness import Stub, answer, case, rs

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FrontBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="front-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.goldens = os.path.join(self.tmp, "goldens")
        self.addCleanup(execute.set_front, False, None)

    def replay(self, replay_stub, expect_python=False, native=None, c=None):
        c = c or case()
        stub = Stub(self.tmp, stdout=answer(), stamp="python")
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        stub.set(**dict({"stdout": answer()}, **replay_stub))
        return rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, native=native, check_census=False,
                  env_info={}, expect_python=expect_python)

    def echo(self, front, route_table=None, c=None, **stub):
        execute.set_front(front, route_table)
        stub = Stub(self.tmp, echo_env=True, **stub)
        return stub, execute.run_case(c or case(), stub.path)

    @staticmethod
    def codes(summary):
        return [f["code"] for r in summary["reports"] for f in r["reasons"]] + [f["code"] for f in summary["suite_failures"]]


class TestTheTransparencyCheck(FrontBase):
    def test_one_python_stamp_is_what_a_handed_over_case_reads(self):
        s = self.replay({"stamp": "python"}, expect_python=True)
        self.assertTrue(s["ok"], suite.render(s))
        self.assertEqual(s["stamps"], {"rust": 0, "python": 1, "none": 0, "other": 0})

    def test_no_stamp_fails_because_nothing_proves_the_front_handed_it_over(self):
        s = self.replay({}, expect_python=True)
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["stamp-missing"])
        self.assertEqual(s["counts"], {"failed": 1})        # equal output, still not a pass

    def test_a_rust_stamp_fails_because_the_router_was_to_hand_over_everything(self):
        s = self.replay({"stamp": "rust"}, expect_python=True)
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["stamp-rust"])

    def test_a_garbage_stamp_and_a_wrong_count_fail(self):
        self.assertEqual(self.codes(self.replay({"stamp": "pythons"}, expect_python=True)), ["stamp-garbage"])
        self.assertEqual(self.codes(self.replay({"stamp": "python", "stamp_lines": 2}, expect_python=True)), ["stamp-count"])

    def test_it_is_off_unless_asked_for(self):
        for stub in ({}, {"stamp": "rust"}, {"stamp": "python"}):
            s = self.replay(stub, expect_python=False)
            self.assertTrue(s["ok"], suite.render(s))

    def test_a_case_expected_native_is_still_judged_native_when_python_is_expected_for_the_rest(self):
        native = suite.native_predicate("P8-22")
        self.assertEqual(self.codes(self.replay({"stamp": "python"}, expect_python=True, native=native)), ["stamp-python"])
        s = self.replay({"stamp": "rust"}, expect_python=True, native=native)
        self.assertTrue(s["ok"], suite.render(s))

    def test_an_mcp_case_through_the_front_is_one_handed_over_invocation(self):
        # the transparency run of an all-Python table (`--route-table '*=python' --expect-python`): since the D-16 switch (P8-46) the SHIPPED table
        # answers `mcp` itself (stamped `rust`, once per tool call), so only a table that hands the server back to the Python still has this shape
        self.assertEqual(suite.stamp_failures(["python"], 5, False, True), [])
        self.assertEqual(suite.stamp_failures(["python", "python"], 5, False, True)[0]["code"], "stamp-count")
        self.assertEqual(suite.stamp_failures(["python", "rust"], 1, False, True)[0]["code"], "stamp-rust")


class TestTheFrontMode(FrontBase):
    def test_without_it_the_binary_gets_neither_front_variable(self):
        _, r = self.echo(False)
        env = r["observed"]["stdout"]["env"]
        self.assertNotIn("IRIS_FRONT_PYTHON", env)
        self.assertNotIn("IRIS_ROUTE_TABLE", env)

    def test_front_names_no_python_and_no_table(self):
        # the cutover: a front run names no Python (the conformance build finds no checkout, or the one beside the binary), whether or not the frozen tree is here
        for here in (True, False):
            with self.subTest(frozen_present=here), mock.patch.object(execute, "frozen_present", lambda here=here: here):
                _, r = self.echo(True)
                env = r["observed"]["stdout"]["env"]
                self.assertNotIn("IRIS_FRONT_PYTHON", env)
                self.assertNotIn("IRIS_ROUTE_TABLE", env)

    def test_a_route_table_implies_front_and_is_handed_over_whole(self):
        # a table of native rows is the harness's to give: the binary gets it whole, and no Python is named for it (a table that hands over is refused below)
        for here in (True, False):
            with self.subTest(frozen_present=here), mock.patch.object(execute, "frozen_present", lambda here=here: here):
                _, r = self.echo(False, "shoot=shoot:--json+--out,(root)=usage", conformance_probe=True)
                self.assertIsNone(r["failure"], r)
                env = r["observed"]["stdout"]["env"]
                self.assertEqual(env["IRIS_ROUTE_TABLE"], "shoot=shoot:--json+--out,(root)=usage")
                self.assertNotIn("IRIS_FRONT_PYTHON", env)
                self.assertNotIn("IRIS_CONFORMANCE_RESOLVE", env, "the dry run's variable is the harness's own question and never reaches the run")

    def test_the_caller_s_own_route_table_never_reaches_a_run(self):
        os.environ["IRIS_ROUTE_TABLE"] = "*=usage"
        self.addCleanup(os.environ.pop, "IRIS_ROUTE_TABLE", None)
        _, r = self.echo(False)
        self.assertNotIn("IRIS_ROUTE_TABLE", r["observed"]["stdout"]["env"])

    def test_a_case_cannot_name_either_variable(self):
        for name in ("IRIS_ROUTE_TABLE", "IRIS_FRONT_PYTHON"):
            with self.subTest(name=name):
                with self.assertRaises(schema.CaseRefused):
                    case(env={name: "x"})


class TestARouteTableThatHandsAnythingToPythonIsRefused(FrontBase):
    """LOW-A: the harness no longer runs, copies or needs the frozen Python, so a `--route-table` is accepted only when the BUILD says it answers the argv itself.
    The build is asked (`IRIS_CONFORMANCE_RESOLVE`, a conformance build only, which says who would answer and runs nothing), so the harness holds no copy of the router: not
    the `python` handler alone (`usage` and `mcp` entries and a flag outside an entry's list hand a clean parse over too), and not whether the Python is on the box."""

    def refused(self, table, **stub):
        _, r = self.echo(False, table, conformance_probe=True, **stub)
        return r

    def test_a_table_the_build_says_hands_over_is_refused_by_name_and_nothing_runs(self):
        # the three ways the router reaches the Python (`Why`): a `python` entry, a usage-only or `mcp` entry on a clean parse, a flag outside an entry's list
        for table, said in (("*=python", "python: TableSaysPython"), ("*=usage", "python: NothingNativeToRun"), ("mcp=mcp,*=usage", "python: NothingNativeToRun"),
                            ("shoot=shoot:--json", "python: FlagOutsideNativeSet(\"--dpr\")")):
            for here in (True, False):
                with self.subTest(table=table, frozen_present=here), mock.patch.object(execute, "frozen_present", lambda here=here: here):
                    r = self.refused(table, resolves=said)
                    self.assertEqual(r["failure"]["code"], "route-table-hands-to-python", r)
                    self.assertIsNone(r["observed"], "the case was refused before it ran")
                    self.assertIn(table, r["failure"]["detail"])
                    self.assertIn(said, r["failure"]["detail"])

    def test_the_harness_reads_the_builds_word_and_not_the_spelling_of_the_table(self):
        # the control that it asks and does not guess: a table spelt `python` that the build says it answers itself runs, and `usage` that the build hands over does not
        self.assertIsNone(self.refused("*=python", resolves="native")["failure"])
        self.assertEqual(self.refused("*=usage", resolves="python: NothingNativeToRun")["failure"]["code"], "route-table-hands-to-python")

    def test_a_word_it_cannot_read_is_a_named_refusal_and_never_a_run(self):
        for word in ("", "garbage", "native but"):
            with self.subTest(word=word):
                r = self.refused("shoot=shoot:--json", resolves=word)
                self.assertEqual(r["failure"]["code"], "route-resolution-unreadable", r)
                self.assertIsNone(r["observed"])

    def test_a_build_with_no_resolve_door_is_not_run_at_all(self):
        # an older conformance build ignores the variable and would RUN the case as its own dry run: the probe finds it first
        r = self.refused("shoot=shoot:--json", no_resolve_door=True)
        self.assertEqual(r["failure"]["code"], "not-a-conformance-build", r)
        self.assertIsNone(r["observed"])

    def test_a_release_build_is_refused_for_any_table_since_it_would_ignore_it(self):
        _, r = self.echo(False, "shoot=shoot:--json")
        self.assertEqual(r["failure"]["code"], "not-a-conformance-build", r)

    def test_a_front_run_with_no_table_asks_nothing_and_needs_no_conformance_build(self):
        _, r = self.echo(True)
        self.assertIsNone(r["failure"], r)

    def test_a_run_the_binary_stamped_python_is_refused_whatever_the_table_said(self):
        # the other half, from the binary's own stamp (C-17): a hand-over the dry run could not foresee (an MCP tool call, a table with no name for it)
        _, r = self.echo(False, "shoot=shoot:--json", conformance_probe=True, stamp="python")
        self.assertEqual(r["failure"]["code"], "route-table-hands-to-python", r)
        _, r = self.echo(True, stamp="python")
        self.assertEqual(r["failure"]["code"], "route-table-hands-to-python", r)
        _, r = self.echo(True, stamp="rust")
        self.assertIsNone(r["failure"], r)

    def test_the_old_name_and_the_old_predicate_are_gone(self):
        self.assertFalse(hasattr(execute, "table_hands_to_python"))


class TestAnInstallSeamThroughTheFront(FrontBase):
    """A seam case through the Rust front copies NO Python tree and runs none. What it needs is handed to the conformance build: the seam of an `edit` as a
    variable (`execute.rust_seam_env`), and for a removed or replaced pinned asset a SYNTHETIC checkout (`execute.rust_checkout`: the planted pages from the recorded
    bodies of `conformance/fixtures/served/`, the ledger, the replaced text) named by `IRIS_FRONT_PYTHON`."""

    PLANTED = "iris/planted/occluded.must-fail.html"

    STUB = (
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "if os.environ.get('IRIS_ROUTE_TABLE') == 'sessions=fail':\n"      # the harness's probe for a conformance build
        "    sys.stderr.write('iris: a native entry forced to fail (conformance build)\\n')\n"
        "    sys.exit(70)\n"
        "py = os.environ.get('IRIS_FRONT_PYTHON', '')\n"
        "install = os.path.dirname(os.path.dirname(py)) if py else ''\n"
        "planted = os.path.join(install, 'iris', 'planted')\n"
        "print(json.dumps({'python': py, 'python_exists': bool(py) and os.path.exists(py),\n"
        "  'cli_py': bool(install) and os.path.isfile(os.path.join(install, 'iris', 'cli.py')),\n"
        "  'removed': bool(install) and os.path.exists(os.path.join(install, %r)),\n"
        "  'planted': sorted(os.listdir(planted)) if os.path.isdir(planted) else None,\n"
        "  'ledger': open(os.path.join(install, 'iris', 'graduation.json')).read() if install and os.path.exists(os.path.join(install, 'iris', 'graduation.json')) else None,\n"
        "  'beside': bool(install) and os.path.isdir(os.path.join(install, 'front')),\n"
        "  'seam': {k: v for k, v in os.environ.items() if k.startswith('IRIS_CONFORMANCE_')}}))\n")

    def run_install(self, front, install=None):
        execute.set_front(front)
        stub = os.path.join(self.tmp, "iris-front-stub")
        with open(stub, "w") as fh:
            fh.write(self.STUB % self.PLANTED)
        os.chmod(stub, 0o755)
        return execute.run_case(case(install=install or {"remove": [self.PLANTED]}), stub)

    def test_the_frozen_python_alone_is_still_refused_when_it_is_not_laid_out_as_python(self):
        stub = Stub(self.tmp, echo_env=True)
        r = execute.run_case(case(install={"remove": [self.PLANTED]}), stub.path)
        self.assertEqual(r["failure"]["code"], "install-layout-unknown")

    def test_a_removed_asset_is_missing_from_a_synthetic_checkout_and_no_python_is_copied(self):
        r = self.run_install(True)
        self.assertIsNone(r["failure"], r["failure"])
        seen = r["observed"]["stdout"]
        self.assertNotEqual(seen["python"], os.path.join(REPO, "bin", "iris"), "an install seam must not run the real tree")
        self.assertFalse(seen["python_exists"], "the path names a checkout: nothing is run from it")
        self.assertFalse(seen["cli_py"], "no Python package is copied")
        self.assertFalse(seen["removed"], "the checkout must have the file removed")
        self.assertEqual(len(seen["planted"]), 10, "every other planted page is there")
        self.assertNotIn("occluded.must-fail.html", seen["planted"])
        self.assertEqual(seen["ledger"], execute.LEDGER_BYTES.decode())
        self.assertFalse(seen["beside"], "the front is not copied into the install tree")
        self.assertEqual(seen["seam"], {})

    def test_an_edit_seam_is_a_variable_and_makes_no_checkout(self):
        edit = {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "kind": "constant"}
        r = self.run_install(True, edit)
        self.assertIsNone(r["failure"], r["failure"])
        seen = r["observed"]["stdout"]
        self.assertEqual(seen["seam"], {"IRIS_CONFORMANCE_CONSTANT": "ffmpeg.USE_TIMEOUT=2.0"})
        self.assertEqual(seen["python"], "", "an edit names no checkout")

    def test_without_front_the_same_case_is_refused_not_run_against_the_real_tree(self):
        r = self.run_install(False)
        self.assertEqual(r["failure"]["code"], "install-layout-unknown")


class TestTheCommandLine(unittest.TestCase):
    """The harness's own `main`, in process (a subprocess of the harness would make these two boundary tests of the CLI: they test the
    tooling, which has no Rust twin)."""

    def main(self, *args):
        import contextlib
        import io
        from unittest import mock

        from conformance.harness import __main__ as harness_main
        out = io.StringIO()
        with mock.patch.dict(os.environ), contextlib.redirect_stdout(out):
            os.environ.pop("IRIS_BIN", None)
            rc = harness_main.main(list(args))
        return rc, out.getvalue()

    def test_a_golden_is_never_recorded_through_the_front_from_the_frozen_oracle(self):
        for flag, said in ((["--front"], "records nothing from the frozen oracle"), (["--route-table", "*=usage"], "are for replay"), (["--expect-python"], "are for replay")):
            with self.subTest(flag=flag):
                rc, out = self.main("record", "--id", "usage-no-verb", *flag)
                self.assertEqual(rc, 2, out)
                self.assertIn(said, out)


class TestTheRowsOwnCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = [c for c in schema.load_cases() if c["owner"] == "P8-20"]

    def test_every_case_is_a_cli_refusal_before_any_browser(self):
        self.assertEqual(len(self.cases), 31)
        for c in self.cases:
            with self.subTest(case=c["id"]):
                self.assertEqual(c["face"], "cli")
                self.assertEqual(c["needs"], [])
                g = suite.read_golden(c)
                self.assertEqual(g["observed"]["exit"], 2, "a case the front answers is a usage refusal: exit 2")
                # a golden the frozen Python recorded, or (the three `bt-early-*-refuses-allow-all-hosts` rows) one re-recorded from the Rust front and read by hand
                self.assertIn(g["recorded_with"]["impl"], ("bin/iris", "rust-reviewed"))
                if g["recorded_with"]["impl"] == "rust-reviewed":
                    self.assertTrue(g["recorded_with"]["replaces_frozen"] and g["recorded_with"]["reviewed_by"].strip(), c["id"])

    def test_the_row_s_five_tags_are_all_held_by_a_case(self):
        self.assertEqual({c["tag"] for c in self.cases}, {"exit-2", "security-numeric", "security-policy", "uploads", "usage"})

    def test_the_group_verbs_with_no_sub_verb_moved_to_the_row_that_ports_the_reaper(self):
        moved = {c["id"]: (c["owner"], c["tag"]) for c in schema.load_cases()
                 if c["id"] in ("usage-session-no-subverb", "bt-x2-media-alone-is-usage", "bt-x2-tab-alone-is-usage")}
        self.assertEqual(moved, {i: ("P8-34", "session-reaper") for i in
                                 ("usage-session-no-subverb", "bt-x2-media-alone-is-usage", "bt-x2-tab-alone-is-usage")})

    def test_the_case_that_runs_a_verb_moved_forward_by_name(self):
        moved = [c for c in schema.load_cases() if c["id"] == "bt-x2-an-abbreviation-of-json-runs-the-verb"]
        self.assertEqual([(c["owner"], c["tag"]) for c in moved], [("P8-27", "shoot-early")])
        self.assertFalse(any(c["id"] == moved[0]["id"] for c in self.cases))


if __name__ == "__main__":
    unittest.main()
