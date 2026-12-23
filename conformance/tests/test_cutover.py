"""The cutover harness: the contract suite replays against the Rust front with the frozen Python tree ABSENT.

What these hold, each with the control that makes it bite:

  * the harness, the fixture servers and the standin import nothing from `iris/` or `tests/` (an `ast` walk, so a new import is a red test and not a surprise at the deletion);
  * a Rust replay of a seam case copies and runs no Python: an `edit` is a variable (`execute.rust_seam_env`, the same value for each of the 50 cases that the
    Python-copy path derived), a removed or replaced pinned asset is a SYNTHETIC checkout (`execute.rust_checkout`, from recorded bodies);
  * a credited `install.edit` loads without the tree because it is PINNED (`conformance/contract/install-edits.json`), and an unpinned one does not;
  * a golden recorded from the Rust front (`record --oracle rust --reviewed-by TEXT`) carries the reviewer's sentence, never replaces a golden, needs a `rust` stamp, replays
    equal, and is counted apart from the parity goldens.

No browser. Runs with `iris/`, `bin/iris` and `tests/` absent: `python3 -m unittest discover -s conformance/tests -t .`.
"""
import ast
import glob
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from conformance.harness import execute
from conformance.harness import schema
from conformance.harness import suite
from conformance.tests.test_conformance_harness import Base, Stub, answer, case, rs

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
#: Modules the harness side of the suite is made of: none of them may import the frozen tree (the tools that need it are the generators, listed in the README).
INDEPENDENT = ("conformance/harness", "conformance/servers", "conformance/standin", "conformance/tests")
#: The one name that may appear in them: the frozen oracle's own LOCATION, kept as a path (`execute.DEFAULT_BIN`), never imported and run only by a record from it.
FORBIDDEN_ROOTS = ("iris", "tests")


def _imports(path):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [(a.name, node.lineno) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.append((node.module, node.lineno))
    return out


def _seam_cases():
    out = []
    for path in sorted(glob.glob(os.path.join(REPO, "conformance", "cases", "*", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            c = json.load(fh)
        if isinstance(c, dict) and c.get("install"):
            out.append(c)
    return out


class TestTheHarnessImportsNothingFromTheFrozenTree(unittest.TestCase):
    def test_no_module_of_the_harness_the_servers_the_standin_or_these_tests_imports_iris_or_tests(self):
        found = []
        for d in INDEPENDENT:
            for path in sorted(glob.glob(os.path.join(REPO, d, "*.py"))):
                for name, line in _imports(path):
                    if name.split(".")[0] in FORBIDDEN_ROOTS:
                        found.append("%s:%d imports %s" % (os.path.relpath(path, REPO), line, name))
        self.assertEqual(found, [])

    def test_CONTROL_the_walk_finds_an_import_when_there_is_one(self):
        d = tempfile.mkdtemp(prefix="cutover-walk-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = os.path.join(d, "m.py")
        with open(p, "w") as fh:
            fh.write("import os\nfrom tests.fixture_proc import PagesServer\ndef f():\n    from iris import paths\n")
        self.assertEqual([n for n, _ in _imports(p)], ["os", "tests.fixture_proc", "iris"])

    def test_the_fixture_servers_the_harness_serves_come_from_conformance_servers(self):
        for name in ("fixture_proc", "tls_certs", "device_fixture", "redirect_fixture", "nodoc_fixture", "popup_fixture"):
            self.assertTrue(os.path.isfile(os.path.join(REPO, "conformance", "servers", name + ".py")), name)
        with open(os.path.join(REPO, "conformance", "harness", "execute.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("from tests", text)


class TestARustSeamIsAVariableAndRunsNoPython(unittest.TestCase):
    def test_the_fifty_seam_cases_are_split_the_way_the_report_says(self):
        cases = _seam_cases()
        kinds = {}
        for c in cases:
            i = c["install"]
            key = "edit:" + i["kind"] if i.get("edit") else ("remove" if i.get("remove") else "replace")
            kinds[key] = kinds.get(key, 0) + 1
        self.assertEqual(kinds, {"edit:cdp-rename": 13, "edit:constant": 12, "edit:forced": 18, "remove": 6, "replace": 1})
        self.assertEqual(len(cases), 50)

    def test_every_edit_case_has_a_conformance_variable_and_no_other_case_has_one(self):
        for c in _seam_cases():
            env = execute.rust_seam_env(c["install"])
            with self.subTest(case=c["id"]):
                if c["install"].get("edit"):
                    self.assertTrue(env, "an edit with no door in the conformance build replays unedited and reads another answer")
                    self.assertTrue(set(env) <= {"IRIS_CONFORMANCE_CDP_RENAME", "IRIS_CONFORMANCE_CONSTANT", "IRIS_CONFORMANCE_FORCED",
                                                  "IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY"}, env)
                else:
                    self.assertEqual(env, {})

    def test_the_variable_is_a_pure_function_of_the_text_of_the_edit(self):
        edit = {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "kind": "constant"}
        self.assertEqual(execute.rust_seam_env(edit), {"IRIS_CONFORMANCE_CONSTANT": "ffmpeg.USE_TIMEOUT=2.0"})
        rename = {"edit": {"iris/browser.py": [['b.call("Page.captureScreenshot", {})', 'b.call("Page.captureScreenshotNo", {})']]}, "kind": "cdp-rename"}
        self.assertEqual(execute.rust_seam_env(rename), {"IRIS_CONFORMANCE_CDP_RENAME": "browser=Page.captureScreenshot"})
        self.assertEqual(execute.rust_seam_env({"remove": ["iris/planted/x.html"]}), {})

    def test_a_front_replay_copies_no_python_tree(self):
        priv = execute.Private.__new__(execute.Private)
        priv.seam_env, priv.front_python, priv.ext = {}, None, tempfile.mkdtemp(prefix="cutover-ext-")
        self.addCleanup(__import__("shutil").rmtree, priv.ext, True)
        edit = {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "kind": "constant"}
        self.assertEqual(priv.install_copy("/x/iris", edit, front=True), "/x/iris")
        self.assertEqual(os.listdir(priv.ext), [], "nothing is copied")
        self.assertIsNone(priv.front_python)
        self.assertEqual(priv.seam_env, {"IRIS_CONFORMANCE_CONSTANT": "ffmpeg.USE_TIMEOUT=2.0"})


class TestTheSyntheticCheckout(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cutover-co-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)

    def test_the_planted_pages_come_from_the_recorded_bodies_and_match_their_hashes(self):
        snap = execute.planted_snapshot()
        self.assertEqual(len(snap), 11)
        with open(os.path.join(REPO, "conformance", "fixtures", "served", "MANIFEST.json"), encoding="utf-8") as fh:
            want = json.load(fh)["planted"]
        self.assertEqual({k: hashlib.sha256(v).hexdigest() for k, v in snap.items()}, want)

    def test_CONTROL_a_body_that_is_not_its_recorded_hash_is_refused(self):
        served = os.path.join(self.d, "conformance", "fixtures", "served")
        os.makedirs(os.path.join(served, "bodies"))
        with open(os.path.join(REPO, "conformance", "fixtures", "served", "MANIFEST.json"), encoding="utf-8") as fh:
            planted = json.load(fh)["planted"]
        with open(os.path.join(served, "MANIFEST.json"), "w") as fh:
            json.dump({"planted": planted}, fh)
        for i, sha in enumerate(sorted(set(planted.values()))):
            with open(os.path.join(REPO, "conformance", "fixtures", "served", "bodies", sha + ".body"), "rb") as src:
                data = src.read()
            with open(os.path.join(served, "bodies", sha + ".body"), "wb") as fh:
                fh.write(data + (b" " if i == 0 else b""))      # one body is not what its name says
        with mock.patch.object(schema, "CONFORMANCE", os.path.join(self.d, "conformance")):
            with self.assertRaises(schema.CaseRefused) as cm:
                execute.planted_snapshot()
        self.assertEqual(cm.exception.code, "install-asset-snapshot")

    def test_a_removal_leaves_the_other_ten_and_the_ledger(self):
        gone = "iris/planted/occluded.must-fail.html"
        path = execute.rust_checkout(os.path.join(self.d, "i"), {"remove": [gone]})
        self.assertEqual(path, os.path.join(self.d, "i", "bin", "iris"))
        self.assertFalse(os.path.exists(path), "the path names a checkout and is never run")
        planted = sorted(os.listdir(os.path.join(self.d, "i", "iris", "planted")))
        self.assertEqual(len(planted), 10)
        self.assertNotIn("occluded.must-fail.html", planted)
        with open(os.path.join(self.d, "i", "iris", "graduation.json"), "rb") as fh:
            self.assertEqual(fh.read(), execute.LEDGER_BYTES)

    def test_a_replacement_writes_the_cases_text_and_nothing_else_of_the_vendor_tree(self):
        execute.rust_checkout(os.path.join(self.d, "i"), {"replace": {"iris/vendor/gifenc/gifenc.js": "// not the pinned encoder\n"}})
        with open(os.path.join(self.d, "i", "iris", "vendor", "gifenc", "gifenc.js"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "// not the pinned encoder\n")
        self.assertEqual(os.listdir(os.path.join(self.d, "i", "iris", "vendor")), ["gifenc"])

    def test_CONTROL_a_path_that_is_no_known_asset_is_refused_by_name(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            execute.rust_checkout(os.path.join(self.d, "i"), {"remove": ["iris/cli.py"]})
        self.assertEqual(cm.exception.code, "install-remove-missing")
        with self.assertRaises(schema.CaseRefused) as cm:
            execute.rust_checkout(os.path.join(self.d, "j"), {"replace": {"iris/cli.py": "x"}})
        self.assertEqual(cm.exception.code, "install-replace-missing")


class TestACreditedSeamLoadsWithoutTheTreeBecauseItIsPinned(unittest.TestCase):
    def test_every_case_still_loads_when_the_source_cannot_be_read(self):
        with mock.patch.object(schema, "real_source", lambda rel: None):
            schema.load_cases(entries=schema.load_allowed())

    def test_every_credited_edit_of_the_suite_has_its_pin(self):
        pins = schema.pinned_edits()
        for c in _seam_cases():
            i = c["install"]
            if i.get("edit") and i["kind"] in schema.CREDITED_EDIT_KINDS:
                with self.subTest(case=c["id"]):
                    self.assertIn(schema.edit_pin(i["kind"], i["edit"]), pins)

    def test_CONTROL_an_edit_with_no_pin_is_refused_without_the_tree(self):
        edit = {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 3.0"]]}
        with mock.patch.object(schema, "real_source", lambda rel: None):
            why = schema.edit_kind_problem(edit, "constant")
        self.assertIn("is not a file of the tree", why or "")

    def test_CONTROL_a_pin_is_never_honoured_for_a_caller_supplied_reader(self):
        edit = {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}
        self.assertIn(schema.edit_pin("constant", edit), schema.pinned_edits())
        why = schema.edit_kind_problem(edit, "constant", read=lambda rel: None)
        self.assertIn("is not a file of the tree", why or "")

    def test_a_forced_edit_is_never_read_against_a_source(self):
        self.assertIsNone(schema.edit_kind_problem({"iris/x.py": [["a", "b"]]}, "forced"))


class TestRecordingFromTheRustFront(Base):
    """`record --oracle rust --reviewed-by TEXT`: the oracle after the Python is gone is an answer a person read."""

    def rec(self, stub, c=None, **kw):
        c = c or case()
        kw.setdefault("workers", 1)
        return c, suite.run_suite("record", [c], [c], binary=stub.path, golden_root=self.goldens, check_census=False, env_info={},
                                  oracle=suite.ORACLE_RUST, **kw)

    def test_a_reviewed_golden_is_written_with_the_sentence_and_replays_equal(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        c, s = self.rec(stub, reviewed_by="read the answer line by line against the P8-22 note")
        self.assertTrue(s["ok"], suite.render(s))
        g = suite.read_golden(c, self.goldens)
        self.assertEqual(g["recorded_with"]["impl"], "rust-reviewed")
        self.assertEqual(g["recorded_with"]["reviewed_by"], "read the answer line by line against the P8-22 note")
        self.assertIsNone(g["recorded_with"]["iris_tree_sha256"])
        rep = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={}, native=lambda cc: True)
        self.assertTrue(rep["ok"], suite.render(rep))
        self.assertEqual(rep["oracles"], {"rust-reviewed": 1})
        self.assertIn("a regression pin, NOT parity", suite.render(rep))

    def test_CONTROL_it_needs_a_reviewer_sentence(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        for said in (None, "", "   "):
            _c, s = self.rec(stub, reviewed_by=said)
            self.assertFalse(s["ok"])
            self.assertEqual(self.codes(s), ["golden-unreviewed"])

    def test_CONTROL_it_never_replaces_a_golden_whoever_recorded_it(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        c, _ = self.rec(stub, reviewed_by="first")
        before = open(suite.golden_path(c, self.goldens), "rb").read()
        _c, s = self.rec(stub, c=c, reviewed_by="second")
        self.assertEqual(self.codes(s), ["golden-exists"])
        self.assertEqual(open(suite.golden_path(c, self.goldens), "rb").read(), before)

    def test_CONTROL_a_python_stamp_or_none_is_not_a_rust_record(self):
        for stub_cfg in ({"stamp": "python"}, {}):
            stub = Stub(self.tmp, stdout=answer(), **stub_cfg)
            c, s = self.rec(stub, reviewed_by="x")
            self.assertFalse(s["ok"])
            self.assertTrue(set(self.codes(s)) == {"golden-not-from-rust"}, self.codes(s))
            self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_CONTROL_a_golden_with_the_rust_oracle_and_no_sentence_is_refused_at_replay(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        c, _ = self.rec(stub, reviewed_by="x")
        path = suite.golden_path(c, self.goldens)
        doc = json.load(open(path))
        doc["recorded_with"]["reviewed_by"] = ""
        json.dump(doc, open(path, "w"))
        rep = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(rep), ["golden-unreviewed"])

    def test_CONTROL_an_unknown_impl_is_still_not_an_oracle(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        c, _ = self.rec(stub, reviewed_by="x")
        path = suite.golden_path(c, self.goldens)
        doc = json.load(open(path))
        doc["recorded_with"]["impl"] = "other"
        json.dump(doc, open(path, "w"))
        rep = suite.run_suite("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(rep), ["golden-not-frozen"])

    def test_the_frozen_oracle_still_refuses_a_rust_stamp(self):
        stub = Stub(self.tmp, stdout=answer(), stamp="rust")
        c = case()
        s = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["golden-from-rust"])


class TestWithNoFrozenTreeTheBinaryIsNamed(unittest.TestCase):
    def test_binary_problem_names_the_missing_default_and_a_missing_named_binary(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("IRIS_BIN", None)
            with mock.patch.object(execute, "DEFAULT_BIN", "/nonexistent/bin/iris"):
                self.assertIn("IRIS_BIN names no binary", execute.binary_problem("/nonexistent/bin/iris"))
        self.assertIn("is not a file", execute.binary_problem("/nonexistent/other"))
        self.assertIsNone(execute.binary_problem(os.path.join(REPO, "conformance", "harness", "execute.py")))

    def test_run_case_without_any_binary_is_a_named_failure_not_a_launch_error(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("IRIS_BIN", None)
            with mock.patch.object(execute, "DEFAULT_BIN", "/nonexistent/bin/iris"):
                r = execute.run_case(case(), "/nonexistent/bin/iris")
        self.assertEqual(r["failure"]["code"], "no-binary")

    def test_with_no_frozen_tree_a_replay_is_through_the_front(self):
        self.addCleanup(execute.set_front, False, None)
        import contextlib
        import io
        from conformance.harness import __main__ as m
        stub = Stub(tempfile.mkdtemp(prefix="cutover-main-"))
        with mock.patch.dict(os.environ, {"IRIS_BIN": stub.path}), mock.patch.object(execute, "frozen_present", lambda: False), \
                contextlib.redirect_stdout(io.StringIO()):
            m.main(["check"])
            m.main(["replay", "--id", "no-such-case"])
        self.assertTrue(execute.FRONT)


class TestTheDoctorFlowsKeysAreExact(unittest.TestCase):
    """iris ships no flow (2026-12-18), so `doctor` says so and nothing masks it: `flows_fallback_dir` is `null` and `flows_in_checkout_note` is one sentence, in every committed doctor golden
    (they were re-recorded from the Rust front), and no normaliser of the allowed-differences file touches either key. (The four `doctor-flows-*` entries masked the frozen Python's values.)"""

    NOTE = "this iris reads no checkout and ships no flows of its own; every flow is read from flows_dir"

    @classmethod
    def setUpClass(cls):
        from conformance.harness import compare
        cls.compare = compare
        cls.entries = schema.load_allowed()

    def norm(self, tree):
        return self.compare.normalise(tree, (), self.entries)

    def goldens(self):
        root = os.path.join(REPO, "conformance", "goldens")
        for d, _dirs, names in os.walk(root):
            for n in sorted(names):
                if n.endswith(".json"):
                    with open(os.path.join(d, n), encoding="utf-8") as fh:
                        yield n[:-5], json.load(fh)

    def test_no_entry_names_the_flows_keys(self):
        for e in self.entries:
            self.assertFalse(e["id"].startswith("doctor-flows-"), e["id"])
            for f in e.get("fields", []):
                self.assertNotIn("flows_fallback_dir", f)
                self.assertNotIn("flows_in_checkout_note", f)

    def test_every_committed_doctor_answer_holds_the_same_two_values(self):
        seen = 0

        def walk(cid, node, where):
            nonlocal seen
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "flows_fallback_dir":
                        seen += 1
                        self.assertIsNone(v, "%s %s" % (cid, where))
                    elif k == "flows_in_checkout_note":
                        self.assertEqual(v, self.NOTE, "%s %s" % (cid, where))
                    else:
                        walk(cid, v, where + "." + k)
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(cid, v, "%s[%d]" % (where, i))
            elif isinstance(node, str) and "flows_fallback_dir " in node:
                seen += 1
                self.assertIn("\nflows_fallback_dir None\n", "\n" + node, "%s %s" % (cid, where))
                self.assertIn("flows_in_checkout_note " + self.NOTE + "\n", node, "%s %s" % (cid, where))

        for cid, g in self.goldens():
            walk(cid, g["observed"], "")
        self.assertGreaterEqual(seen, 39, "a doctor case lost its golden, or the keys left the answer")

    def test_CONTROL_a_value_the_old_entries_masked_is_compared_exactly(self):
        for key, value in (("flows_fallback_dir", "iris-builtin:flows/"), ("flows_fallback_dir", "$REPO/flows"),
                           ("flows_in_checkout_note", "git is not available, so iris cannot tell a stray recording from one it ships")):
            with self.subTest(key=key, value=value):
                a = self.norm({"stdout": {key: value, "flows_in_checkout": 0}})
                b = self.norm({"stdout": {key: None if key == "flows_fallback_dir" else self.NOTE, "flows_in_checkout": 0}})
                self.assertNotEqual(a, b)
        gold = "flows_fallback_dir None\nflows_in_checkout_note " + self.NOTE + "\n"
        self.assertNotEqual(self.norm({"stdout": gold}), self.norm({"stdout": gold.replace("None", "$REPO/flows")}))


FORCED_UNMAPPED = {"edit": {"iris/slots.py": [["return True", "raise OSError(13, 'denied')"]]}, "kind": "forced"}
MAPPED = {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "kind": "constant"}
REMOVE = {"remove": ["iris/planted/occluded.must-fail.html"]}


class TestAnInstallCaseNeedsAMappedSeamAndAConformanceBuild(Base):
    """MED-1 of the cutover review: a seam with no door, or a build that ignores every seam variable, must never record or replay as a plain run."""

    def setUp(self):
        super().setUp()
        execute.set_front(True)
        self.addCleanup(execute.set_front, False, None)

    def run_install(self, install, probe=True, **stub):
        c = case(install=install, id="seam1")
        s = Stub(self.tmp, stdout=answer(), conformance_probe=probe, stamp="rust", **stub)
        return c, s, execute.run_case(c, s.path)

    def test_an_edit_with_no_door_is_refused_by_name_at_replay(self):
        _c, _s, r = self.run_install(FORCED_UNMAPPED)
        self.assertEqual(r["failure"]["code"], "seam-has-no-door", r["failure"])

    def test_an_edit_with_no_door_is_refused_at_record_and_no_golden_is_written(self):
        c, s, _ = self.run_install(FORCED_UNMAPPED)
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertFalse(out["ok"])
        self.assertEqual(self.codes(out), ["seam-has-no-door"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_a_binary_that_is_not_a_conformance_build_is_refused_for_every_install_case(self):
        for install in (MAPPED, REMOVE, {"replace": {"iris/vendor/gifenc/gifenc.js": "x"}}):
            with self.subTest(install=sorted(install)):
                _c, _s, r = self.run_install(install, probe=False)
                self.assertEqual(r["failure"]["code"], "not-a-conformance-build", r["failure"])

    def test_a_release_binary_cannot_record_a_seam_case(self):
        c, s, _ = self.run_install(MAPPED, probe=False)
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertEqual(self.codes(out), ["not-a-conformance-build"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_a_conformance_build_runs_a_mapped_seam_and_the_probe_is_asked_with_a_private_environment(self):
        _c, _s, r = self.run_install(MAPPED)
        self.assertIsNone(r["failure"], r["failure"])

    def test_a_case_with_no_install_step_never_asks_for_a_conformance_build(self):
        c = case()
        s = Stub(self.tmp, stdout=answer(), stamp="rust")
        self.assertIsNone(execute.run_case(c, s.path)["failure"])

    def test_the_probe_reads_the_exit_and_the_sentence_of_a_forced_failure(self):
        self.assertIsNone(execute.conformance_problem(Stub(self.tmp, conformance_probe=True).path))
        self.assertIn("not a conformance build", execute.conformance_problem(Stub(self.tmp, conformance_probe=False).path))
        rel = os.path.relpath(Stub(self.tmp, conformance_probe=True).path)
        self.assertIsNone(execute.conformance_problem(rel), "a relative path is run from the probe's private root, so it must be made absolute first")
        self.assertIn("not a conformance build", execute.conformance_problem("/nonexistent/iris"))


SLOTS_HELD = ["return True", "raise OSError(errno.EWOULDBLOCK, 'held by another process')"]
SLOTS_DENIED = ["return True", "raise OSError(13, 'denied')"]
RECORDER_DID_NOT_STOP = ["x = 1", "if True:"]
RECORDER_THROWS = ["y = 2", "throw new Error('seam')"]


class TestEverySeamPairHasADoorOrIsOnTheCompoundList(Base):
    """LOW-B: the door check was per CASE (an env that is not empty), so a multi-pair forced edit ran with only part of its fault armed (one variable, the last mapped pair
    wins) and `record --oracle rust` wrote that golden. It is per PAIR: every pair of an edit maps to a variable of its own, or its case is on the committed list of compound edits
    whose extra pair is known to be a no-op for the Rust (`execute.SEAM_COMPOUND`, each with its reason)."""

    def setUp(self):
        super().setUp()
        execute.set_front(True)
        self.addCleanup(execute.set_front, False, None)

    def run_install(self, install, case_id="seam1"):
        c = case(install=install, id=case_id)
        s = Stub(self.tmp, stdout=answer(), conformance_probe=True, stamp="rust")
        return c, s, execute.run_case(c, s.path)

    def test_one_unmapped_pair_beside_a_mapped_one_is_refused_by_name_and_the_detail_names_it(self):
        two = {"kind": "forced", "edit": {"iris/slots.py": [SLOTS_HELD, SLOTS_DENIED]}}
        _c, _s, r = self.run_install(two)
        self.assertEqual(r["failure"]["code"], "seam-has-no-door", r["failure"])
        self.assertIn("iris/slots.py", r["failure"]["detail"])
        self.assertIn("denied", r["failure"]["detail"])
        self.assertIsNone(r["observed"], "refused before it ran: a half-armed fault is never run")

    def test_the_same_refusal_at_record_writes_no_golden(self):
        two = {"kind": "forced", "edit": {"iris/slots.py": [SLOTS_HELD, SLOTS_DENIED]}}
        c, s, _ = self.run_install(two)
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertEqual(self.codes(out), ["seam-has-no-door"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_two_pairs_that_write_one_variable_are_refused_and_never_resolved_by_order(self):
        # `recorder.stop=did-not-stop` and `recorder.stop=throws` are both `IRIS_CONFORMANCE_FORCED`: the last used to win silently
        two = {"kind": "forced", "edit": {"iris/recorder.py": [RECORDER_DID_NOT_STOP, RECORDER_THROWS]}}
        _c, _s, r = self.run_install(two)
        self.assertEqual(r["failure"]["code"], "seam-pairs-collide", r["failure"])
        self.assertIn("IRIS_CONFORMANCE_FORCED", r["failure"]["detail"])
        with self.assertRaises(schema.CaseRefused) as raised:
            execute.rust_seam_env(two)
        self.assertEqual(raised.exception.code, "seam-pairs-collide")
        # each pair alone is mapped and runs
        for one in (RECORDER_DID_NOT_STOP, RECORDER_THROWS):
            _c, _s, r = self.run_install({"kind": "forced", "edit": {"iris/recorder.py": [one]}})
            self.assertIsNone(r["failure"], r["failure"])

    def test_pairs_that_write_different_variables_are_both_kept(self):
        # the forced kind has ONE variable (`IRIS_CONFORMANCE_FORCED`), so two forced pairs collide even in two files; the C-10 viewport pair writes another variable and is kept beside it
        both = {"kind": "forced", "edit": {"iris/slots.py": [SLOTS_HELD], "iris/recorder.py": [RECORDER_THROWS]}}
        with self.assertRaises(schema.CaseRefused):
            execute.rust_seam_env(both)
        viewport = ["        return self._id\n", '        if method == "Emulation.setDeviceMetricsOverride" and (params or {}).get("width") == 390:\n'
                    '            self.__dict__["_c10_id"] = self._id\n        return self._id\n']
        kept = execute.rust_seam_env({"kind": "forced", "edit": {"iris/slots.py": [SLOTS_HELD], "iris/browser.py": [viewport]}})
        self.assertEqual(kept, {"IRIS_CONFORMANCE_FORCED": "slots.flock=held", "IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY": "390"})

    def test_the_pair_report_says_which_pair_mapped_to_what(self):
        pairs = execute.seam_pairs({"kind": "forced", "edit": {"iris/slots.py": [SLOTS_HELD, SLOTS_DENIED]}})
        self.assertEqual([(rel, old, bool(env)) for rel, old, _new, env in pairs], [("iris/slots.py", "return True", True), ("iris/slots.py", "return True", False)])
        self.assertEqual(pairs[0][3], {"IRIS_CONFORMANCE_FORCED": "slots.flock=held"})

    def test_a_listed_compound_pair_is_a_no_op_only_in_its_own_case(self):
        gif = json.loads(json.dumps(next(c for c in _seam_cases() if c["id"] == "st-cli-cut-gif-encoder-not-asked-in-rgb444")["install"]))
        _c, _s, r = self.run_install(gif, case_id="st-cli-cut-gif-encoder-not-asked-in-rgb444")
        self.assertIsNone(r["failure"], r["failure"])
        _c, _s, r = self.run_install(gif, case_id="seam1")
        self.assertEqual(r["failure"]["code"], "seam-has-no-door", "the list is keyed by case id: another case's compound pair is not excused")
        # the listed pair is excused for the text it was listed with and no other
        changed = json.loads(json.dumps(gif))
        changed["edit"]["iris/cut.py"][0][0] = "frames = gif_frame_count(seconds, delay2)"
        _c, _s, r = self.run_install(changed, case_id="st-cli-cut-gif-encoder-not-asked-in-rgb444")
        self.assertEqual(r["failure"]["code"], "seam-has-no-door", r["failure"])

    def test_an_edit_whose_every_pair_is_only_listed_is_still_refused(self):
        # a listed pair needs a mapped pair beside it: an edit with nothing armed is an unfaulted run
        gif = json.loads(json.dumps(next(c for c in _seam_cases() if c["id"] == "st-cli-cut-gif-encoder-not-asked-in-rgb444")["install"]))
        only = {"kind": "forced", "edit": {"iris/cut.py": [gif["edit"]["iris/cut.py"][0]]}}
        _c, _s, r = self.run_install(only, case_id="st-cli-cut-gif-encoder-not-asked-in-rgb444")
        self.assertEqual(r["failure"]["code"], "seam-has-no-door", r["failure"])

    def test_the_committed_list_is_exactly_the_pairs_no_variable_maps(self):
        unmapped = {}
        for c in _seam_cases():
            for rel, old, _new, env in execute.seam_pairs(c["install"]) if c["install"].get("edit") else ():
                if not env:
                    unmapped.setdefault(c["id"], set()).add((rel, old))
        listed = {cid: set(pairs) for cid, pairs in execute.SEAM_COMPOUND.items()}
        self.assertEqual(unmapped, listed, "a pair that maps must leave the list, and a pair that does not must be on it with its reason")
        self.assertEqual(sorted(listed), sorted(["st-cli-cut-gif-encoder-not-asked-in-rgb444", "st-cli-cut-gif-monitor-dropped-events",
                                                "st-cli-cut-gif-output-is-not-what-was-asked", "st-cli-cut-gif-page-reaches-outside",
                                                "st-mcp-seam-viewport-reply-trails-the-dialog-it-raised"]))
        for cid, pairs in execute.SEAM_COMPOUND.items():
            for key, reason in pairs.items():
                self.assertGreater(len(reason.split()), 12, "%s %s: the reason is a sentence, not a tag" % (cid, key))

    def test_every_edit_case_of_the_suite_gets_through_the_door_check_and_none_runs_half_armed(self):
        for c in _seam_cases():
            if not c["install"].get("edit"):
                continue
            with self.subTest(case=c["id"]):
                env = execute.rust_seam_env(c["install"])
                self.assertTrue(env)
                pairs = execute.seam_pairs(c["install"])
                self.assertIsNone(execute.seam_door_problem(c["install"], c["id"]))
                self.assertEqual(len([1 for _r, _o, _n, e in pairs if e]) + len(execute.SEAM_COMPOUND.get(c["id"], {})), len(pairs))


class TestAnInstallCaseUnderARouteTable(Base):
    """LOW-1 and LOW-A: a seam case under `--route-table` is judged by what the BUILD says it would do with the table (the resolve door), so a table that hands the case to the
    Python is refused by name whatever it is spelt (`python`, `usage`, `mcp` or a flag list), and a table of native rows runs it."""

    def setUp(self):
        super().setUp()
        self.addCleanup(execute.set_front, False, None)

    def test_a_hand_over_refuses_an_install_case_and_a_native_table_does_not(self):
        c = case(install=MAPPED, id="seam1")
        for table, word, code in (("*=python", "python: TableSaysPython", "route-table-hands-to-python"),
                                  ("*=usage", "python: NothingNativeToRun", "route-table-hands-to-python"),
                                  ("mcp=mcp", "python: FlagOutsideNativeSet(\"--x\")", "route-table-hands-to-python"),
                                  ("shoot=shoot:--json+--out", "native", None), ("(root)=python,x=usage", "native", None)):
            with self.subTest(table=table, resolves=word):
                s = Stub(self.tmp, stdout=answer(), conformance_probe=True, stamp="rust", resolves=word)
                execute.set_front(True, table)
                r = execute.run_case(c, s.path)
                if code:
                    self.assertEqual(r["failure"]["code"], code, r["failure"])
                    self.assertIsNone(r["observed"], "refused before the case ran")
                else:
                    self.assertIsNone(r["failure"], r["failure"])

    def test_the_refusal_is_the_same_at_record_and_no_golden_is_written(self):
        c = case(install=MAPPED, id="seam1")
        s = Stub(self.tmp, stdout=answer(), conformance_probe=True, stamp="rust", resolves="python: NothingNativeToRun")
        execute.set_front(True, "*=usage")
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertEqual(self.codes(out), ["route-table-hands-to-python"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_a_run_the_binary_stamped_python_never_records_a_golden(self):
        c = case(id="seam2")
        s = Stub(self.tmp, stdout=answer(), stamp="python")
        execute.set_front(True)
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertIn("route-table-hands-to-python", self.codes(out))
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_the_probe_asks_for_the_resolve_door_only_when_a_table_needs_it(self):
        old = Stub(self.tmp, conformance_probe=True, no_resolve_door=True)
        self.assertIsNone(execute.conformance_problem(old.path), "an install case needs the seam variables, not the door")
        self.assertIn("resolve", execute.conformance_problem(old.path, resolve=True))
        self.assertIsNone(execute.conformance_problem(Stub(self.tmp, conformance_probe=True).path, resolve=True))


class TestTheLedgerAndThePlantedPagesTheCheckoutIsMadeFromAreTheShippedOnes(unittest.TestCase):
    """LOW-2: `execute.LEDGER_BYTES` and the recorded planted bodies are copies; they are held to the files the build carries (`rust/crates/iris-ritual/assets/` once the cutover moved
    them, `iris/` while it is here), and a tree with neither fails loudly."""

    def source(self):
        for base in (os.path.join(REPO, "rust", "crates", "iris-ritual", "assets"), os.path.join(REPO, "iris")):
            if os.path.isfile(os.path.join(base, "graduation.json")) and os.path.isdir(os.path.join(base, "planted")):
                return base
        self.fail("neither rust/crates/iris-ritual/assets/ nor iris/ holds graduation.json and planted/: the synthetic checkout has nothing to be held to")

    def test_the_ledger_bytes_are_the_tracked_ledger(self):
        with open(os.path.join(self.source(), "graduation.json"), "rb") as fh:
            self.assertEqual(fh.read(), execute.LEDGER_BYTES)

    def test_the_recorded_planted_bodies_are_the_tracked_pages(self):
        base = os.path.join(self.source(), "planted")
        snap = execute.planted_snapshot()
        self.assertEqual(sorted(os.listdir(base)), sorted(k.rsplit("/", 1)[1] for k in snap))
        for rel, data in snap.items():
            with open(os.path.join(base, rel.rsplit("/", 1)[1]), "rb") as fh:
                self.assertEqual(fh.read(), data, rel)

    def test_CONTROL_a_ledger_that_moved_is_caught(self):
        with mock.patch.object(execute, "LEDGER_BYTES", b'{"version":2,"pages":[{"x":1}]}\n'):
            with self.assertRaises(AssertionError):
                self.test_the_ledger_bytes_are_the_tracked_ledger()

    def test_CONTROL_a_tree_with_neither_source_fails_loudly(self):
        with mock.patch.object(os.path, "isfile", lambda p: False):
            with self.assertRaises(AssertionError):
                self.source()


class TestAFrozenGoldenIsNotQuietlyReplacedByARustOne(Base):
    """LOW-3: deleting a Python-recorded golden and recording it from the Rust turned a parity golden into a regression pin. The ids that hold a frozen golden are committed
    (`conformance/contract/frozen-goldens.json`); a Rust record refuses them unless `replace_frozen` is given with a reviewer sentence, and replay refuses a rust-reviewed golden for one that did not."""

    ID = "usage-shoot-bad-dpr"        # a real case with a frozen golden (its usage block is the shoot parser's, which no root-flag change moves)

    def rec(self, **kw):
        c = case(id=self.ID, owner="P8-20")
        s = Stub(self.tmp, stdout=answer(), stamp="rust")
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, **kw)
        return c, s, out

    def test_the_committed_set_is_every_golden_the_python_recorded(self):
        have = set()
        for path in glob.glob(os.path.join(REPO, "conformance", "goldens", "*", "*.json")):
            with open(path, encoding="utf-8") as fh:
                if json.load(fh)["recorded_with"]["impl"] == suite.ORACLE_FROZEN:
                    have.add(os.path.basename(path)[:-5])
        self.assertLessEqual(have, suite.frozen_ids(), "a golden the Python recorded whose id the committed set lacks")
        self.assertIn(self.ID, have)

    #: LOW-C: the set is a ratchet and nothing but this test holds it. The subset check above passes when a golden AND its id are deleted together, and a `git archive` copy has no
    #: history to compare with, so the count and the hash of the committed ids are pinned HERE: removing an id (or adding one) turns this test red, and moving the pin is a visible
    #: line in a diff that the owner reads. **Shrinking the set turns a parity golden into a quiet regression pin, so it is the owner's decision, never a reviewer's or a session's.**
    #: `tools/pin_frozen_goldens.py --write` only ever adds, so the legitimate move is a NEW pin for a larger set, never a smaller one.
    FROZEN_IDS_COUNT = 2120
    FROZEN_IDS_SHA256 = "31a315b8625e462ec1ece1da9d7493bda722d77a77250ea2f0f03824f0d6eb54"

    @staticmethod
    def pin_of(ids):
        ids = sorted(set(ids))
        return len(ids), hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest()

    def test_the_committed_set_is_pinned_so_that_an_id_cannot_leave_it_quietly(self):
        with open(suite.FROZEN_GOLDENS, encoding="utf-8") as fh:
            listed = json.load(fh)["ids"]
        self.assertEqual(len(listed), len(set(listed)), "an id is listed twice")
        self.assertEqual(self.pin_of(listed), (self.FROZEN_IDS_COUNT, self.FROZEN_IDS_SHA256),
                         "conformance/contract/frozen-goldens.json changed. Removing an id turns a parity golden into a regression pin and is the owner's decision; "
                         "an id ADDED is a new Python golden, which nothing records after the freeze")
        self.assertEqual(self.pin_of(suite.frozen_ids()), (self.FROZEN_IDS_COUNT, self.FROZEN_IDS_SHA256), "suite.frozen_ids() reads the same set")

    def test_CONTROL_a_set_that_lost_an_id_or_gained_one_reads_another_pin(self):
        with open(suite.FROZEN_GOLDENS, encoding="utf-8") as fh:
            listed = json.load(fh)["ids"]
        here = self.pin_of(listed)
        self.assertNotEqual(self.pin_of(listed[1:]), here)
        self.assertNotEqual(self.pin_of(listed[:-1]), here)
        self.assertNotEqual(self.pin_of(listed + ["a-new-case"]), here)
        self.assertNotEqual(self.pin_of(listed[:5] + ["x"] + listed[6:]), here, "a swap that keeps the count still moves the hash")
        self.assertEqual(self.pin_of(list(reversed(listed))), here, "the order in the file is not what is pinned")

    def test_a_golden_deleted_first_is_still_refused(self):
        c, _s, out = self.rec(reviewed_by="read it")
        self.assertEqual(self.codes(out), ["golden-was-frozen"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_replace_frozen_with_a_sentence_records_and_says_so_in_the_header_and_the_summary(self):
        c, s, out = self.rec(reviewed_by="read it against the P8-20 note", replace_frozen=True)
        self.assertTrue(out["ok"], suite.render(out))
        g = suite.read_golden(c, self.goldens)
        self.assertTrue(g["recorded_with"]["replaces_frozen"])
        rep = rs("replay", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={}, native=lambda cc: True)
        self.assertTrue(rep["ok"], suite.render(rep))
        self.assertIn("REPLACING a frozen golden", suite.render(rep))
        self.assertEqual(rep["oracles"], {"rust-reviewed": 1})
        self.assertEqual(rep["replaced_frozen"], 1)

    def test_replace_frozen_still_needs_the_sentence(self):
        _c, _s, out = self.rec(reviewed_by="", replace_frozen=True)
        self.assertEqual(self.codes(out), ["golden-unreviewed"])

    def test_replay_refuses_a_rust_golden_for_a_frozen_id_that_does_not_say_it_replaces_one(self):
        c, s, _ = self.rec(reviewed_by="read it", replace_frozen=True)
        path = suite.golden_path(c, self.goldens)
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        del doc["recorded_with"]["replaces_frozen"]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        rep = rs("replay", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(rep), ["golden-replaced-frozen"])

    def test_a_new_id_is_not_in_the_set_and_records_as_before(self):
        c = case(id="brand-new-case")
        s = Stub(self.tmp, stdout=answer(), stamp="rust")
        out = suite.run_suite("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                              oracle=suite.ORACLE_RUST, reviewed_by="read it")
        self.assertTrue(out["ok"], suite.render(out))
        self.assertNotIn("replaces_frozen", suite.read_golden(c, self.goldens)["recorded_with"])

    def test_the_summary_always_says_how_many_goldens_are_parity_and_how_many_are_a_pin(self):
        c = case(id=self.ID, owner="P8-20")
        s = Stub(self.tmp, stdout=answer(), stamp="rust")
        rs("record", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={}, require_frozen=False)
        self.assertIn("goldens:", suite.render(rs("replay", [c], [c], binary=s.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})))


if __name__ == "__main__":
    unittest.main()
