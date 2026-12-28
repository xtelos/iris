"""P8-07: the conformance harness (record, replay, compare), and a negative control for every guard it carries.

The harness decides parity for every porting row of the Rust port. A harness that can be talked into "equal" is a false
green in the tool whose one rule is never to give one, so each of the three ways a port looks done without being done
(SPEC C-16, C-17, C-18) has a guard in `conformance/harness/` and a control here that PROVES it bites:

  a case Python answered           the stamp check (`stamp-missing`, `stamp-python`), shown with a stub binary
  a narrowed case set              the census (`census-narrowed`) and `case-count`
  a weak rule on a verdict field   the loader (`exact-field-weakened`), the comparator's second lock, the normaliser

Every control here has the same shape: the PLANTED defect is caught, and the same setup without the defect is equal,
so none of them passes vacuously. A guard reverted in a copy of the tree makes the matching test fail (mutation
results are in the PR).

Needs no browser: the cases that need one are selected out when `IRIS_CHROME=/nonexistent` (the gate's no-browser leg),
and run against the real browser in the full leg.
"""
import errno
import itertools
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from conformance.harness import compare
from conformance.harness import execute
from conformance.harness import pngprobe
from conformance.harness import schema
from conformance.harness import suite

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NO_BROWSER_LEG = os.environ.get("IRIS_CHROME") == "/nonexistent"

STUB = '''#!/usr/bin/env python3
import base64, json, os, signal, sys, time
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "stub.json")))
n = 0
if cfg.get("stdouts"):
    # the invocation number, atomically: one byte appended per run (parallel workers share this file)
    fd = os.open(os.path.join(here, "stub.count"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    os.write(fd, b"x")
    n = os.fstat(fd).st_size - 1
    os.close(fd)
if cfg.get("conformance_probe") and not cfg.get("no_resolve_door") and os.environ.get("IRIS_CONFORMANCE_RESOLVE"):
    # what a `--features conformance` build does with the resolve door: it says who WOULD answer this argv and runs nothing. The stub reads the table the way
    # the build does for the words these tests use: a `python` handler, or `usage` for a clean parse (the stub cannot parse, so `cfg.resolves` names the answer)
    table = os.environ.get("IRIS_ROUTE_TABLE", "")
    word = cfg.get("resolves")
    if table == "sessions=fail":
        word = "native"        # the harness's own probe of the door: a forced-failure entry answered by the front resolves native
    if word is None:
        word = "python: TableSaysPython" if "=python" in table else "native"
    sys.stdout.write(word + "\\n")
    sys.exit(0)
if cfg.get("conformance_probe") and os.environ.get("IRIS_ROUTE_TABLE") == "sessions=fail":
    # what a `--features conformance` build does with a route entry forced to fail (the harness's probe for "is a conformance build")
    sys.stderr.write("iris: a native entry forced to fail (conformance build)\\n")
    sys.exit(70)
log = os.environ.get("IRIS_IMPL_LOG")
if log and cfg.get("stamp") is not None:
    with open(log, "a") as fh:
        for _ in range(cfg.get("stamp_lines", 1)):
            fh.write(cfg["stamp"] + "\\n")
for path, body in cfg.get("write", {}).items():
    with open(os.path.expandvars(path), "wb") as fh:
        fh.write(base64.b64decode(body))
if cfg.get("sleep"):
    time.sleep(cfg["sleep"])
if cfg.get("kill_self"):
    os.kill(os.getpid(), signal.SIGKILL)
outs = cfg.get("stdouts")
out = outs[n % len(outs)] if outs else cfg.get("stdout", "")
if cfg.get("echo_env"):
    out = json.dumps({"env": dict(os.environ), "argv": sys.argv[1:], "cwd": os.getcwd()})
sys.stdout.write(out)
sys.stderr.write(cfg.get("stderr", ""))
sys.exit(cfg.get("exit", 0))
'''


class Stub:
    """A tiny executable that answers a canned thing and writes (or does not write) the impl stamp: the control for the
    C-17 check, and a controllable 'binary' for every run-failure control."""

    def __init__(self, tmp, **cfg):
        self.dir = tempfile.mkdtemp(prefix="stub-", dir=tmp)
        self.path = os.path.join(self.dir, "iris-stub")
        with open(self.path, "w") as fh:
            fh.write(STUB)
        os.chmod(self.path, os.stat(self.path).st_mode | stat.S_IXUSR)
        self.set(**cfg)

    def set(self, **cfg):
        with open(os.path.join(self.dir, "stub.json"), "w") as fh:
            json.dump(cfg, fh)


def rs(*args, **kw):
    """`suite.run_suite` for a STUB binary: a stub is not the frozen Python, so the provenance check is off here and
    switched on again (and shown to bite) in TestProvenance. The seed and the real-server tests call the real one."""
    kw.setdefault("require_frozen", False)
    return suite.run_suite(*args, **kw)


def case(**over):
    doc = {"id": "c1", "face": "cli", "owner": "P8-22", "argv": ["x"], "parse": {"stdout": "json"}}
    doc.update(over)
    return schema.validate_case(doc)


def answer(**over):
    base = {"verdict": "pass", "arm": None, "state": "ok", "note": "n", "elapsed": 1.0, "n": 3}
    base.update(over)
    return json.dumps(base)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="conf-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.goldens = os.path.join(self.tmp, "goldens")

    def record_replay(self, c, record_stub, replay_stub=None, native=None, **kw):
        """Record `c` against one stub config and replay it against another. Returns (record, replay)."""
        stub = Stub(self.tmp, **record_stub)
        rec = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens,
                              check_census=False, env_info={}, **kw)
        if replay_stub is not None:
            stub.set(**replay_stub)
        rep = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens,
                              native=native, check_census=False, env_info={}, **kw)
        return rec, rep

    @staticmethod
    def codes(summary):
        return [f["code"] for r in summary["reports"] for f in r["reasons"]] + [f["code"] for f in summary["suite_failures"]]


# ---------------------------------------------------------------------------
# the seed: 20 real cases against the frozen Python
# ---------------------------------------------------------------------------
class TestSeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The seed is the 20 cases P8-07 recorded; the security rows of P8-09 (tag `security-*`) are held by
        # `tests/test_security_rows.py`, and the census test below covers both sets.
        cls.everything = schema.load_cases()
        cls.cases = [c for c in cls.everything if not c["id"].startswith(("sec-", "bt-", "si-", "st-", "clk-", "reg-", "fr-", "dr-", "rd-", "tls-", "ph-"))]

    def test_the_seed_is_twenty_cli_cases_with_one_owner_each(self):
        self.assertEqual(len(self.cases), 20)
        self.assertEqual({c["face"] for c in self.cases}, {"cli"})
        self.assertGreaterEqual(len({c["owner"] for c in self.cases}), 6)
        for c in self.cases:
            self.assertRegex(c["owner"], r"^P8-\d\d[a-z]?$")

    def test_every_case_has_a_current_golden(self):
        for c in self.cases:
            with self.subTest(case=c["id"]):
                g = suite.read_golden(c)
                self.assertIsNotNone(g, "no golden for %s: run `python3 -m conformance.harness record`" % c["id"])
                self.assertEqual(g["case_sha256"], suite.case_sha256(c), "stale golden: re-record %s" % c["id"])
                # a golden the Rust front recorded and a person read names no frozen commit (the Python it would name is gone)
                self.assertEqual(g["recorded_with"]["frozen_commit"], None if g["recorded_with"]["impl"] == "rust-reviewed" else suite.FROZEN_COMMIT)

    def test_the_census_matches_the_cases_on_disk(self):
        self.assertEqual(suite.census_problems(self.everything, suite.read_census()), [])

    def test_the_planted_page_is_judged_by_its_colour_not_its_bytes(self):
        g = suite.read_golden([c for c in self.cases if c["id"] == "shoot-planted-colour"][0])
        self.assertTrue(g["observed"]["files"]["shot_png"]["decoded"])
        self.assertEqual(g["observed"]["files"]["shot_png"]["dominant"], "#00c800")
        self.assertNotIn("sha256", json.dumps(g["observed"]["files"]))
        self.assertTrue(g["recorded_with"]["browser_build"])


def _pool_readings(node, out=None):
    """Every `(free, slots)` pair a recorded answer prints for the browser slot pool: a JSON object with an integer `free` and
    `slots` (the `slots` member of `doctor`, `sessions`, `iris_doctor`...), and the same pair inside a string (the doctor's human
    `slots` line is a Python dict repr, an MCP reply carries its payload as JSON text)."""
    out = [] if out is None else out
    if isinstance(node, dict):
        if isinstance(node.get("free"), int) and isinstance(node.get("slots"), int) and not isinstance(node.get("free"), bool):
            out.append((node["free"], node["slots"]))
        for v in node.values():
            _pool_readings(v, out)
    elif isinstance(node, list):
        for v in node:
            _pool_readings(v, out)
    elif isinstance(node, str):
        for m in re.finditer(r"""['"]slots['"]:\s*(\d+)\b.{0,400}?['"]free['"]:\s*(\d+)""", node, re.S):
            out.append((int(m.group(2)), int(m.group(1))))
        for m in re.finditer(r"""['"]free['"]:\s*(\d+)\b.{0,400}?['"]slots['"]:\s*(\d+)""", node, re.S):
            out.append((int(m.group(1)), int(m.group(2))))
    return out


class TestAGoldenThatPrintsThePoolPinsIt(unittest.TestCase):
    """The browser slot pool defaults to `max(2, cores // 4)` (`iris/slots.py`), so a golden that prints it (`slots.free`,
    `slots.slots`) is a fact about the box that recorded it unless its case sets `IRIS_BROWSER_SLOTS`. The goldens recorded at 4
    differed on every box with another core count, in the frozen Python too (2026-12-04, the 8 CPU cap). A new case that prints the
    pool is listed in `POOL_PRINTING` of its generator (`gen_security_cases.py`, `gen_clock_cases.py`) or carries the env itself."""

    def test_the_reader_finds_the_pool_in_each_form_it_is_printed_in(self):
        pool = {"slots": 4, "free": 4, "wait": 30.0}
        self.assertEqual(_pool_readings({"observed": {"stdout": {"slots": pool}}}), [(4, 4)])
        self.assertEqual(_pool_readings({"payload": json.dumps({"slots": pool})}), [(4, 4)])
        self.assertEqual(_pool_readings("slots            {'slots': 4, 'wait': 30.0, 'occupied': 0, 'free': 4, 'holders': []}"), [(4, 4)])
        self.assertEqual(_pool_readings({"ports": {"free": [1, 2], "slots": "none"}, "n": {"free": True, "slots": 1}}), [])

    def test_every_case_whose_golden_prints_the_pool_pins_it_to_what_is_printed(self):
        printing = 0
        for c in schema.load_cases():
            g = suite.read_golden(c)
            if g is None:
                continue
            readings = _pool_readings(g.get("observed"))
            if not readings:
                continue
            printing += 1
            with self.subTest(case=c["id"]):
                pin = (c.get("env") or {}).get("IRIS_BROWSER_SLOTS")
                self.assertIsNotNone(pin, "%s prints the browser slot pool and does not set IRIS_BROWSER_SLOTS: its golden would "
                                          "follow the replaying box's cores (add it to POOL_PRINTING in the generator)" % c["id"])
                self.assertRegex(pin, r"^[1-9][0-9]*$")
                for free, slots in readings:
                    self.assertEqual(slots, int(pin), "%s pins %s slots and its golden prints %d" % (c["id"], pin, slots))
                    self.assertLessEqual(free, slots)
        self.assertGreaterEqual(printing, 100, "the reader found the pool in %d goldens, it found 118 when this was written" % printing)


# ---------------------------------------------------------------------------
# the loader refuses (owner tags, the MCP row rule)
# ---------------------------------------------------------------------------
class TestOwnerRefusals(unittest.TestCase):
    def refused(self, code, **over):
        doc = {"id": "c1", "face": "cli", "argv": ["x"]}
        doc.update(over)
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case(doc)
        self.assertEqual(cm.exception.code, code, str(cm.exception))

    def test_no_owner_is_refused(self):
        self.refused("no-owner")
        self.refused("no-owner", owner="")
        self.refused("no-owner", owner=None)

    def test_two_owners_are_refused(self):
        self.refused("two-owners", owner=["P8-22", "P8-21"])
        self.refused("two-owners", owner="P8-22,P8-21")
        self.refused("two-owners", owner="P8-22 P8-21")
        self.refused("two-owners", owner="P8-22", owners=["P8-22", "P8-23"])

    def test_a_malformed_tag_is_refused(self):
        for bad in ("profiles", "P8-2", "p8-22", "P9-22", 22):
            with self.subTest(owner=bad):
                self.refused("bad-owner", owner=bad)

    def test_a_row_with_a_letter_is_an_owner_and_only_one_lower_case_letter_after_two_digits(self):
        # the map adds rows beside a numbered one (`P8-48c`), and a case is owned by exactly one of them
        for good in ("P8-48c", "P8-48b", "P8-07a", "P8-22"):
            with self.subTest(owner=good):
                self.assertEqual(schema.validate_case({"id": "c1", "face": "cli", "owner": good, "argv": ["x"]})["owner"], good)
        for bad in ("P8-48C", "P8-48cc", "P8-48c1", "P8-4c", "P8-4", "P8-480", "P8-48-c", "P8-c48", "P8-48_", "P8-48é", "P8-\u0664\u0668c", "P7-48c", "p8-48c", "P8-"):
            with self.subTest(owner=bad):
                self.refused("bad-owner", owner=bad)
        # two lettered rows are still two owners, and a letter does not hide the whitespace or separator rule
        self.refused("two-owners", owner="P8-48c,P8-48d")
        self.refused("two-owners", owner="P8-48c P8-48d")
        self.refused("two-owners", owner=["P8-48c", "P8-48d"])
        self.refused("two-owners", owner="P8-48c\n")

    def test_an_mcp_case_owned_before_p8_40_is_refused(self):
        script = [{"method": "ping"}]
        for owner in ("P8-22", "P8-39", "P8-07"):
            with self.subTest(owner=owner):
                with self.assertRaises(schema.CaseRefused) as cm:
                    schema.validate_case({"id": "m1", "face": "mcp", "owner": owner, "script": script})
                self.assertEqual(cm.exception.code, "mcp-before-p8-40")
        # the number is the two digits: a letter neither lifts a row over the line (P8-39b) nor puts a row under it (P8-48c)
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case({"id": "m1", "face": "mcp", "owner": "P8-39b", "script": script})
        self.assertEqual(cm.exception.code, "mcp-before-p8-40")
        for owner in ("P8-40", "P8-41", "P8-46", "P8-48c"):
            with self.subTest(owner=owner, accepted=True):
                self.assertEqual(schema.validate_case({"id": "m1", "face": "mcp", "owner": owner, "script": script})["owner"], owner)

    def test_a_cli_case_owned_early_is_accepted(self):
        self.assertEqual(case(owner="P8-20")["owner"], "P8-20")

    def test_a_case_in_the_wrong_owner_directory_is_refused(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case({"id": "c1", "face": "cli", "owner": "P8-22", "argv": []}, directory="/x/cases/P8-21")
        self.assertEqual(cm.exception.code, "bad-case")

    def test_unknown_placeholders_and_keys_are_refused(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            case(argv=["$NOPE"])
        self.assertEqual(cm.exception.code, "unknown-placeholder")
        with self.assertRaises(schema.CaseRefused):
            case(surprise=1)

    def test_a_case_cannot_set_the_state_recipe_or_the_stamp_variable(self):
        for name in ("HOME", "IRIS_IMPL_LOG", "IRIS_SESSIONS", "PATH", "XDG_STATE_HOME"):
            with self.subTest(name=name):
                with self.assertRaises(schema.CaseRefused):
                    case(env={name: "/x"})


# ---------------------------------------------------------------------------
# C-18: a rule weaker than exact on an Exact field is refused at load, and the comparator does not obey it either
# ---------------------------------------------------------------------------
EXACT_FIELDS = ["stdout.verdict", "stdout.state", "stdout.arm", "exit", "stdout.count", "stdout.code", "stdout.tool",
                "stdout.description", "stdout.annotations", "stdout.inputSchema", "stdout.required", "stdout.enum",
                "stdout.rows[*].state", "stdout.chrome_shell_state", "stdout.held_count", "stdout.sweep_arm",
                "messages[*].result.tools", "messages[*].error.code"]
WEAKER = [{"rule": "bind", "name": "x"}, {"rule": "range", "min": 0, "max": 9}, {"rule": "free-text"},
          {"rule": "any-string"}, {"rule": "prefix"}, {"rule": "one-of"},
          {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 6}]


class TestExactFieldsCannotBeWeakened(unittest.TestCase):
    def test_every_exact_field_refuses_every_weaker_rule_at_load(self):
        for field in EXACT_FIELDS:
            for rule in WEAKER:
                with self.subTest(field=field, rule=rule["rule"]):
                    with self.assertRaises(schema.CaseRefused) as cm:
                        case(expect={field: rule})
                    self.assertEqual(cm.exception.code, "exact-field-weakened")

    def test_exact_is_accepted_everywhere(self):
        for field in EXACT_FIELDS:
            with self.subTest(field=field):
                case(expect={field: {"rule": "exact"}})

    def test_a_bare_wildcard_that_could_cover_an_exact_field_is_refused(self):
        for field in ("stdout.*", "stdout.**", "**"):
            with self.subTest(field=field):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={field: {"rule": "free-text"}})
                self.assertEqual(cm.exception.code, "exact-field-weakened")

    def test_the_exit_code_is_exact_even_for_a_range(self):
        with self.assertRaises(schema.CaseRefused):
            case(expect={"exit": {"rule": "range", "min": 0, "max": 255}})

    def test_a_non_exact_field_is_accepted_with_a_listed_rule(self):
        # `stdout.pid` is bound-class (entry bound-ids); this is the same call the refusals above make, without the defect
        case(expect={"stdout.pid": {"rule": "bind", "name": "pid"}})

    def test_the_comparator_is_a_second_lock_for_a_case_that_skipped_the_loader(self):
        """A case dict built by hand with `free-text` on `verdict`, on a state word under an innocent name and a bind on a
        boolean, WITH hand-written entries that cover all three (the loader would refuse the entries too): the comparator
        compares exactly anyway (C-18: 'whatever a case declares')."""
        c = case()
        c["expect"] = {"stdout.verdict": {"rule": "free-text"}, "stdout.note": {"rule": "free-text"},
                       "stdout.flag": {"rule": "bind", "name": "b"}}
        entries = [{"id": "x", "kind": "rule", "rule": "free-text", "fields": ["**.verdict", "**.note"], "decision": "D-4",
                    "row": "P8-07", "reason": "r"},
                   {"id": "y", "kind": "rule", "rule": "bind", "fields": ["**.flag"], "decision": "D-4", "row": "P8-07",
                    "reason": "r"}]
        golden = {"stdout": {"verdict": "pass", "note": "pass", "flag": True}}
        for tree, path in (({"verdict": "fail:blank", "note": "pass", "flag": True}, "stdout.verdict"),
                           ({"verdict": "pass", "note": "fail:blank", "flag": True}, "stdout.note"),
                           ({"verdict": "pass", "note": "pass", "flag": False}, "stdout.flag")):
            with self.subTest(path=path):
                diffs = compare.compare(c, golden, {"stdout": tree}, entries)
                self.assertEqual([d["path"] for d in diffs], [path])
                self.assertEqual(diffs[0]["rule"], "exact")
        self.assertEqual(compare.compare(c, golden, golden, entries), [])
        # and the entries really do relax a field that is NOT Exact, so the three above were held by the lock
        c["expect"] = {"stdout.title": {"rule": "free-text"}}
        entries.append({"id": "z", "kind": "rule", "rule": "free-text", "fields": ["**.title"], "decision": "D-4", "row": "P8-07",
                        "reason": "r"})
        self.assertEqual(compare.compare(c, {"stdout": {"title": "a"}}, {"stdout": {"title": "b"}}, entries), [])

    def test_a_declared_rule_on_a_container_cannot_cover_a_key_set(self):
        c = case()
        c["expect"] = {"stdout.rows": {"rule": "free-text"}}
        diffs = compare.compare(c, {"stdout": {"rows": [{"a": 1}]}}, {"stdout": {"rows": []}}, schema.load_allowed())
        self.assertTrue(diffs)

    def test_a_key_set_and_a_count_are_always_exact(self):
        c = case()
        g = {"stdout": {"a": 1, "rows": [1, 2]}}
        self.assertTrue(compare.compare(c, g, {"stdout": {"a": 1, "b": 2, "rows": [1, 2]}}, []))
        self.assertTrue(compare.compare(c, g, {"stdout": {"a": 1, "rows": [1]}}, []))
        self.assertEqual(compare.compare(c, g, {"stdout": {"rows": [1, 2], "a": 1}}, []), [])


class TestNormalisersCannotTouchExactFields(unittest.TestCase):
    def doc(self, entry):
        entry = dict({"id": "n1", "kind": "normaliser", "op": "mask-regex", "pattern": "qqq", "replace": "y", "decision": "C-22",
                      "row": "P8-07", "reason": "r"}, **entry)
        return "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [entry]}) + "\n```\n"

    def test_a_normaliser_naming_an_exact_field_is_refused_for_every_exact_name(self):
        names = sorted(schema.EXACT_NAMES) + ["chrome_shell_state", "held_count", "x_arm", "y_verdict"]
        for name in names:
            for op in ({"op": "mask-regex"}, {"op": "drop-rows", "where": {"why": "x"}}):
                with self.subTest(field=name, op=op["op"]):
                    with self.assertRaises(schema.CaseRefused) as cm:
                        schema.parse_allowed(self.doc(dict(op, fields=["stdout.%s" % name])))
                    self.assertEqual(cm.exception.code, "normaliser-touches-exact")

    def test_a_normaliser_scope_of_a_bare_wildcard_is_refused(self):
        for f in ("**", "stdout.*", "stdout.**"):
            with self.subTest(field=f):
                with self.assertRaises(schema.CaseRefused):
                    schema.parse_allowed(self.doc({"fields": [f]}))

    def test_a_normaliser_naming_a_free_field_is_accepted(self):
        self.assertEqual(len(schema.parse_allowed(self.doc({"fields": ["stdout.reason"]}))), 1)

    def test_a_normaliser_that_would_change_an_exact_value_raises_when_applied(self):
        """Even with a scope that looks innocent, a rule that rewrites a state word or a boolean's text is refused at
        run time: `reason` holds a state word here, and rewriting it would equate two verdicts."""
        entry = {"id": "n1", "kind": "normaliser", "op": "mask-regex", "pattern": "fail:blank", "replace": "pass",
                 "fields": ["stdout.reason"], "decision": "C-22", "row": "P8-07", "reason": "r"}
        with self.assertRaises(schema.CaseRefused) as cm:
            compare.normalise({"stdout": {"reason": "fail:blank"}}, (), [entry])
        self.assertEqual(cm.exception.code, "normaliser-touches-exact")
        self.assertEqual(compare.normalise({"stdout": {"reason": "some text"}}, (), [entry]), {"stdout": {"reason": "some text"}})

    def test_the_private_root_replacement_is_held_to_the_same_rule(self):
        with self.assertRaises(schema.CaseRefused):
            compare.normalise({"stdout": {"state": "/tmp/conf-x/a"}}, [("/tmp/conf-x", "$TMP")], [])
        self.assertEqual(compare.normalise({"stdout": {"sessions_state": "/tmp/conf-x/a"}}, [("/tmp/conf-x", "$TMP")], []),
                         {"stdout": {"sessions_state": "$TMP/a"}})

    def test_an_allowed_entry_naming_an_exact_field_is_refused(self):
        for name in ("verdict", "state", "arm", "exit", "count", "code", "tool", "annotations", "description"):
            with self.subTest(field=name):
                entry = {"id": "r1", "kind": "rule", "rule": "free-text", "fields": ["stdout.%s" % name], "decision": "D-4",
                         "row": "P8-07", "reason": "r"}
                doc = "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [entry]}) + "\n```\n"
                with self.assertRaises(schema.CaseRefused) as cm:
                    schema.parse_allowed(doc)
                self.assertEqual(cm.exception.code, "bad-allowed-entry")

    def test_the_committed_file_contains_no_entry_that_reaches_an_exact_field(self):
        """P8-14 re-runs this: no entry or normaliser names an Exact field."""
        entries = schema.load_allowed()
        self.assertGreaterEqual(len(entries), 13)
        for e in entries:
            for f in e["fields"]:
                self.assertFalse(schema.is_exact_name(schema.leaf_name(f)), "%s names %s" % (e["id"], f))

    def test_the_committed_normalisers_leave_every_vocabulary_word_alone(self):
        """Run the real normalisers over every state, verdict and success word in the contract: none changes."""
        entries = schema.load_allowed()
        tree = {"stdout": {"reason": sorted(schema.vocabulary())[0], "gaps": [{"why": w} for w in sorted(schema.vocabulary())]}}
        out = compare.normalise({"stdout": {"reason": "pass"}}, (), entries)
        self.assertEqual(out, {"stdout": {"reason": "pass"}})
        for w in schema.vocabulary():
            self.assertEqual(compare.normalise({"stdout": {"reason": w}}, (), entries), {"stdout": {"reason": w}})
        del tree


# ---------------------------------------------------------------------------
# rule 2: a non-Exact field is widened only through ALLOWED-DIFFERENCES.md
# ---------------------------------------------------------------------------
class TestAllowedDifferences(unittest.TestCase):
    def test_widening_a_field_with_no_entry_is_refused(self):
        for rule in (WEAKER[0], WEAKER[1], WEAKER[2], WEAKER[3], WEAKER[4], WEAKER[5]):
            with self.subTest(rule=rule["rule"]):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"stdout.flavour": rule})
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_the_same_widening_is_accepted_once_an_entry_covers_it(self):
        entries = schema.load_allowed() + [{"id": "flavour", "kind": "rule", "rule": "range", "fields": ["**.flavour"],
                                           "decision": "D-4", "row": "P8-07", "reason": "r"}]
        doc = {"id": "c1", "face": "cli", "owner": "P8-22", "argv": ["x"],
               "expect": {"stdout.flavour": {"rule": "range", "min": 0, "max": 1}}}
        self.assertEqual(schema.validate_case(doc, entries)["expect"]["stdout.flavour"]["max"], 1)
        with self.assertRaises(schema.CaseRefused):   # an entry for another rule does not cover this one
            schema.validate_case(dict(doc, expect={"stdout.flavour": {"rule": "free-text"}}), entries)

    def test_the_comparator_obeys_an_entry_only_where_one_covers_the_field(self):
        """No entry: the comparator compares exactly even when the (hand-built) case declares a range."""
        c = case()
        c["expect"] = {"stdout.flavour": {"rule": "range", "min": 0, "max": 9}}
        g, a = {"stdout": {"flavour": 1.0}}, {"stdout": {"flavour": 2.0}}
        self.assertTrue(compare.compare(c, g, a, []))
        with_entry = [{"id": "f", "kind": "rule", "rule": "range", "fields": ["**.flavour"], "decision": "D-4", "row": "P8-07",
                       "reason": "r"}]
        self.assertEqual(compare.compare(c, g, a, with_entry), [])

    def test_a_when_condition_gates_the_relaxation(self):
        """C-21: the reason may be reworded ONLY while the arm is refused:no-browser; with any other arm it is exact."""
        entries = schema.load_allowed()
        c = case(expect={"stdout.reason": {"rule": "free-text"}})
        nb = {"stdout": {"arm": "refused:no-browser", "reason": "chrome-headless-shell not installed"}}
        nb2 = {"stdout": {"arm": "refused:no-browser", "reason": "no browser, run iris browser install"}}
        self.assertEqual(compare.compare(c, nb, nb2, entries), [])
        other = {"stdout": {"arm": "refused:scheme", "reason": "a"}}
        other2 = {"stdout": {"arm": "refused:scheme", "reason": "b"}}
        self.assertTrue(compare.compare(c, other, other2, entries))
        mixed = {"stdout": {"arm": "refused:scheme", "reason": "b"}}
        self.assertTrue(compare.compare(c, nb, mixed, entries))

    def test_the_no_browser_wording_entry_masks_three_exact_sentences_and_a_mutant_reason_still_fails(self):
        """C-21, P8-32: a case that declares NOTHING for the reason fields compares them Exact after the mask, so only the three sentences are equated."""
        entries = schema.load_allowed()
        c = case()

        def tree(reason, arm="refused:no-browser"):
            return {"stdout": {"arm": arm, "reason": reason, "preflight": {"ok": False, "reason": reason}}}

        def diffs(golden_reason, actual_reason, arm="refused:no-browser"):
            g = compare.normalise(tree(golden_reason, arm), (), entries)
            a = compare.normalise(tree(actual_reason, arm), (), entries)
            return compare.compare(c, g, a, entries)

        python = "chrome-headless-shell not installed"
        for rust in (python, python + "; run: iris browser install",
                     python + ": IRIS_CHROME=/nonexistent, and iris cannot see anything there"):
            self.assertEqual(diffs(python, rust), [], rust)
        for mutant in ("looks fine", "", python + " and the page looks fine", python + "; run: iris browser install; ok", "x" + python,
                       python + ": IRIS_CHROME=/a\nb, and iris cannot see anything there", python.upper(),
                       "chrome-headless-shell not installed; run: iris browser install\n"):
            found = diffs(python, mutant)
            self.assertEqual(sorted(d["path"] for d in found), ["stdout.preflight.reason", "stdout.reason"], repr(mutant))
        # the mask holds only while the arm is `refused:no-browser` on both sides: another arm is exact
        self.assertTrue(diffs(python, python + "; run: iris browser install", arm="refused:scheme"))

    def test_the_leading_state_token_of_a_reworded_text_stays_exact(self):
        entries = schema.load_allowed()
        c = case(expect={"stdout.reason": {"rule": "free-text"}})
        g = {"stdout": {"arm": "refused:no-browser", "reason": "refused:no-browser: gone"}}
        a = {"stdout": {"arm": "refused:no-browser", "reason": "refused:scheme: gone"}}
        self.assertTrue(compare.compare(c, g, a, entries))
        self.assertEqual(compare.compare(c, g, {"stdout": {"arm": "refused:no-browser", "reason": "refused:no-browser: new words"}},
                                         entries), [])

    def test_json_parsing_needs_the_json_formatting_entry(self):
        entries = [e for e in schema.load_allowed() if e.get("rule") != "parsed-json"]
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case({"id": "c1", "face": "cli", "owner": "P8-22", "argv": [], "parse": {"stdout": "json"}}, entries)
        self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_the_file_carries_the_entries_the_spec_names(self):
        entries = {e["id"]: e for e in schema.load_allowed()}
        for decision in ("D-4", "C-19", "C-20", "C-21", "C-22"):
            self.assertTrue([e for e in entries.values() if e["decision"] == decision], decision)
        for must in ("json-formatting", "mcp-error-type-names", "not-text-spelling", "argparse-usage-wording", "iris-version",
                     "mcp-ping-wait", "server-busy-marks", "no-browser-reason"):
            self.assertIn(must, entries)
        for e in entries.values():
            self.assertRegex(e["decision"], r"^(D|C)-\d+[a-z]?$")
            self.assertRegex(e["row"], r"^P8-\d\d[a-z]?$")
            self.assertTrue(e["reason"])

    def test_the_table_and_the_json_block_list_the_same_ids(self):
        with open(schema.ALLOWED_PATH, encoding="utf-8") as fh:
            text = fh.read()
        table = set(re.findall(r"^\| `([a-z0-9-]+)` \|", text, re.M))
        self.assertEqual(table, {e["id"] for e in schema.load_allowed()})

    # The decisions the port's decision record held when it left the repository (its D- and C- rows). An entry cites one of them: a typo or an invented
    # id ("D-99") is refused here, and a new decision is added to this set in the change that cites it.
    KNOWN_DECISIONS = frozenset((
        "C-1", "C-2", "C-3", "C-4", "C-5", "C-6", "C-7", "C-8", "C-9", "C-10", "C-11", "C-12", "C-13", "C-14", "C-15", "C-16", "C-17", "C-18",
        "C-19", "C-20", "C-21", "C-22", "C-23", "C-24", "C-25", "C-26", "C-27", "C-28", "C-29", "C-30", "C-31", "C-32", "C-33", "C-34", "C-35",
        "C-36", "C-37", "D-1", "D-2", "D-3", "D-4", "D-5", "D-6", "D-7", "D-8", "D-9", "D-10", "D-10a", "D-11", "D-12", "D-12a", "D-12b", "D-13",
        "D-14", "D-14a", "D-14b", "D-14c", "D-14d", "D-14e", "D-15", "D-16", "D-17", "D-17a", "D-18", "D-19", "D-20", "D-20a", "D-21", "D-21a",
        "D-21b", "D-22", "D-23", "D-24",
    ))

    def test_the_decisions_the_entries_cite_are_decisions_the_port_recorded(self):
        for e in schema.load_allowed():
            self.assertIn(e["decision"], self.KNOWN_DECISIONS, "%s cites %s" % (e["id"], e["decision"]))

    def test_the_file_must_hold_exactly_one_block(self):
        for text in ("no block", "```json allowed-differences\n{\"format\":1,\"entries\":[]}\n```\n" * 2):
            with self.assertRaises(schema.CaseRefused):
                schema.parse_allowed(text)

    def test_the_comparator_reads_no_other_source_of_relaxation(self):
        """There is one reader of relaxations: `schema.load_allowed`, from ALLOWED_PATH. The comparator and the
        normaliser never open a file, and the runner reads only goldens, the census and the stamp log."""
        for name in ("compare.py", "pngprobe.py"):
            with open(os.path.join(REPO, "conformance", "harness", name), encoding="utf-8") as fh:
                self.assertNotRegex(fh.read(), r"\bopen\(|os\.environ|getenv", name)
        with open(os.path.join(REPO, "conformance", "harness", "suite.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("ALLOWED", src.replace("schema.load_allowed", ""))


# ---------------------------------------------------------------------------
# D-17 and D-17a (P8-46): the Rust live take reads frames on a thread, so three counters of the frozen Python's deferral queue
# read 0 and one re-raise counter reads once where the Python counted a back navigation twice. The owner ruled narrow entries.
# ---------------------------------------------------------------------------
LT = "messages[*].payload."
D17_FIELDS = [LT + "pump.deferral.events_replayed", LT + "pump.deferral.high_water_bytes", LT + "pump.frames.after_cap"]
D17A_FIELD = LT + "camera.shield.history_reraised"
D17A_CASE = "bt-ls5-key-foreground-timer-control"


def _live_answer(replayed, high_water, after_cap, queued, busy_calls, reraised=1, at=4):
    """The `messages` of a live take's answers, as the harness holds them: one entry per call, the stop answer at `at`."""
    msg = [{"payload": {}} for _ in range(at + 1)]
    msg[at] = {"payload": {"pump": {"deferral": {"events_replayed": replayed, "high_water_bytes": high_water, "events_queued": queued,
                                                 "events_waiting": 0, "cap_bytes": 4194304, "frozen_s": 0.0},
                                    "frames": {"after_cap": after_cap, "after_stop": 0}},
                           "camera": {"server_busy": {"calls": busy_calls, "host_seconds": 0.0},
                                      "shield": {"history_reraised": reraised}}}}
    return {"messages": msg}


class TestTheLiveTakeEntriesOfD17(unittest.TestCase):
    """The entries bite on the fields they name and on no neighbour (C-18: an Exact field is never relaxed beyond what a ruling names)."""

    def entry(self, ident):
        return {e["id"]: e for e in schema.load_allowed()}[ident]

    def only(self, *idents):
        return [self.entry(i) for i in idents]

    def d17(self):
        return [e for e in schema.load_allowed() if e["decision"] == "D-17"]

    def d17a(self):
        return [e for e in schema.load_allowed() if e["decision"] == "D-17a"]

    def live_case(self, entries, ident="bt-live-x", **ranges):
        doc = {"id": ident, "face": "cli", "owner": "P8-46", "argv": ["x"], "parse": {"stdout": "json"}, "expect": ranges}
        return schema.validate_case(doc, entries)

    def test_there_is_one_entry_under_d17_and_it_names_exactly_the_three_fields(self):
        found = self.d17()
        self.assertEqual(len(found), 1, [e["id"] for e in found])
        e = found[0]
        self.assertEqual((e["kind"], e["rule"], e["row"]), ("rule", "range", "P8-46"))
        self.assertEqual(sorted(e["fields"]), sorted(D17_FIELDS))
        self.assertNotIn("cases", e)

    def test_there_is_one_entry_under_d17a_and_it_names_one_field_and_one_case(self):
        found = self.d17a()
        self.assertEqual(len(found), 1, [e["id"] for e in found])
        e = found[0]
        self.assertEqual((e["kind"], e["rule"], e["row"]), ("rule", "range", "P8-46"))
        self.assertEqual(e["fields"], [D17A_FIELD])
        self.assertEqual(e["cases"], [D17A_CASE])

    def test_the_d17_entry_alone_covers_the_three_fields_and_no_neighbour(self):
        alone = self.d17()
        for f in D17_FIELDS:
            with self.subTest(field=f):
                self.assertEqual([e["id"] for e in schema.covering_entries(alone, "range", f)], [alone[0]["id"]])
        for neighbour in ("pump.deferral.events_queued", "pump.deferral.events_waiting", "pump.deferral.cap_bytes",
                          "pump.deferral.frozen_s", "pump.deferral.deferral_capped", "pump.deferral.capped_now",
                          "camera.server_busy.calls", "camera.server_busy.host_seconds", "camera.server_busy.marks_failed",
                          "pump.frames.after_stop", "pump.frames.between_calls", "pump.frames.during_calls"):
            with self.subTest(neighbour=neighbour):
                self.assertEqual(schema.covering_entries(alone, "range", LT + neighbour), [])
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.live_case(alone, **{LT + neighbour: {"rule": "range", "min": 0, "max": 9}})
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_the_same_diff_on_a_neighbour_still_reads_different(self):
        """Golden says 5, the Rust says 0, on four fields: the three named ones read equal, `events_queued` and `server_busy.calls` do not."""
        cap = 13 * (4 << 20)
        c = self.live_case(schema.load_allowed(), **{
            D17_FIELDS[0]: {"rule": "range", "min": 0, "max": cap}, D17_FIELDS[1]: {"rule": "range", "min": 0, "max": 4 << 20},
            D17_FIELDS[2]: {"rule": "range", "min": 0, "max": 100000}})
        g = _live_answer(replayed=5, high_water=1180, after_cap=3, queued=5, busy_calls=2)
        a = _live_answer(replayed=0, high_water=0, after_cap=1, queued=0, busy_calls=0)
        diffs = compare.compare(c, g, a, schema.load_allowed())
        self.assertEqual(sorted(d["path"] for d in diffs),
                         ["messages[4].payload.camera.server_busy.calls", "messages[4].payload.pump.deferral.events_queued"], diffs)
        # the control: the neighbours equal, and the three ranged fields are the only difference, which reads equal
        a2 = _live_answer(replayed=0, high_water=0, after_cap=1, queued=5, busy_calls=2)
        self.assertEqual(compare.compare(c, g, a2, schema.load_allowed()), [])

    def test_a_ranged_field_outside_the_declared_cap_still_reads_different(self):
        c = self.live_case(schema.load_allowed(), **{D17_FIELDS[2]: {"rule": "range", "min": 0, "max": 2}})
        g = _live_answer(5, 1180, 3, 5, 2)
        entries = schema.load_allowed()
        self.assertEqual(compare.compare(c, g, _live_answer(5, 1180, 2, 5, 2), entries), [])
        for got in (3, 9):
            with self.subTest(got=got):
                self.assertEqual([d["path"] for d in compare.compare(c, g, _live_answer(5, 1180, got, 5, 2), entries)],
                                 ["messages[4].payload.pump.frames.after_cap"])

    def test_the_d17a_range_is_the_one_cases_alone(self):
        entries = schema.load_allowed()
        ok = self.live_case(entries, D17A_CASE, **{D17A_FIELD: {"rule": "range", "min": 1, "max": 2}})
        self.assertEqual(ok["expect"][D17A_FIELD]["max"], 2)
        for other in ("bt-ls5-key-b-navigates-by-link", "bt-live-x", D17A_CASE + "-2"):
            with self.subTest(case=other):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.live_case(entries, other, **{D17A_FIELD: {"rule": "range", "min": 1, "max": 2}})
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_the_comparator_holds_the_d17a_scope_too(self):
        """A hand-built case that declares the range under another id (it skipped the loader) is compared exactly."""
        entries = schema.load_allowed()
        g, a = _live_answer(5, 1180, 3, 5, 2, reraised=2), _live_answer(5, 1180, 3, 5, 2, reraised=1)
        mine = self.live_case(entries, D17A_CASE, **{D17A_FIELD: {"rule": "range", "min": 1, "max": 2}})
        self.assertEqual(compare.compare(mine, g, a, entries), [])
        stranger = dict(mine, id="bt-ls5-another-case")
        self.assertEqual([d["path"] for d in compare.compare(stranger, g, a, entries)], ["messages[4].payload.camera.shield.history_reraised"])
        # inside the case, the range is a floor of 1 and a cap of 2: no re-raise at all, or three, is DIFFERENT
        for got in (0, 3):
            with self.subTest(got=got):
                self.assertTrue(compare.compare(mine, g, _live_answer(5, 1180, 3, 5, 2, reraised=got), entries))

    def test_a_case_with_no_d17a_range_compares_the_counter_exactly(self):
        c = self.live_case(schema.load_allowed(), "bt-ls5-key-b-navigates-by-link")
        diffs = compare.compare(c, _live_answer(5, 1, 0, 5, 2, reraised=2), _live_answer(5, 1, 0, 5, 2, reraised=1), schema.load_allowed())
        self.assertEqual([d["path"] for d in diffs], ["messages[4].payload.camera.shield.history_reraised"])

    def test_a_scope_that_is_not_a_list_of_case_ids_is_refused(self):
        base = {"id": "x-entry", "kind": "rule", "rule": "range", "fields": ["**.flavour"], "decision": "D-17a", "row": "P8-46", "reason": "r"}
        for bad in ([], "bt-a", [""], ["Bad Id"], ["bt-a", "bt-a"], [1], {"bt-a": 1}):
            with self.subTest(cases=bad):
                text = "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [dict(base, cases=bad)]}) + "\n```"
                with self.assertRaises(schema.CaseRefused) as cm:
                    schema.parse_allowed(text)
                self.assertEqual(cm.exception.code, "bad-allowed-entry")
        text = "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [dict(base, cases=["bt-a"])]}) + "\n```"
        self.assertEqual(schema.parse_allowed(text)[0]["cases"], ["bt-a"])


class TestD17AgainstTheCommittedCases(unittest.TestCase):
    """D-17 as corrected on 2026-12-11, held against every committed P8-46 case and the committed entries (review round 1 of
    P8-46: the class above checks the D-17 entry alone, and passed while older D-4 ranges covered fields D-17 called Exact).
    Exact: no entry covers the field in any case. Ranged: only the named entries may cover it."""

    EXACT = ("pump.deferral.cap_bytes", "pump.deferral.deferral_capped", "pump.deferral.capped_now", "pump.deferral.frozen_s",
             "camera.server_busy.calls", "camera.server_busy.marks_failed")
    RANGED_BY = {
        "pump.deferral.events_queued": {"range-take-measures"},
        "pump.deferral.events_waiting": {"range-take-measures"},
        "pump.deferral.high_water_bytes": {"range-take-measures", "range-live-take-single-reader"},
        "pump.deferral.events_replayed": {"range-take-measures", "range-live-take-single-reader"},
        "pump.frames.after_cap": {"range-live-take-single-reader"},
        "camera.server_busy.host_seconds": {"range-take-follow"},       # a D-4 clock reading since P8-10
    }

    @staticmethod
    def _covering(case, entries, path):
        full = "messages[3].payload." + path
        for pattern, rule in case["expect"].items():
            if schema.path_matches(pattern, full):
                return {e["id"] for e in schema.covering_entries(entries, rule["rule"], pattern, case["id"])}
        return set()

    def _cases(self):
        entries = schema.load_allowed()
        cases = [c for c in schema.load_cases(entries=entries) if c["owner"] == "P8-46"]
        self.assertGreater(len(cases), 100)
        return entries, cases

    def test_the_fields_d17_keeps_exact_are_covered_by_no_entry_in_any_case(self):
        entries, cases = self._cases()
        for c in cases:
            for p in self.EXACT:
                with self.subTest(case=c["id"], field=p):
                    self.assertEqual(self._covering(c, entries, p), set())

    def test_the_ranged_fields_are_covered_only_by_the_entries_named_for_them(self):
        entries, cases = self._cases()
        for c in cases:
            for p, ok in self.RANGED_BY.items():
                with self.subTest(case=c["id"], field=p):
                    self.assertLessEqual(self._covering(c, entries, p), ok)


class TestTheLs5CaseBindsEachTabApart(unittest.TestCase):
    """`bt-ls5-sticky-on-a-stays-across-a-switch-until-a-navigation` acts in tab A (two nodes, each read twice: messages 5 and 7) and in tab B
    (one node, read twice: message 11). Two renderers number nodes from their own counters, so tab B's id equals one of tab A's by chance;
    the case binds tab B's ids as `node_b`, and what it holds is the pattern INSIDE each document. Held against the committed case and golden."""

    CID = "bt-ls5-sticky-on-a-stays-across-a-switch-until-a-navigation"

    def _fixture(self):
        entries = schema.load_allowed()
        c = [x for x in schema.load_cases(entries=entries) if x["id"] == self.CID][0]
        g = suite.read_golden(c)["observed"]
        return entries, c, g

    @staticmethod
    def _ids(tree):
        out = []
        for i in (5, 7, 11):
            p = tree["messages"][i]["payload"]
            out.append((p["actionable"]["ref"], p["ref"]))
        return out

    def test_the_case_declares_tab_b_apart_and_the_golden_has_the_shape_the_names_assume(self):
        _, c, g = self._fixture()
        self.assertEqual(c["expect"]["messages[11].payload**.backend_node_id"], {"rule": "bind", "name": "node_b"})
        self.assertEqual(c["expect"]["messages[*].payload**.backend_node_id"], {"rule": "bind", "name": "node"})
        ids = [[r["backend_node_id"] for r in pair] for pair in self._ids(g)]
        self.assertEqual([len(set(p)) for p in ids], [1, 1, 1])                       # each node is read twice and is one id
        self.assertEqual(len({p[0] for p in ids[:2]}), 2)                              # tab A's two nodes are two ids
        found = [m for m in range(len(g["messages"])) if "backend_node_id" in json.dumps(g["messages"][m])]
        self.assertEqual(found, [5, 7, 11])                                            # no other message holds one

    def test_a_tab_b_id_that_equals_a_tab_a_id_by_chance_is_equal_and_its_own_inconsistency_is_not(self):
        import copy
        entries, c, g = self._fixture()
        self.assertEqual(compare.compare(c, g, g, entries), [])
        # this run's own ids, tab B's equal to tab A's second node (the chance of the field)
        a = copy.deepcopy(g)
        for i, v in ((5, 4001), (7, 4002), (11, 4002)):
            self._set(a, i, v, v)
        self.assertEqual(compare.compare(c, g, a, entries), [])
        # ... or equal to tab A's first
        a = copy.deepcopy(g)
        for i, v in ((5, 4001), (7, 4002), (11, 4001)):
            self._set(a, i, v, v)
        self.assertEqual(compare.compare(c, g, a, entries), [])
        # tab B's own two reads of one node disagree: a difference, under the second name
        a = copy.deepcopy(g)
        for i, v in ((5, 4001), (7, 4002)):
            self._set(a, i, v, v)
        self._set(a, 11, 4003, 4004)
        diffs = compare.compare(c, g, a, entries)
        self.assertEqual([d["rule"] for d in diffs], ["bind"])
        self.assertIn("'node_b'", diffs[0]["why"])
        # tab A's two nodes read as one id: a difference, under the first name
        a = copy.deepcopy(g)
        for i, v in ((5, 4001), (7, 4001), (11, 4002)):
            self._set(a, i, v, v)
        diffs = compare.compare(c, g, a, entries)
        self.assertEqual([d["rule"] for d in diffs], ["bind"])
        self.assertIn("'node'", diffs[0]["why"])

    @staticmethod
    def _set(tree, i, first, second):
        p = tree["messages"][i]["payload"]
        p["actionable"]["ref"]["backend_node_id"] = first
        p["ref"]["backend_node_id"] = second
        return tree


# ---------------------------------------------------------------------------
# the four field classes: one planted difference each is caught, and the same setup without it is equal
# ---------------------------------------------------------------------------
class TestFieldClasses(Base):
    def test_exact_a_planted_verdict_difference_is_caught_end_to_end(self):
        c = case()
        rec, rep = self.record_replay(c, {"stdout": answer()}, {"stdout": answer(verdict="unverified", arm="unverified:unsettled")})
        self.assertTrue(rec["ok"], suite.render(rec))
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["counts"], {"different": 1})
        self.assertIn("stdout.verdict", [d["path"] for d in rep["reports"][0]["diffs"]])
        rec2, same = self.record_replay(c, {"stdout": answer()}, {"stdout": answer()})
        self.assertTrue(same["ok"], suite.render(same))

    def test_exact_a_planted_key_set_count_and_exit_difference_are_caught(self):
        c = case()
        base = json.loads(answer())
        for planted in (dict(base, extra=1), {k: v for k, v in base.items() if k != "note"}, dict(base, n=4)):
            with self.subTest(planted=sorted(set(planted) ^ set(base)) or "n"):
                _, rep = self.record_replay(c, {"stdout": answer()}, {"stdout": json.dumps(planted)})
                self.assertFalse(rep["ok"])
        _, rep = self.record_replay(c, {"stdout": answer()}, {"stdout": answer(), "exit": 1})
        self.assertFalse(rep["ok"])
        self.assertIn("exit", [d["path"] for d in rep["reports"][0]["diffs"]])

    def test_bind_a_value_that_recurs_differently_is_caught(self):
        c = case(expect={"stdout.rows[*].pid": {"rule": "bind", "name": "pid"}})
        g = {"stdout": {"rows": [{"pid": 11}, {"pid": 11}, {"pid": 12}]}}
        entries = schema.load_allowed()
        # different values, same pattern of recurrence: equal (a pid changes between runs)
        self.assertEqual(compare.compare(c, g, {"stdout": {"rows": [{"pid": 50}, {"pid": 50}, {"pid": 51}]}}, entries), [])
        # planted: the second occurrence stopped recurring
        diffs = compare.compare(c, g, {"stdout": {"rows": [{"pid": 50}, {"pid": 51}, {"pid": 52}]}}, entries)
        self.assertEqual([d["rule"] for d in diffs], ["bind"])
        # planted: everything collapsed to one value
        self.assertTrue(compare.compare(c, g, {"stdout": {"rows": [{"pid": 7}, {"pid": 7}, {"pid": 7}]}}, entries))
        # a bound value of the wrong type is not a pid
        self.assertTrue(compare.compare(c, g, {"stdout": {"rows": [{"pid": "a"}, {"pid": "a"}, {"pid": "b"}]}}, entries))

    def test_bind_each_document_binds_under_its_own_name_and_an_id_that_collides_across_documents_is_no_difference(self):
        # Two documents (two tabs, two renderers) of one run. Node ids come from a counter per renderer, so an id of document 1 can equal one of
        # document 0 by chance. The golden's ids: document 0 has two nodes acted on twice each (16, 16, 13, 13), document 1 one node (12, 12).
        keys = {"stdout.docs[*].acts[*].backend_node_id": {"rule": "bind", "name": "node"},
                "stdout.docs[1].acts[*].backend_node_id": {"rule": "bind", "name": "node_b"}}
        c = case(expect=keys)

        def run(*ids):
            return {"stdout": {"docs": [{"acts": [{"backend_node_id": i} for i in ids[:4]]}, {"acts": [{"backend_node_id": i} for i in ids[4:]]}]}}
        entries = schema.load_allowed()
        g = run(16, 16, 13, 13, 12, 12)
        self.assertEqual(compare.compare(c, g, run(16, 16, 13, 13, 12, 12), entries), [])
        self.assertEqual(compare.compare(c, g, run(40, 40, 41, 41, 77, 77), entries), [])      # every id is this run's own
        # the chance of the field: document 1's id is document 0's second one. One name for both documents called that a difference
        # (golden pattern [0, 0, 1, 1, 2, 2], actual [0, 0, 1, 1, 1, 1]); a document of its own name does not
        self.assertEqual(compare.compare(c, g, run(40, 40, 41, 41, 41, 41), entries), [])
        self.assertEqual(compare.compare(c, g, run(40, 40, 41, 41, 40, 40), entries), [])
        shared = case(expect={"stdout.docs[*].acts[*].backend_node_id": {"rule": "bind", "name": "node"}})
        diffs = compare.compare(shared, g, run(40, 40, 41, 41, 41, 41), entries)
        self.assertEqual([d["rule"] for d in diffs], ["bind"])
        self.assertIn("golden pattern [0, 0, 1, 1, 2, 2], actual pattern [0, 0, 1, 1, 1, 1]", diffs[0]["why"])

    def test_bind_an_inequality_inside_one_document_is_still_a_difference_under_a_bind_per_document(self):
        keys = {"stdout.docs[*].acts[*].backend_node_id": {"rule": "bind", "name": "node"},
                "stdout.docs[1].acts[*].backend_node_id": {"rule": "bind", "name": "node_b"}}
        c = case(expect=keys)

        def run(*ids):
            return {"stdout": {"docs": [{"acts": [{"backend_node_id": i} for i in ids[:4]]}, {"acts": [{"backend_node_id": i} for i in ids[4:]]}]}}
        entries = schema.load_allowed()
        g = run(16, 16, 13, 13, 12, 12)
        # document 1's second occurrence is not its first: the golden held one node twice
        diffs = compare.compare(c, g, run(40, 40, 41, 41, 77, 78), entries)
        self.assertEqual([(d["rule"], d["path"]) for d in diffs], [("bind", "stdout.docs[1].acts[1].backend_node_id")])
        self.assertIn("bound value 'node_b' recurs differently", diffs[0]["why"])
        # document 0's two nodes collapsed into one: still caught, and by the first name
        diffs = compare.compare(c, g, run(40, 40, 40, 40, 77, 77), entries)
        self.assertEqual([(d["rule"], d["path"]) for d in diffs], [("bind", "stdout.docs[0].acts[2].backend_node_id")])
        self.assertIn("bound value 'node' recurs differently", diffs[0]["why"])
        # document 0's first node split in two
        self.assertEqual([d["rule"] for d in compare.compare(c, g, run(40, 41, 42, 42, 77, 77), entries)], ["bind"])
        # a document 1 value of the wrong type is not a node id, whatever name it is bound under
        self.assertTrue(compare.compare(c, g, run(40, 40, 41, 41, "a", "a"), entries))

    def test_bind_only_a_bind_key_with_a_concrete_index_outranks_its_star_key(self):
        # the narrow reading, held so a wider one is a decision: a key naming `[1]` beside the same key with `[*]` governs `rows[1]` only for a bind
        # beside a bind. Any other pair keeps the first match, which is how every case written before this was judged (four committed
        # `bt-lsr-*-opted` cases hold a `messages[9]` range beside a looser `messages[*]` one, and the looser one has always governed).
        entries = schema.load_allowed()
        c = case(expect={"stdout.rows[*].elapsed": {"rule": "range", "min": 0, "max": 9}, "stdout.rows[1].elapsed": {"rule": "range", "min": 0, "max": 1}})
        g = {"stdout": {"rows": [{"elapsed": 1}, {"elapsed": 1}]}}
        self.assertEqual(compare.compare(c, g, {"stdout": {"rows": [{"elapsed": 5}, {"elapsed": 5}]}}, entries), [])
        # a bind key that is NOT the same key with an index (another shape) never outranks: the first match governs
        c = case(expect={"stdout.rows[*].pid": {"rule": "bind", "name": "pid"}, "stdout**.pid": {"rule": "bind", "name": "other"}})
        g = {"stdout": {"rows": [{"pid": 5}, {"pid": 5}]}}
        self.assertEqual([d["rule"] for d in compare.compare(c, g, {"stdout": {"rows": [{"pid": 50}, {"pid": 51}]}}, entries)], ["bind"])
        # and a more specific bind key that is declared FIRST is, as ever, the first match
        c = case(expect={"stdout.rows[1].pid": {"rule": "bind", "name": "one"}, "stdout.rows[*].pid": {"rule": "bind", "name": "pid"}})
        g = {"stdout": {"rows": [{"pid": 5}, {"pid": 6}, {"pid": 5}]}}
        self.assertEqual(compare.compare(c, g, {"stdout": {"rows": [{"pid": 50}, {"pid": 60}, {"pid": 50}]}}, entries), [])
        self.assertEqual([d["rule"] for d in compare.compare(c, g, {"stdout": {"rows": [{"pid": 50}, {"pid": 60}, {"pid": 60}]}}, entries)], ["bind"])

    def test_index_specialises_reads_only_a_concrete_index_in_place_of_a_star_index(self):
        yes = [("messages[11].payload**.backend_node_id", "messages[*].payload**.backend_node_id"),
               ("a[0].b[3].c", "a[*].b[*].c"), ("a[0].b[*].c", "a[*].b[*].c")]
        no = [("messages[*].payload**.x", "messages[*].payload**.x"),                  # the same key
              ("messages[*].payload**.x", "messages[11].payload**.x"),                  # the other way round
              ("messages[11].payload.x", "messages[*].payload**.x"),                    # a `**` narrowed too
              ("messages[11].payload**.y", "messages[*].payload**.x"),                  # another name
              ("messages[11].a[*].x", "messages[*].a[2].x"), ("a[1].b", "a[*].b[*]"), ("a.b", "a[*].b")]
        for specific, general in yes:
            self.assertTrue(schema.index_specialises(specific, general), (specific, general))
        for specific, general in no:
            self.assertFalse(schema.index_specialises(specific, general), (specific, general))

    def test_range_a_value_outside_the_declared_cap_is_caught_and_the_range_is_not_the_recording(self):
        c = case(expect={"stdout.duration_s": {"rule": "range", "min": 0, "max": 5}})
        entries = schema.load_allowed()
        g = {"stdout": {"duration_s": 1.2}}
        self.assertEqual(compare.compare(c, g, {"stdout": {"duration_s": 4.9}}, entries), [])   # far from the recording
        self.assertEqual([d["rule"] for d in compare.compare(c, g, {"stdout": {"duration_s": 5.5}}, entries)], ["range"])
        self.assertTrue(compare.compare(c, g, {"stdout": {"duration_s": -0.1}}, entries))
        self.assertTrue(compare.compare(c, g, {"stdout": {"duration_s": float("inf")}}, entries))
        self.assertTrue(compare.compare(c, g, {"stdout": {"duration_s": None}}, entries))
        self.assertTrue(compare.compare(c, g, {"stdout": {"duration_s": "3"}}, entries))

    def test_range_without_a_declared_bound_is_refused(self):
        for rule in ({"rule": "range"}, {"rule": "range", "min": float("nan")}, {"rule": "range", "min": 5, "max": 1},
                     {"rule": "range", "max": float("inf")}):
            with self.subTest(rule=rule):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"stdout.duration_s": rule})
                self.assertEqual(cm.exception.code, "bad-rule")

    def test_property_a_planted_colour_difference_is_caught(self):
        c = case(expect={"files.shot_png.dominant": {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 8}})
        entries = schema.load_allowed()
        g = {"files": {"shot_png": {"dominant": "#00c800"}}}
        self.assertEqual(compare.compare(c, g, {"files": {"shot_png": {"dominant": "#00c403"}}}, entries), [])
        self.assertEqual([d["rule"] for d in compare.compare(c, g, {"files": {"shot_png": {"dominant": "#c80000"}}}, entries)],
                         ["property"])
        self.assertTrue(compare.compare(c, g, {"files": {"shot_png": {"dominant": None}}}, entries))

    def test_property_a_png_is_read_by_its_pixels_and_never_by_bytes(self):
        green = pngprobe.make_png(8, 4, (0, 200, 0))
        red = pngprobe.make_png(8, 4, (200, 0, 0))
        p = pngprobe.probe(green)
        self.assertEqual((p["png"], p["width"], p["height"], p["decoded"], p["dominant"]), (True, 8, 4, True, "#00c800"))
        self.assertEqual(pngprobe.probe(red)["dominant"], "#c80000")
        self.assertEqual(pngprobe.probe(b"not a png")["png"], False)
        self.assertIsNone(pngprobe.probe(green[:40])["dominant"])    # a damaged one is not guessed at

    def test_property_end_to_end_a_stub_writes_a_png_of_the_wrong_colour(self):
        import base64
        c = case(expect={"files.out_png.dominant": {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 4}},
                 files={"must": [{"path": "$TMP/tmp/out.png", "name": "out_png", "kind": "png", "min_size": 20}]})
        good = base64.b64encode(pngprobe.make_png(4, 4, (0, 200, 0))).decode()
        bad = base64.b64encode(pngprobe.make_png(4, 4, (0, 0, 200))).decode()
        stub = Stub(self.tmp, stdout=answer(), write={"$TMPDIR/out.png": good})
        rec = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(rec["ok"], suite.render(rec))
        rep = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(rep["ok"], suite.render(rep))
        stub.set(stdout=answer(), write={"$TMPDIR/out.png": bad})
        rep2 = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertFalse(rep2["ok"])
        self.assertEqual([d["path"] for d in rep2["reports"][0]["diffs"]], ["files.out_png.dominant"])


# ---------------------------------------------------------------------------
# a case that is dropped, runs nothing, is killed or times out fails the run
# ---------------------------------------------------------------------------
class TestRunFailures(Base):
    def run_with(self, stub_cfg, **case_over):
        c = case(**case_over)
        stub = Stub(self.tmp, **stub_cfg)
        return rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens,
                               check_census=False, env_info={})

    def test_a_dropped_case_fails_the_run(self):
        cases = [case(id="c%d" % i) for i in range(4)]
        stub = Stub(self.tmp, stdout=answer())

        def run_fn(c, binary):
            if c["id"] == "c2":
                raise SystemExit("the worker died with this case")   # escapes the pool's `except Exception`
            return execute.run_case(c, binary)
        s = rs("record", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens,
                            check_census=False, env_info={}, run_fn=run_fn)
        self.assertFalse(s["ok"])
        self.assertEqual(s["selected"], 4)
        self.assertLess(s["ran"], s["selected"])
        dropped = [r for r in s["reports"] if any(f["code"] == "dropped" for f in r["reasons"])]
        self.assertTrue(dropped, suite.render(s))
        self.assertIn("c2", [r["id"] for r in dropped])

    def test_without_the_dropped_case_the_same_run_is_ok(self):
        cases = [case(id="c%d" % i) for i in range(4)]
        stub = Stub(self.tmp, stdout=answer())
        s = rs("record", cases, cases, binary=stub.path, workers=2, golden_root=self.goldens,
                            check_census=False, env_info={})
        self.assertTrue(s["ok"], suite.render(s))
        self.assertEqual((s["selected"], s["ran"]), (4, 4))

    def test_a_case_that_runs_nothing_fails(self):
        s = self.run_with({"stdout": "", "exit": 0})
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["ran-nothing"])

    def test_empty_json_stdout_is_ran_nothing_and_text_that_is_not_json_is_named(self):
        self.assertEqual(self.codes(self.run_with({"stdout": "   "})), ["ran-nothing"])
        self.assertEqual(self.codes(self.run_with({"stdout": "{not json"})), ["stdout-not-json"])

    def test_a_silent_case_may_print_nothing(self):
        s = self.run_with({"stdout": ""}, silent=True, parse={"stdout": "text"})
        self.assertTrue(s["ok"], suite.render(s))

    def test_a_killed_case_fails_with_a_named_signal(self):
        s = self.run_with({"kill_self": True})
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["killed:SIGKILL"])

    def test_a_timeout_fails_and_leaves_nothing_running(self):
        marker = "stub-sleeper-%d" % os.getpid()
        t0 = time.monotonic()
        s = self.run_with({"sleep": 30, "stdout": answer()}, timeout_s=1, argv=[marker])
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(self.codes(s), ["timeout"])
        time.sleep(0.2)
        left = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True).stdout.split()
        self.assertEqual(left, [], "the timed-out process group is gone")

    def test_a_binary_that_cannot_start_is_launch_failed(self):
        c = case()
        s = rs("record", [c], [c], binary=os.path.join(self.tmp, "nope"), workers=1, golden_root=self.goldens,
                            check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["launch-failed"])

    def test_nothing_selected_is_a_failure(self):
        s = rs("replay", [case()], [], workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["nothing-selected"])

    def test_a_case_count_that_narrowed_is_a_failure(self):
        c = case()
        stub = Stub(self.tmp, stdout=answer())
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        ok = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False,
                             env_info={}, expect_cases=1)
        bad = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False,
                              env_info={}, expect_cases=2)
        self.assertTrue(ok["ok"])
        self.assertIn("case-count", self.codes(bad))

    def test_a_flaky_case_is_never_recorded(self):
        c = case()
        stub = Stub(self.tmp, stdouts=[answer(), answer(verdict="unverified", arm="unverified:unsettled")])
        s = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["unstable"])
        self.assertIsNone(suite.read_golden(c, self.goldens))

    def test_a_missing_and_a_stale_golden_fail(self):
        c = case()
        stub = Stub(self.tmp, stdout=answer())
        s = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["no-golden"])
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        edited = case(note="the case changed")
        s2 = rs("replay", [edited], [edited], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False,
                             env_info={})
        self.assertEqual(self.codes(s2), ["stale-golden"])

    def test_a_golden_is_never_minted_from_a_rust_answer(self):
        s = self.run_with({"stdout": answer(), "stamp": "rust"})
        self.assertEqual(self.codes(s), ["golden-from-rust"])

    def test_the_serial_lane_runs_after_the_parallel_lane_alone(self):
        order = []
        cases = [case(id="p1"), case(id="p2"), case(id="s1", lane="serial"), case(id="s2", lane="serial")]

        def work(c):
            order.append(c["id"])
            return suite._report(c, "equal")
        suite.run_pool(cases, work, 2)
        self.assertEqual(set(order[:2]), {"p1", "p2"})
        self.assertEqual(order[2:], ["s1", "s2"])


# ---------------------------------------------------------------------------
# the census: a narrowed case set is a failure
# ---------------------------------------------------------------------------
class TestCensus(Base):
    def test_a_case_missing_from_disk_is_a_failure_and_an_addition_is_visible(self):
        cs = [case(id="a1"), case(id="a2"), case(id="a3", owner="P8-21")]
        census = {"owners": suite.census_of(cs)}
        self.assertEqual(suite.census_problems(cs, census), [])
        narrowed = suite.census_problems(cs[:2], census)
        self.assertEqual([p[0] for p in narrowed], ["census-narrowed"])
        added = suite.census_problems(cs + [case(id="a4")], census)
        self.assertEqual([p[0] for p in added], ["census-unlisted"])
        moved = suite.census_problems([case(id="a1", owner="P8-21")] + cs[1:], census)
        self.assertEqual([p[0] for p in moved], ["census-moved"])

    def test_a_run_fails_on_a_narrowed_set_before_it_compares_anything(self):
        cs = [case(id="a1"), case(id="a2")]
        stub = Stub(self.tmp, stdout=answer())
        rs("record", cs, cs, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        census = {"owners": suite.census_of(cs)}
        s = rs("replay", cs[:1], cs[:1], binary=stub.path, workers=1, golden_root=self.goldens, census=census, env_info={})
        self.assertFalse(s["ok"])
        self.assertIn("census-narrowed", self.codes(s))
        whole = rs("replay", cs, cs, binary=stub.path, workers=1, golden_root=self.goldens, census=census, env_info={})
        self.assertTrue(whole["ok"], suite.render(whole))

    def test_a_missing_census_is_a_failure(self):
        s = rs("replay", [case()], [case()], workers=1, golden_root=self.goldens, census={}, env_info={})
        self.assertIn("census-missing", self.codes(s))

    def test_writing_the_census_refuses_to_lose_a_case_unless_it_is_retired_with_a_reason(self):
        path = os.path.join(self.tmp, "census.json")
        cs = [case(id="a1"), case(id="a2")]
        suite.write_census(cs, path)
        with self.assertRaises(schema.CaseRefused) as cm:
            suite.write_census(cs[:1], path)
        self.assertEqual(cm.exception.code, "census-narrowed")
        with self.assertRaises(schema.CaseRefused) as cm:
            suite.write_census(cs[:1], path, retire={"a2": "  "})
        self.assertEqual(cm.exception.code, "census-retired-malformed")
        suite.write_census(cs[:1], path, retire={"a2": "the page it planted was removed"})
        self.assertEqual(suite.read_census(path)["retired"], [{"id": "a2", "owner": "P8-22", "reason": "the page it planted was removed"}])
        suite.write_census(cs[:1], path)    # the retirement stays on record
        self.assertEqual(len(suite.read_census(path)["retired"]), 1)

    def test_a_hand_edit_that_deletes_a_case_from_the_census_and_from_disk_is_caught(self):
        """The census guards an ACCIDENTAL narrowing; a deliberate one must leave a retirement with a reason."""
        old = {"owners": {"P8-22": ["a1", "a2"]}}
        quiet = {"owners": {"P8-22": ["a1"]}}
        self.assertEqual(suite.lost_without_retirement(old, quiet), ["a2"])
        self.assertEqual(suite.lost_without_retirement(old, {"owners": {"P8-22": ["a1"]}, "retired": [{"id": "a2", "reason": ""}]}), ["a2"])
        self.assertEqual(suite.lost_without_retirement(old, {"owners": {"P8-22": ["a1"]},
                                                              "retired": [{"id": "a2", "owner": "P8-22", "reason": "why"}]}), [])
        self.assertEqual(suite.lost_without_retirement(old, old), [])
        self.assertEqual(suite.lost_without_retirement(None, quiet), [])

    BASE_CENSUS_ENV = "IRIS_BASE_CENSUS"

    def base_census(self, env=None):
        """The census of the base branch, as text, or None when there is none to compare with.

        The gate runs this from a `git archive` copy, which has no history, so it hands the base's census in as a file
        (`IRIS_BASE_CENSUS`, read from the checkout it archived). A hand run in a checkout asks git for `origin/main`, then `main`.
        A file the gate named that cannot be read is a failure of this test, never a skip.
        """
        env = os.environ if env is None else env
        named = env.get(self.BASE_CENSUS_ENV)
        if named:
            with open(named, encoding="utf-8") as fh:
                return fh.read()
        git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        for ref in ("origin/main", "main"):
            p = subprocess.run(["git", "show", "%s:conformance/census.json" % ref], cwd=REPO, capture_output=True, text=True, env=git_env)
            if p.returncode == 0:
                return p.stdout
        return None

    def test_every_case_removed_since_the_base_census_is_retired(self):
        """Against the census on the base branch: the gate supplies it as a file, a checkout asks git. Neither: skipped."""
        base = self.base_census()
        if base is None:
            self.skipTest("no IRIS_BASE_CENSUS, and no git history or no census on the base branch to compare with")
        self.assertEqual(suite.lost_without_retirement(json.loads(base), suite.read_census()), [])

    def test_the_base_census_comes_from_the_file_the_gate_names_and_a_bad_file_is_a_failure(self):
        old = {"owners": {"P8-22": ["a1", "a2"]}}
        path = os.path.join(self.tmp, "base-census.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        self.assertEqual(json.loads(self.base_census({self.BASE_CENSUS_ENV: path})), old)
        self.assertEqual(suite.lost_without_retirement(old, {"owners": {"P8-22": ["a1"]}}), ["a2"])
        with self.assertRaises(OSError):
            self.base_census({self.BASE_CENSUS_ENV: os.path.join(self.tmp, "no-such-file.json")})

    def test_the_census_guard_runs_from_a_tree_that_is_not_a_repository_when_the_gate_names_a_base(self):
        """The gate's own case: the tree is an archive (no git), and the base census arrives as a file. Run in a child, in a copy."""
        tree = os.path.join(self.tmp, "archive")
        # The code and the census, not the cases, the goldens and the fixtures (the 45 MB the one test does not read).
        shutil.copytree(os.path.join(REPO, "conformance"), os.path.join(tree, "conformance"),
                        ignore=shutil.ignore_patterns("__pycache__", "cases", "goldens", "fixtures", "*.md", "*.json"))
        shutil.copyfile(os.path.join(REPO, "conformance", "census.json"), os.path.join(tree, "conformance", "census.json"))
        base = os.path.join(self.tmp, "base-census.json")
        shutil.copyfile(os.path.join(REPO, "conformance", "census.json"), base)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({self.BASE_CENSUS_ENV: base, "PYTHONDONTWRITEBYTECODE": "1"})
        test = "conformance.tests.test_conformance_harness.%s.test_every_case_removed_since_the_base_census_is_retired" % type(self).__name__
        p = subprocess.run([sys.executable, "-m", "unittest", test, "-v"], cwd=tree, env=env, capture_output=True, text=True, timeout=300)
        out = p.stdout + p.stderr
        self.assertEqual(p.returncode, 0, out)
        self.assertNotIn("(skipped=", out)
        self.assertIn("Ran 1 test", out)

    def test_a_golden_with_no_case_and_a_retirement_with_no_reason_are_named(self):
        cs = [case(id="a1")]
        census = {"owners": suite.census_of(cs), "retired": [{"id": "gone", "owner": "P8-22", "reason": ""}]}
        os.makedirs(os.path.join(self.goldens, "P8-22"))
        for n in ("a1", "gone"):
            with open(os.path.join(self.goldens, "P8-22", n + ".json"), "w") as fh:
                fh.write("{}")
        codes = sorted(p[0] for p in suite.census_problems(cs, census, self.goldens))
        self.assertEqual(codes, ["census-orphan-golden", "census-retired-malformed"])
        census["retired"] = [{"id": "a1", "owner": "P8-22", "reason": "alive"}]
        self.assertIn("census-retired-alive", [p[0] for p in suite.census_problems(cs, census)])

    def test_the_committed_census_and_goldens_are_consistent(self):
        cases = schema.load_cases()
        self.assertEqual(suite.census_problems(cases, suite.read_census(), suite.GOLDENS), [])


# ---------------------------------------------------------------------------
# C-17: who answered
# ---------------------------------------------------------------------------
class TestStamp(Base):
    def native_run(self, replay_stub, expect="all", record_stub=None):
        c = case()
        return self.record_replay(c, record_stub or {"stdout": answer(), "stamp": "python"}, dict({"stdout": answer()}, **replay_stub),
                                  native=suite.native_predicate(expect))[1]

    def test_a_rust_stamp_passes_when_native_is_expected(self):
        s = self.native_run({"stamp": "rust"})
        self.assertTrue(s["ok"], suite.render(s))
        self.assertEqual(s["stamps"], {"rust": 1, "python": 0, "none": 0, "other": 0})

    def test_a_missing_stamp_fails_when_native_is_expected(self):
        s = self.native_run({})
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["stamp-missing"])
        self.assertEqual(s["counts"], {"failed": 1})   # equal output, still not a pass

    def test_a_python_stamp_fails_when_native_is_expected(self):
        s = self.native_run({"stamp": "python"})
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["stamp-python"])

    def test_a_garbage_stamp_and_a_wrong_count_fail(self):
        self.assertEqual(self.codes(self.native_run({"stamp": "rusty"})), ["stamp-garbage"])
        self.assertEqual(self.codes(self.native_run({"stamp": "rust", "stamp_lines": 2})), ["stamp-count"])

    def test_without_the_expectation_the_stamp_is_only_tallied(self):
        for stub, tally in (({}, {"none": 1}), ({"stamp": "python"}, {"python": 1}), ({"stamp": "rust"}, {"rust": 1})):
            with self.subTest(stub=stub):
                s = self.native_run(stub, expect=None)
                self.assertTrue(s["ok"], suite.render(s))
                for k, v in tally.items():
                    self.assertEqual(s["stamps"].get(k), v)

    def test_native_can_be_expected_per_owner_and_per_verb(self):
        c = case(owner="P8-22", argv=["profiles"])
        other = case(id="c2", owner="P8-27", argv=["shoot"])
        by_owner = suite.native_predicate("P8-22")
        self.assertTrue(by_owner(c))
        self.assertFalse(by_owner(other))
        by_verb = suite.native_predicate(None, "shoot,ports")
        self.assertTrue(by_verb(other))
        self.assertFalse(by_verb(c))
        self.assertFalse(suite.native_predicate(None)(c))

    def test_the_stamp_file_is_private_per_case_and_always_set(self):
        stub = Stub(self.tmp, echo_env=True)
        r = execute.run_case(case(), stub.path)
        env = r["observed"]["stdout"]["env"]
        self.assertTrue(env["IRIS_IMPL_LOG"].endswith("/impl.log"))
        self.assertIn("/conf-", env["IRIS_IMPL_LOG"])

    def test_an_mcp_case_expects_one_stamp_per_tool_call(self):
        self.assertEqual(suite.stamp_failures(["rust", "rust"], 2, True), [])
        self.assertEqual(suite.stamp_failures(["rust"], 2, True)[0]["code"], "stamp-count")

    def test_an_mcp_case_with_no_tool_call_expects_no_stamp_and_a_hand_over_is_still_caught(self):
        # P8-40: a protocol-only case (`initialize`, `ping`, `tools/list`) makes no tool call, so the server writes no line; a CLI case is always 1 call
        self.assertEqual(suite.stamp_failures([], 0, True), [])
        self.assertEqual(suite.stamp_failures([], 1, True)[0]["code"], "stamp-missing")
        self.assertEqual(suite.stamp_failures(["python"], 0, True)[0]["code"], "stamp-python", "a front that handed `mcp` to the Python says so")
        self.assertEqual(suite.stamp_failures(["rust"], 0, True)[0]["code"], "stamp-count", "a line where no call was made is not equal")


# ---------------------------------------------------------------------------
# private state, forbid and files
# ---------------------------------------------------------------------------
class TestPrivateState(Base):
    def test_a_stranger_value_the_case_text_names_is_a_collision(self):
        """The 5d292708 gate: a stranger spawned as pid 4242 turned the case's literal session name `s4242` into
        `s$STRANGER_PID`, because the answer's stranger values become tokens by plain substring."""
        priv = execute.Private(case(argv=["close", "s4242", "--ttl", "12345"]), None)
        try:
            self.assertTrue(priv._stranger_collides(4242, 1))
            self.assertTrue(priv._stranger_collides(424, 1), "a pid that is a substring of a literal collides too")
            self.assertTrue(priv._stranger_collides(77777, 12345), "the start time")
            self.assertTrue(priv._stranger_collides(77777, 12345 - 7919), "the wrong start time")
            self.assertFalse(priv._stranger_collides(77777, 88888))
        finally:
            priv.cleanup()

    def test_a_stranger_carries_the_profile_directories_the_case_names_unless_the_case_asks_for_a_bare_one(self):
        """C-10: the frozen Python reads a recorded session's process command line, so the default stranger carries
        `--user-data-dir=<dir>` for each directory the case's state names (every older case stays meaningful), and a case
        with `stranger_user_data_dir: false` gets one whose command line names none."""
        state = {"files": {"$SESSIONS": json.dumps({"sessions": {"s1": {"user_data_dir": "$TMP/tmp/iris-session-own"}}})}}
        line = {}
        for label, extra in (("default", {}), ("explicit-true", {"stranger_user_data_dir": True}), ("bare", {"stranger_user_data_dir": False})):
            if label == "explicit-true":
                with self.assertRaises(schema.CaseRefused):
                    case(stranger=True, state=state, **extra)      # only `false` is a value: `true` is the absence of the key
                continue
            priv = execute.Private(case(stranger=True, state=state, **extra), None)
            try:
                priv.start_strangers(1)
                with open("/proc/%d/cmdline" % priv.strangers[0]["pid"], "rb") as fh:
                    line[label] = fh.read()
            finally:
                priv.stop_strangers()
                priv.cleanup()
        self.assertIn(b"--user-data-dir=", line["default"])
        self.assertIn(b"/tmp/iris-session-own", line["default"])
        self.assertNotIn(b"--user-data-dir", line["bare"], "the bare stranger names no directory")
        self.assertIn(b"chrome-headless-shell", line["bare"])

    def test_the_bare_stranger_key_needs_a_stranger_and_nothing_else_is_a_value(self):
        for bad in (dict(stranger_user_data_dir=False), dict(stranger=True, stranger_user_data_dir=None),
                    dict(stranger=True, stranger_user_data_dir="no"), dict(stranger=True, stranger_user_data_dir=0)):
            with self.subTest(bad=bad), self.assertRaises(schema.CaseRefused):
                case(**bad)
        self.assertEqual(case(stranger=2, stranger_user_data_dir=False)["stranger_user_data_dir"], False)

    def test_a_colliding_stranger_is_set_aside_alive_respawned_and_then_stopped(self):
        real = execute.Private._stranger_collides
        first = []

        def collide_once(self_, pid, start):
            if not first:
                first.extend((pid, start))
                return True
            return real(self_, pid, start)

        priv = execute.Private(case(), None)
        execute.Private._stranger_collides = collide_once
        try:
            priv.start_strangers(1)
            self.assertEqual(len(first), 2)
            self.assertNotEqual(priv.strangers[0]["pid"], first[0], "the colliding pid is not the stranger")
            self.assertEqual(len(priv.strangers), 1)
            self.assertEqual(priv.names["STRANGER_PID"], str(priv.strangers[0]["pid"]))
            self.assertNotEqual(execute.starttime_of(first[0]), first[1], "the set-aside stranger is stopped (and reaped) once a clean one runs")
            self.assertEqual([v for v, _t in priv.stranger_tokens()][0], str(priv.strangers[0]["pid"]))
        finally:
            execute.Private._stranger_collides = real
            priv.stop_strangers()
            priv.cleanup()

    def test_the_run_sees_private_paths_and_none_of_the_callers_iris_variables(self):
        sentinel = tempfile.mkdtemp(prefix="sentinel-", dir=self.tmp)
        poison = {"IRIS_CHROME": "/poison/chrome", "IRIS_ARTIFACT_ROOT": sentinel, "IRIS_ALLOW_SCHEMES": "file",
                  "HOME": sentinel, "XDG_CONFIG_HOME": sentinel, "XDG_STATE_HOME": sentinel, "IRIS_SESSIONS": sentinel + "/s",
                  "IRIS_BIN": "/poison/bin"}
        old = {k: os.environ.get(k) for k in poison}
        os.environ.update(poison)
        try:
            stub = Stub(self.tmp, echo_env=True)
            r = execute.run_case(case(argv=["a", "$CASE_ID"]), stub.path)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        doc = r["observed"]["stdout"]
        env = doc["env"]
        root = env["IRIS_SESSIONS"].rsplit("/", 1)[0]
        for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR", "IRIS_SESSIONS", "IRIS_STATE", "IRIS_IMPL_LOG"):
            self.assertTrue(env[k].startswith(root), "%s=%s" % (k, env[k]))
        for k in ("IRIS_CHROME", "IRIS_ARTIFACT_ROOT", "IRIS_ALLOW_SCHEMES", "IRIS_BIN"):
            self.assertNotIn(k, env)
        self.assertNotIn(sentinel, json.dumps(env))
        self.assertEqual(doc["argv"], ["a", "c1"])
        self.assertEqual(os.listdir(sentinel), [])
        self.assertFalse(os.path.exists(root), "the private root is removed after the run")

    def test_path_is_one_private_directory_holding_only_python3(self):
        """`doctor` asks git about the checkout, so the same tree answered differently as a clone and as the gate's
        `git archive` copy: the harness's PATH has no git (nor ffmpeg, nor anything but python3)."""
        stub = Stub(self.tmp, echo_env=True)
        r = execute.run_case(case(), stub.path)
        path = r["observed"]["stdout"]["env"]["PATH"]
        self.assertTrue(path.rsplit("/", 1)[0].startswith("/tmp") or "conf-" in path)
        self.assertTrue(path.endswith("/bin") and "conf-" in path and ":" not in path)
        keep = execute.run_case(case(), stub.path, keep=True)
        listing = os.listdir(keep["root"] + "/bin")
        shutil.rmtree(keep["root"], True)
        self.assertEqual(listing, ["python3"])

    def test_state_recipe_files_are_seeded_and_cannot_escape_the_private_root(self):
        stub = Stub(self.tmp, stdout=answer())
        c = case(state={"files": {"$CFG/iris/x.json": {"json": {"a": 1}}}}, files={"must": [{"path": "$CFG/iris/x.json", "kind": "json"}]})
        r = execute.run_case(c, stub.path)
        self.assertIsNone(r["failure"])
        self.assertEqual(r["observed"]["files"]["x_json"]["json"], {"a": 1})
        bad = case(state={"files": {"/tmp/escape.txt": "x"}})
        self.assertEqual(execute.run_case(bad, stub.path)["failure"]["code"], "state-escapes-private-root")

    def test_a_json_item_with_keep_compares_only_those_subtrees_and_names_what_the_file_lacks(self):
        doc = {"timeline": {"steps": [{"n": 1, "t": 0.5}], "cursor": {"clicks": [], "raw_count": 9}, "clock": {"jitter": 3}}, "take": {"wall_seconds": 7.7}}
        keep = ["timeline.steps", "timeline.cursor.clicks", "timeline.nope"]
        c = case(state={"files": {"$CFG/iris/x.json": {"json": doc}}}, files={"must": [{"path": "$CFG/iris/x.json", "kind": "json", "keep": keep}]})
        r = execute.run_case(c, Stub(self.tmp, stdout=answer()).path)
        got = r["observed"]["files"]["x_json"]
        self.assertEqual(got["json"], {"timeline": {"steps": [{"n": 1, "t": 0.5}], "cursor": {"clicks": []}}})
        self.assertEqual(got["keep_missing"], ["timeline.nope"], "a path the file does not hold is named, never an empty comparison")
        self.assertNotIn("take", got["json"])
        self.assertNotIn("clock", got["json"]["timeline"])
        # no keep: the whole file, and no `keep_missing` key (every older golden is unchanged)
        whole = case(state={"files": {"$CFG/iris/x.json": {"json": doc}}}, files={"must": [{"path": "$CFG/iris/x.json", "kind": "json"}]})
        got = execute.run_case(whole, Stub(self.tmp, stdout=answer()).path)["observed"]["files"]["x_json"]
        self.assertEqual(got["json"], doc)
        self.assertNotIn("keep_missing", got)

    def test_a_keep_is_refused_unless_it_is_a_list_of_dotted_paths_none_inside_another_on_a_json_item(self):
        files = lambda item: {"must": [dict({"path": "$CFG/iris/x.json", "kind": "json"}, **item)]}   # noqa: E731
        for bad in ({"keep": []}, {"keep": "timeline"}, {"keep": ["a b"]}, {"keep": ["a..b"]}, {"keep": [".a"]}, {"keep": ["a", "a"]}, {"keep": ["a", "a.b"]}, {"keep": [1]},
                    {"keep": ["a"], "kind": "text"}):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(files=files(bad))
        case(files=files({"keep": ["a.b", "a.c", "d"]}))

    def test_files_must_and_forbid(self):
        import base64
        body = base64.b64encode(b"hello").decode()
        c = case(files={"must": [{"path": "$TMP/tmp/a.txt", "kind": "text"}, {"path": "$TMP/tmp/missing.txt"}],
                        "forbid": ["$TMP/tmp/a.txt"]})
        stub = Stub(self.tmp, stdout=answer(), write={"$TMPDIR/a.txt": body})
        r = execute.run_case(c, stub.path)
        found = compare.own_assertions(c, r["observed"], r["raw"], r["forbid"])
        self.assertEqual(sorted(f["code"] for f in found), ["file-forbidden", "file-missing"])
        clean = case(files={"must": [{"path": "$TMP/tmp/a.txt", "kind": "text", "min_size": 3}], "forbid": ["$TMP/tmp/never.txt"]})
        r2 = execute.run_case(clean, stub.path)
        self.assertEqual(compare.own_assertions(clean, r2["observed"], r2["raw"], r2["forbid"]), [])
        big = case(files={"must": [{"path": "$TMP/tmp/a.txt", "kind": "text", "min_size": 99}]})
        r3 = execute.run_case(big, stub.path)
        self.assertEqual(compare.own_assertions(big, r3["observed"], r3["raw"], r3["forbid"])[0]["code"], "file-too-small")

    def test_forbid_catches_a_secret_in_stdout_stderr_and_a_file_and_never_prints_it(self):
        import base64
        secret = "hunter2-" + "x" * 8
        stub = Stub(self.tmp, stdout=answer(), write={"$TMPDIR/log.txt": base64.b64encode(secret.encode()).decode()})
        files = {"must": [{"path": "$TMP/tmp/log.txt", "kind": "text"}]}
        c = case(forbid=[secret], files=files)
        clean = execute.run_case(c, stub.path)
        self.assertEqual([f["code"] for f in compare.own_assertions(c, clean["observed"], clean["raw"], clean["forbid"])], ["forbid-hit"])
        stub.set(stdout=answer(note=secret), stderr="boom " + secret)
        r = execute.run_case(case(forbid=[secret, {"regex": "hunter2-x+"}]), stub.path)
        found = compare.own_assertions(case(forbid=[secret, {"regex": "hunter2-x+"}]), r["observed"], r["raw"], r["forbid"])
        self.assertEqual(len(found), 4)
        self.assertNotIn("hunter2", json.dumps(found))
        diffs = compare.compare(case(), {"stdout": {"note": "a"}}, {"stdout": {"note": secret}}, [], forbid=[secret])
        self.assertTrue(diffs)
        self.assertNotIn("hunter2", json.dumps(diffs))
        ok = case(forbid=[secret])
        r2 = execute.run_case(ok, Stub(self.tmp, stdout=answer()).path)
        self.assertEqual(compare.own_assertions(ok, r2["observed"], r2["raw"], r2["forbid"]), [])

    def test_the_fixture_server_serves_the_page_and_the_port_is_normalised(self):
        stub = Stub(self.tmp, echo_env=True)
        c = case(argv=["$FIXTURE_URL/index.html"], fixture={"files": {"index.html": "<p>hi</p>"}})
        r = execute.run_case(c, stub.path)
        argv = r["observed"]["stdout"]["argv"][0]
        self.assertRegex(argv, r"^http://127\.0\.0\.1:\d+/index\.html$")
        norm = compare.normalise(r["observed"], r["replace"], [])
        self.assertEqual(norm["stdout"]["argv"][0], "http://127.0.0.1:$FIXTURE_PORT/index.html")


# ---------------------------------------------------------------------------
# the MCP face
# ---------------------------------------------------------------------------
class TestMcpDriver(Base):
    SCRIPT = [
        {"method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
         "bind": {"pv": "result.protocolVersion"}},
        {"notify": "notifications/initialized"},
        {"method": "initialize", "params": {"protocolVersion": "$pv"}},
        {"method": "ping", "time": True},
        {"method": "tools/list"},
        {"method": "tools/call", "params": {"name": "iris_ports", "arguments": {"port": 1}}},
        {"method": "tools/call", "params": {"name": "iris_no_such_tool", "arguments": {}}},
    ]

    def test_the_driver_runs_the_frozen_server_in_both_calls_and_records_the_replies(self):
        c = schema.validate_case({"id": "m1", "face": "mcp", "owner": "P8-40", "script": self.SCRIPT,
                                  "env": {"IRIS_CHROME": "/nonexistent"}})
        r = execute.run_case(c)
        self.assertIsNone(r["failure"], r["failure"])
        msgs = r["observed"]["messages"]
        self.assertEqual([m["method"] for m in msgs], ["initialize", "initialize", "ping", "tools/list", "tools/call", "tools/call"])
        self.assertEqual(msgs[1]["result"]["protocolVersion"], "2025-06-18")     # the bound value was substituted
        self.assertEqual(len(msgs[3]["result"]["tools"]), 28)
        # the harness's PATH holds python3 only, so `lsof` cannot run: `iris_ports` says `unknown` and never `free` for a port it did not read
        self.assertEqual(msgs[4]["payload"]["state"], "unknown")
        self.assertIn("elapsed_s", msgs[2])
        self.assertNotIn("elapsed_s", msgs[3])
        self.assertEqual(r["observed"]["exit"], 0)
        self.assertEqual(r["calls"], 2)

    def test_a_bind_that_finds_nothing_fails_the_run(self):
        c = schema.validate_case({"id": "m2", "face": "mcp", "owner": "P8-40", "env": {"IRIS_CHROME": "/nonexistent"},
                                  "script": [{"method": "ping", "bind": {"x": "result.nothing"}}]})
        self.assertEqual(execute.run_case(c)["failure"]["code"], "mcp-bind-missing")

    def test_a_server_that_never_answers_times_out_with_a_name(self):
        stub = Stub(self.tmp, sleep=30)
        c = schema.validate_case({"id": "m3", "face": "mcp", "owner": "P8-40", "timeout_s": 1, "script": [{"method": "ping"}]})
        t0 = time.monotonic()
        r = execute.run_case(c, stub.path)
        self.assertEqual(r["failure"]["code"], "timeout")
        self.assertLess(time.monotonic() - t0, 20)


# ---------------------------------------------------------------------------
# review round 1, HIGH 1: C-22 frees argparse's WORDING, never which argument was refused or iris's own text
# ---------------------------------------------------------------------------
USAGE_A = ("usage: iris shoot [-h] [--dpr DPR] [--json] url\n"
           "iris shoot: error: argument --dpr: --dpr must be a whole number from 1 to 4, got '0'\n")


class TestArgparseWording(Base):
    def run_pair(self, golden_err, replay_err, golden_exit=2, replay_exit=2):
        c = case(argv=["shoot"], parse={"stdout": "text"})
        stub = Stub(self.tmp, stdout="", stderr=golden_err, exit=golden_exit)
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        stub.set(stdout="", stderr=replay_err, exit=replay_exit)
        return rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})

    def test_the_same_refusal_with_different_boilerplate_is_equal(self):
        other = ("usage: iris shoot\n    [--json]   [-h]\n      [--dpr N]\n    url\n"
                 "iris shoot: error: argument --dpr: --dpr must be a whole number from 1 to 4, got '0'\n")
        s = self.run_pair(USAGE_A, other)
        self.assertTrue(s["ok"], suite.render(s))

    def test_a_different_refused_argument_at_exit_2_is_different(self):
        """The negative control the finding asks for: a stub that refuses ANOTHER argument for another reason."""
        other = ("usage: iris shoot [-h] [--dpr DPR] [--json] url\n"
                 "iris shoot: error: unrecognized arguments: --json\n")
        s = self.run_pair(USAGE_A, other)
        self.assertFalse(s["ok"], suite.render(s))
        self.assertEqual(s["counts"], {"different": 1})
        self.assertTrue(any(d["path"].startswith("stderr") for d in s["reports"][0]["diffs"]))

    def test_iris_own_error_prose_stays_exact(self):
        other = USAGE_A.replace("whole number from 1 to 4", "whole number from 1 to 5")
        self.assertFalse(self.run_pair(USAGE_A, other)["ok"])

    def test_the_parser_that_refused_stays_exact(self):
        self.assertFalse(self.run_pair(USAGE_A, USAGE_A.replace("iris shoot: error", "iris snap: error"))["ok"])

    def test_the_flag_set_and_the_verb_list_stay_exact(self):
        self.assertFalse(self.run_pair(USAGE_A, USAGE_A.replace(" [--json]", ""))["ok"])
        verbs = "usage: iris [-h]\n            {doctor,media,shoot}\n            ...\n"
        self.assertTrue(self.run_pair(verbs, "usage: iris [-h] {shoot,doctor,media} ...\n")["ok"])      # order and wrapping: wording
        self.assertFalse(self.run_pair(verbs, "usage: iris [-h] {doctor,media} ...\n")["ok"])            # a verb missing
        self.assertFalse(self.run_pair(verbs, "usage: iris [-h] {doctor,media,shoot,extra} ...\n")["ok"])   # a verb extra

    def test_the_exit_code_is_still_exact(self):
        self.assertFalse(self.run_pair(USAGE_A, USAGE_A, replay_exit=1)["ok"])

    def test_the_seed_usage_cases_carry_no_rule_of_their_own(self):
        for c in schema.load_cases():
            if c["owner"] == "P8-20":
                self.assertEqual(c["expect"], {}, c["id"])

    def test_the_signature_parses_what_argparse_wrote(self):
        sig = compare.usage_signature(USAGE_A)
        self.assertEqual((sig["usage_prog"], sig["error_prog"]), ("iris shoot", "iris shoot"))
        self.assertEqual(sig["flags"], ["--dpr", "--json", "-h"])
        self.assertIn("got '0'", sig["error"])
        self.assertIsNone(compare.usage_signature("not usage text"))


# ---------------------------------------------------------------------------
# HIGH 2: `forbid` reads the BYTES the binary wrote, in every escaped form
# ---------------------------------------------------------------------------
class TestForbidReadsRawBytes(Base):
    def scan(self, secret, stdout=None, stderr="", **case_over):
        c = case(forbid=[secret], **case_over)
        stub = Stub(self.tmp, stdout=answer() if stdout is None else stdout, stderr=stderr)
        r = execute.run_case(c, stub.path)
        self.assertIsNone(r["failure"], r["failure"])
        return [f["code"] for f in compare.own_assertions(c, r["observed"], r["raw"], r["forbid"])]

    def test_a_duplicate_key_secret_that_json_loads_would_collapse_is_found(self):
        out = '{"reason": "typed hunter2", "reason": "ok", "note": "n"}'
        self.assertEqual(self.scan("hunter2", out), ["forbid-hit"])
        self.assertEqual(self.scan("hunter2", '{"reason": "ok"}'), [])    # the same case without the secret is clean

    def test_a_non_ascii_secret_is_found_as_literal_utf8_and_as_every_escape(self):
        secret = "p\u00e4sswort"
        forms = ['{"note": "p\u00e4sswort"}',               # literal UTF-8, as serde_json prints it
                 '{"note": "p\\u00e4sswort"}',             # \u escape, lower hex
                 '{"note": "p\\u00C4sswort"}'.replace("C4", "E4").replace("E4", "e4"),
                 '{"note": "p%C3%A4sswort"}',                # percent-encoded
                 '{"note": "P\u00c4SSWORT"}',                # case-folded
                 '{"note": "p\\u00E4sswort"}']             # \u escape, upper hex
        for out in forms:
            with self.subTest(out=out):
                self.assertEqual(self.scan(secret, out), ["forbid-hit"])
        self.assertEqual(self.scan(secret, '{"note": "password"}'), [])

    def test_a_secret_holding_a_quote_and_a_backslash_is_found_in_its_json_escaped_form(self):
        secret = 'a"b\\c'
        self.assertEqual(self.scan(secret, '{"note": "a\\"b\\\\c"}'), ["forbid-hit"])
        self.assertEqual(self.scan(secret, '{"note": "clean"}'), [])

    def test_stderr_and_a_non_json_banner_are_scanned_as_bytes(self):
        self.assertEqual(self.scan("hunter2", stderr="boom hunter2"), ["forbid-hit"])
        self.assertEqual(self.scan("hunter2", stdout="banner HUNTER2\n{}", parse={"stdout": "text"}), ["forbid-hit"])

    def test_invalid_utf8_in_the_output_does_not_hide_a_secret_next_to_it(self):
        import base64
        c = case(forbid=["hunter2"], files={"must": [{"path": "$TMP/tmp/b.bin", "kind": "bytes"}]})
        stub = Stub(self.tmp, stdout=answer(), write={"$TMPDIR/b.bin": base64.b64encode(b"\xff\xfe hunter2 \x80").decode()})
        r = execute.run_case(c, stub.path)
        self.assertEqual([f["code"] for f in compare.own_assertions(c, r["observed"], r["raw"], r["forbid"])], ["forbid-hit"])

    def test_the_raw_stream_is_bytes_not_a_reserialisation(self):
        stub = Stub(self.tmp, stdout='{"a": 1, "a": 2}')
        r = execute.run_case(case(), stub.path)
        self.assertIsInstance(r["raw"]["stdout"], bytes)
        self.assertEqual(r["raw"]["stdout"], b'{"a": 1, "a": 2}')

    def test_the_forms_cover_the_family_withhold_covers(self):
        from conformance.harness import forms
        got = set(forms.forms('p\u00e4ss "w\\rd'))
        for want in ('p\u00e4ss "w\\rd', 'p\\u00e4ss \\"w\\\\rd', 'p\\u00E4ss \\"w\\\\rd',
                     "p%C3%A4ss%20%22w%5Crd", "p%C3%A4ss+%22w%5Crd"):
            self.assertIn(want, got)

    def test_a_forbid_secret_in_a_file_outside_the_private_root_is_refused_not_read(self):
        c = case(files={"must": [{"path": "/etc/hostname", "kind": "text"}]})
        stub = Stub(self.tmp, stdout=answer())
        self.assertEqual(execute.run_case(c, stub.path)["failure"]["code"], "files-escape-private-root")


# ---------------------------------------------------------------------------
# MED 3: a normaliser rule of any kind that touches an Exact field or a leading token is refused at load
# ---------------------------------------------------------------------------
class TestNormaliserSelectorsAndTargets(unittest.TestCase):
    def doc(self, entry):
        base = {"id": "n1", "kind": "normaliser", "decision": "C-20", "row": "P8-07", "reason": "r", "fields": ["**.rows"]}
        base.update(entry)
        return "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [base]}) + "\n```\n"

    def refused(self, entry, code="normaliser-touches-exact"):
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.parse_allowed(self.doc(entry))
        self.assertEqual(cm.exception.code, code)

    def test_a_drop_rows_that_selects_on_an_exact_field_is_refused(self):
        for key in ("verdict", "state", "arm", "exit", "count", "code", "tool", "chrome_shell_state", "x_arm"):
            with self.subTest(where=key):
                self.refused({"op": "drop-rows", "where": {key: "anything"}})

    def test_a_drop_rows_that_selects_on_a_state_or_verdict_word_under_any_key_is_refused(self):
        for word in ("pass", "fail:blank", "refused:no-browser", "unverified", True, None):
            with self.subTest(word=word):
                self.refused({"op": "drop-rows", "where": {"why": word}})

    def test_a_drop_rows_on_a_free_field_is_accepted(self):
        self.assertEqual(len(schema.parse_allowed(self.doc({"op": "drop-rows", "where": {"why": "server-busy"}}))), 1)

    def test_a_mask_that_can_rewrite_a_leading_state_token_is_refused(self):
        for pattern in ("^(refused|unverified):[a-z-]+", "refused", "fail:", "unverified", "e", "pass", "^."):
            with self.subTest(pattern=pattern):
                self.refused({"op": "mask-regex", "pattern": pattern, "replace": "x:any", "fields": ["stdout.reason"]})

    def test_a_mask_whose_replacement_writes_a_state_token_is_refused(self):
        self.refused({"op": "mask-regex", "pattern": "qqq", "replace": "refused:host", "fields": ["stdout.reason"]})
        self.refused({"op": "mask-regex", "pattern": "qqq", "replace": "x fail:blank", "fields": ["stdout.reason"]})

    def test_a_mask_on_a_free_word_is_accepted(self):
        self.assertEqual(len(schema.parse_allowed(self.doc({"op": "mask-regex", "pattern": "qqq", "replace": "<w>",
                                                             "fields": ["stdout.reason"]}))), 1)

    def test_at_run_time_a_rule_that_changes_a_leading_token_raises(self):
        """The loader refuses it; a hand-built entry that skipped the loader still cannot rewrite the token."""
        entry = {"id": "m", "kind": "normaliser", "op": "mask-regex", "pattern": "^refused", "replace": "unverified",
                 "fields": ["stdout.reason"], "decision": "C-22", "row": "P8-07", "reason": "r"}
        with self.assertRaises(schema.CaseRefused) as cm:
            compare.normalise({"stdout": {"reason": "refused:host-not-allowed: x"}}, (), [entry])
        self.assertEqual(cm.exception.code, "normaliser-touches-exact")

    def test_the_review_scenarios_do_not_load(self):
        self.refused({"op": "drop-rows", "where": {"verdict": "pass"}, "fields": ["**.rows"]})
        self.refused({"op": "mask-regex", "pattern": "^(refused|unverified):[a-z-]+", "replace": "x:any", "fields": ["stdout.reason"]})

    def test_an_argparse_signature_entry_reads_text_fields_only(self):
        self.refused({"op": "argparse-signature", "fields": ["stdout.verdict"]})
        self.refused({"op": "argparse-signature", "fields": ["stdout.reason"]}, code="bad-allowed-entry")


# ---------------------------------------------------------------------------
# MED 4: only the Python type names inside MCP error text may differ; `bad arguments:` and the rest stay Exact
# ---------------------------------------------------------------------------
def err_tree(text, is_error=True):
    return {"messages": [{"method": "tools/call", "result": {"isError": is_error, "content": [{"type": "text", "text": text}]}}]}


class TestMcpErrorText(unittest.TestCase):
    def setUp(self):
        self.entries = schema.load_allowed()
        self.case = case()

    def diffs(self, g, a):
        return compare.compare(self.case, compare.normalise(g, (), self.entries), compare.normalise(a, (), self.entries), self.entries)

    def test_a_python_type_name_in_the_error_text_may_differ(self):
        self.assertEqual(self.diffs(err_tree("ValueError: bad arguments: --dpr"), err_tree("TypeError: bad arguments: --dpr")), [])
        self.assertEqual(self.diffs(err_tree("ValueError: bad arguments: --dpr"), err_tree("<PyType>: bad arguments: --dpr")), [])

    def test_everything_else_in_the_error_text_stays_exact(self):
        self.assertTrue(self.diffs(err_tree("ValueError: bad arguments: --dpr"), err_tree("ValueError: bad arguments: --out")))
        self.assertTrue(self.diffs(err_tree("bad arguments: x"), err_tree("something else entirely")))
        self.assertTrue(self.diffs(err_tree("bad arguments: x"), err_tree("worse arguments: x")))

    def test_a_non_error_text_is_exact_even_for_a_type_name(self):
        self.assertTrue(self.diffs(err_tree("a ValueError here", False), err_tree("a TypeError here", False)))

    def test_a_case_cannot_relax_the_error_text_with_free_text_or_prefix(self):
        for rule in ({"rule": "free-text"}, {"rule": "prefix"}, {"rule": "any-string"}):
            with self.subTest(rule=rule["rule"]):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"messages[*].result.content[*].text": rule})
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_a_hand_built_free_text_rule_on_the_error_text_is_not_obeyed(self):
        c = case()
        c["expect"] = {"messages[*].result.content[*].text": {"rule": "free-text"}}
        d = compare.compare(c, err_tree("bad arguments: x"), err_tree("something else entirely"), self.entries)
        self.assertTrue(d)

    def test_the_json_rpc_error_message_has_its_own_mask(self):
        g = {"messages": [{"method": "x", "error": {"code": -32603, "message": "KeyError: 'a' while serving"}}]}
        a = {"messages": [{"method": "x", "error": {"code": -32603, "message": "ValueError: 'a' while serving"}}]}
        self.assertEqual(self.diffs(g, a), [])
        a["messages"][0]["error"]["message"] = "ValueError: 'b' while serving"
        self.assertTrue(self.diffs(g, a))
        a["messages"][0]["error"] = {"code": -32600, "message": "ValueError: 'a' while serving"}
        self.assertTrue(self.diffs(g, a))      # the error code is Exact


# ---------------------------------------------------------------------------
# MED 5: property rules cover pixel-derived fields only
# ---------------------------------------------------------------------------
class TestPropertyRules(unittest.TestCase):
    RULE = {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 6}

    def test_url_and_out_are_not_pixel_fields(self):
        for field in ("stdout.url", "stdout.out", "stdout.final_url"):
            with self.subTest(field=field):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={field: self.RULE})
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_there_is_no_regex_property_at_all(self):
        for pattern in ("", ".*", ".", "^", "a|", "(?:)", "[\\s\\S]*", "^http"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"files.shot.dominant": {"rule": "property", "property": "regex", "pattern": pattern}})
                self.assertEqual(cm.exception.code, "bad-rule")

    def test_a_planted_colour_rule_on_a_pixel_field_is_accepted_and_bites(self):
        c = case(expect={"files.shot.dominant": self.RULE})
        entries = schema.load_allowed()
        g = {"files": {"shot": {"dominant": "#00c800"}}}
        self.assertEqual(compare.compare(c, g, {"files": {"shot": {"dominant": "#00c403"}}}, entries), [])
        self.assertTrue(compare.compare(c, g, {"files": {"shot": {"dominant": "#c80000"}}}, entries))

    def test_a_hand_built_property_rule_on_the_url_is_not_obeyed(self):
        c = case()
        c["expect"] = {"stdout.url": self.RULE}
        g = {"stdout": {"url": "http://127.0.0.1:$FIXTURE_PORT/index.html"}}
        a = {"stdout": {"url": "http://evil.example/"}}
        self.assertTrue(compare.compare(c, g, a, schema.load_allowed()))


# ---------------------------------------------------------------------------
# MED 6: a diff never prints a forbidden value, in any escaped form
# ---------------------------------------------------------------------------
class TestRedaction(unittest.TestCase):
    SECRETS = ["hun\\ter2", "line1\nline2", "p\u00e4sswort", 'q"uo\\te', "tab\there"]

    def test_the_value_is_redacted_before_any_repr(self):
        for secret in self.SECRETS:
            red = compare.Redactor([secret])
            for value in (secret, json.dumps(secret), repr(secret), {"k": secret}, [secret], secret.upper()):
                with self.subTest(secret=secret, value=type(value).__name__):
                    out = red.short(value)
                    self.assertIn("redacted", out)
                    self.assertNotIn(secret, out)
            self.assertNotIn("redacted", red.short("innocent"))

    def test_a_diff_that_would_print_a_secret_prints_a_marker(self):
        from conformance.harness import forms
        for secret in self.SECRETS:
            with self.subTest(secret=secret):
                diffs = compare.compare(case(), {"stdout": {"note": "a", "k": 1}}, {"stdout": {"note": secret, secret: 2, "k": 1}},
                                        [], forbid=[secret])
                text = json.dumps(diffs)
                for f in forms.forms(secret):
                    self.assertNotIn(f, text, "form %r reached the diff" % f)
                self.assertTrue(diffs)

    def test_the_rendered_summary_and_the_report_json_carry_no_secret(self):
        secret = "hun\\ter2"
        c = case(forbid=[secret])
        d = tempfile.mkdtemp(prefix="conf-test-")
        self.addCleanup(shutil.rmtree, d, True)
        stub = Stub(d, stdout=answer(note="a"))
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=d + "/g", check_census=False, env_info={})
        stub.set(stdout=answer(note="hun\\ter2"))
        s = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=d + "/g", check_census=False, env_info={})
        self.assertFalse(s["ok"])
        for text in (suite.render(s), json.dumps(s, sort_keys=True)):
            self.assertNotIn("ter2", text.replace("forbid[0]", ""))


# ---------------------------------------------------------------------------
# MED 7: every line the MCP server writes is part of what is compared
# ---------------------------------------------------------------------------
MCP_STUB = '''#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "mcp.json")))
out = sys.stdout
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if cfg.get("notify_first"):
        out.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": cfg["notify_first"]}}) + chr(10))
    rep = {"id": msg["id"], "result": {"ok": True}}
    if cfg.get("jsonrpc", "2.0") is not None:
        rep["jsonrpc"] = cfg.get("jsonrpc", "2.0")
    out.write(json.dumps(rep) + chr(10))
    if cfg.get("double"):
        out.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": "again"}}) + chr(10))
    out.flush()
if cfg.get("banner"):
    out.write(cfg["banner"] + chr(10))
    out.flush()
'''


class McpStub:
    def __init__(self, tmp, **cfg):
        self.dir = tempfile.mkdtemp(prefix="mcpstub-", dir=tmp)
        self.path = os.path.join(self.dir, "iris-mcp-stub")
        with open(self.path, "w") as fh:
            fh.write(MCP_STUB)
        os.chmod(self.path, 0o755)
        self.set(**cfg)

    def set(self, **cfg):
        with open(os.path.join(self.dir, "mcp.json"), "w") as fh:
            json.dump(cfg, fh)


class TestMcpUnsolicitedLines(Base):
    def case(self, **over):
        doc = {"id": "m1", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}, {"method": "ping"}]}
        doc.update(over)
        return schema.validate_case(doc)

    def run_stub(self, c, **cfg):
        return execute.run_case(c, McpStub(self.tmp, **cfg).path)

    def test_a_clean_server_has_no_unsolicited_lines(self):
        r = self.run_stub(self.case())
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(len(r["observed"]["messages"]), 2)
        self.assertEqual(r["observed"]["unsolicited"], [])

    def test_a_second_answer_to_one_request_is_kept(self):
        r = self.run_stub(self.case(), double=True)
        self.assertEqual(len(r["observed"]["messages"]), 2)
        self.assertEqual(len(r["observed"]["unsolicited"]), 2)

    def test_a_notification_nobody_asked_for_is_kept(self):
        r = self.run_stub(self.case(), notify_first="secret-ish text")
        self.assertEqual(len(r["observed"]["unsolicited"]), 2)
        self.assertEqual(r["observed"]["unsolicited"][0]["json"]["method"], "notifications/message")

    def test_a_banner_after_the_last_reply_is_kept(self):
        r = self.run_stub(self.case(), banner="goodbye banner")
        self.assertEqual(r["observed"]["unsolicited"], [{"text": "goodbye banner"}])

    def test_an_extra_line_is_a_difference_against_a_clean_golden(self):
        c = self.case()
        stub = McpStub(self.tmp)
        rec = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(rec["ok"], suite.render(rec))
        same = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(same["ok"], suite.render(same))
        for extra in ({"double": True}, {"notify_first": "x"}, {"banner": "bye"}):
            with self.subTest(extra=extra):
                stub.set(**extra)
                s = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
                self.assertFalse(s["ok"], suite.render(s))
                self.assertIn("unsolicited", [d["path"].split("[")[0] for d in s["reports"][0]["diffs"]])

    def test_a_secret_in_an_unsolicited_line_is_forbid_scanned(self):
        c = self.case(forbid=["hunter2"])
        r = self.run_stub(c, banner="leaked HUNTER2")
        self.assertEqual([f["code"] for f in compare.own_assertions(c, r["observed"], r["raw"], r["forbid"])], ["forbid-hit"])
        clean = self.run_stub(self.case(forbid=["hunter2"]))
        self.assertEqual(compare.own_assertions(c, clean["observed"], clean["raw"], clean["forbid"]), [])


# ---------------------------------------------------------------------------
# LOW: the oracle's provenance, the browser build, int against float
# ---------------------------------------------------------------------------
class TestProvenance(Base):
    def test_a_golden_is_recorded_only_from_the_frozen_python(self):
        c = case()
        stub = Stub(self.tmp, stdout=answer())     # writes no rust stamp, as a Rust build with a broken stamp would
        s = suite.run_suite("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["golden-not-from-frozen-python"])
        self.assertIsNone(suite.read_golden(c, self.goldens))


    def test_replay_refuses_a_golden_that_was_not_recorded_from_bin_iris(self):
        c = case()
        stub = Stub(self.tmp, stdout=answer())
        rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        s = suite.run_suite("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(s), ["golden-not-frozen"])

    def test_the_seed_goldens_name_the_frozen_python_and_its_tree(self):
        contract = json.load(open(os.path.join(schema.CONTRACT_DIR, "cli.json")))["meta"]["iris_tree_sha256"]
        for c in schema.load_cases():
            h = suite.read_golden(c)["recorded_with"]
            if h["impl"] == "rust-reviewed":
                # a golden recorded from the Rust front and read by hand (`record --oracle rust`): it names no Python tree, and a frozen id it replaced
                # says so and carries the sentence of whoever read it (the replay refuses it otherwise, `golden-unreviewed` / `golden-replaced-frozen`)
                self.assertTrue(h["reviewed_by"].strip(), c["id"])
                self.assertEqual(h.get("replaces_frozen", False), c["id"] in suite.frozen_ids(), c["id"])
                self.assertIsNone(h["iris_tree_sha256"], c["id"])
                continue
            self.assertEqual((h["impl"], h["iris_tree_sha256"]), ("bin/iris", contract), c["id"])

    def test_a_browser_case_cannot_be_recorded_without_a_build(self):
        c = case(needs=["browser"])
        for info in ({}, {"browser_build": None}, {"browser_build": ""}):
            with self.subTest(info=info):
                s = rs("record", [c], [c], binary="/nonexistent", workers=1, golden_root=self.goldens, check_census=False, env_info=info)
                self.assertEqual(self.codes(s), ["no-browser-build"])

    def test_a_browser_golden_with_no_build_is_refused_on_replay(self):
        c = case(needs=["browser"])
        suite.write_golden(c, {"exit": 0, "stdout": {}, "stderr": ""}, {"impl": "bin/iris", "browser_build": None}, self.goldens)
        s = suite.run_suite("replay", [c], [c], binary="/nonexistent", workers=1, golden_root=self.goldens, check_census=False,
                            env_info={"browser_build": "Chrome 1"})
        self.assertEqual(self.codes(s), ["golden-without-build"])

    def test_a_browser_golden_is_refused_across_builds_and_when_the_build_is_unknown(self):
        c = case(needs=["browser"])
        suite.write_golden(c, {"exit": 0, "stdout": {}, "stderr": ""}, {"impl": "bin/iris", "browser_build": "Chrome 1"}, self.goldens)
        for info in ({"browser_build": "Chrome 2"}, {"browser_build": None}, {}):
            with self.subTest(info=info):
                s = suite.run_suite("replay", [c], [c], binary="/nonexistent", workers=1, golden_root=self.goldens,
                                    check_census=False, env_info=info)
                self.assertEqual(self.codes(s), ["browser-build-mismatch"])

    def test_int_and_float_are_different_values(self):
        """My reading of D-4: float REPR may differ (spelling, key order), the TYPE of a value may not. `2` against `2.0`
        is a value difference, the not-pass side of a doubt."""
        self.assertFalse(compare.exact_equal(2, 2.0))
        self.assertFalse(compare.exact_equal(2.0, 2))
        self.assertTrue(compare.exact_equal(2, 2))
        self.assertTrue(compare.exact_equal(2.0, 2.0))
        self.assertTrue(compare.exact_equal(0.5, 0.5))
        self.assertFalse(compare.exact_equal(True, 1))
        self.assertTrue(compare.compare(case(), {"stdout": {"n": 2}}, {"stdout": {"n": 2.0}}, []))

    def test_int_against_float_is_different_end_to_end(self):
        c = case()
        _, rep = self.record_replay(c, {"stdout": answer(n=2)}, {"stdout": answer(n=2.0)})
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["counts"], {"different": 1})

    def test_a_range_rule_still_takes_an_int_for_a_float_golden(self):
        c = case(expect={"stdout.duration_s": {"rule": "range", "min": 0, "max": 9}})
        self.assertEqual(compare.compare(c, {"stdout": {"duration_s": 1.5}}, {"stdout": {"duration_s": 3}}, schema.load_allowed()), [])


# ---------------------------------------------------------------------------
# review round 2: forms iris writes itself and Rust's escape; drop-rows run-time lock; colour-near only; jsonrpc exact
# ---------------------------------------------------------------------------
class TestForbidIrisAndRustSpellings(Base):
    """Each form below is a spelling a leaking build writes. `iris.withhold.forms` covers the three iris escapers; the
    Rust port must reproduce them byte for byte, so the harness's net must see them too (P6-05 leaked a tab password
    through exactly these)."""

    def hit(self, secret, written):
        from conformance.harness import forms
        return forms.hits([secret], written) == [0]

    def test_text_flat_turns_a_tab_secret_into_a_space(self):
        self.assertTrue(self.hit("pass\tword", "stdout pass word more"))
        self.assertFalse(self.hit("pass\tword", "stdout password more"))

    def test_text_flat_collapses_whitespace_runs(self):
        self.assertTrue(self.hit("a \t\n b", "x a b y"))

    def test_text_printable_spells_a_bidi_control_as_a_hex_escape(self):
        self.assertTrue(self.hit("pa‮ss", "pa\\x202ess"))
        self.assertTrue(self.hit("pass\x1bword", "pass\\x1bword"))
        self.assertTrue(self.hit("pass\tword", "pass\\tword"))

    def test_text_printable_spells_a_line_separator_as_x_and_four_hex(self):
        # listing writes U+2028 as backslash-u2028, printable as backslash-x2028: only printable's spelling is this one
        self.assertTrue(self.hit("a" + chr(0x2028) + "b", "a" + chr(92) + "x2028b"))

    def test_text_listing_spells_line_separators(self):
        self.assertTrue(self.hit("a b", "a\\u2028b"))
        self.assertTrue(self.hit("a\x85b", "a\\x85b"))

    def test_rust_debug_and_unicode_escapes(self):
        self.assertTrue(self.hit("pass\x1bword", "pass\\u{1b}word"))
        self.assertTrue(self.hit("päss", "p\\u{e4}ss"))
        self.assertTrue(self.hit("päss", "\\u{70}\\u{e4}\\u{73}\\u{73}"))
        self.assertTrue(self.hit('a"b', 'a\\"b'))
        self.assertTrue(self.hit("a\nb", "a\\nb"))

    def test_html_numeric_entities(self):
        self.assertTrue(self.hit("päss", "p&#228;ss"))
        self.assertTrue(self.hit("päss", "p&#xe4;ss"))
        self.assertTrue(self.hit("päss", "p&#xE4;ss"))
        self.assertTrue(self.hit("pw", "&#112;&#119;"))

    def test_none_of_the_new_spellings_hit_innocent_text(self):
        for secret in ("pass\tword", "pa‮ss", "pass\x1bword", "päss"):
            with self.subTest(secret=secret):
                self.assertFalse(self.hit(secret, "nothing to see here, a plain line"))

    def test_end_to_end_a_flat_spelling_in_stdout_is_a_forbid_hit(self):
        c = case(forbid=["pass\tword"], parse={"stdout": "text"})
        stub = Stub(self.tmp, stdout="reason: typed pass word into the field")
        r = execute.run_case(c, stub.path)
        self.assertEqual([f["code"] for f in compare.own_assertions(c, r["observed"], r["raw"], r["forbid"])], ["forbid-hit"])


class TestDropRowsRunTimeLock(unittest.TestCase):
    """C-18 at run time: an entry that loads (free selector) must still not drop a row that carries an Exact value."""
    ENTRY = {"id": "d", "kind": "normaliser", "op": "drop-rows", "where": {"why": "server-busy"}, "fields": ["**.rows"],
             "decision": "C-20", "row": "P8-07", "reason": "r"}

    def test_the_entry_itself_loads(self):
        doc = "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [self.ENTRY]}) + "\n```\n"
        self.assertEqual(len(schema.parse_allowed(doc)), 1)

    def test_a_row_carrying_a_verdict_cannot_be_dropped(self):
        """The review repro: pass -> fail:blank on the dropped row must not read equal."""
        golden = {"stdout": {"rows": [{"why": "server-busy", "verdict": "pass", "route": "/a"}, {"why": "x"}]}}
        replay = {"stdout": {"rows": [{"why": "server-busy", "verdict": "fail:blank", "route": "/a"}, {"why": "x"}]}}
        for tree in (golden, replay):
            with self.assertRaises(schema.CaseRefused) as cm:
                compare.normalise(tree, (), [self.ENTRY])
            self.assertEqual(cm.exception.code, "normaliser-touches-exact")

    def test_a_row_carrying_a_boolean_or_a_state_word_under_any_key_cannot_be_dropped(self):
        for extra in ({"ok": True}, {"flag": None}, {"note": "refused:no-browser"}, {"n": {"inner": {"arm": "x"}}}, {"state": "a"}):
            with self.subTest(extra=extra):
                row = dict({"why": "server-busy"}, **extra)
                with self.assertRaises(schema.CaseRefused):
                    compare.normalise({"stdout": {"rows": [row]}}, (), [self.ENTRY])

    def test_a_row_of_free_fields_is_dropped_on_both_sides(self):
        row = {"why": "server-busy", "t0": 1.5, "t1": 2.5}
        g = {"stdout": {"rows": [row, {"why": "idle", "t0": 0, "t1": 1}]}}
        a = {"stdout": {"rows": [{"why": "idle", "t0": 0, "t1": 1}]}}
        self.assertEqual(compare.normalise(g, (), [self.ENTRY]), compare.normalise(a, (), [self.ENTRY]))

    def test_the_committed_entry_drops_a_real_gap_row(self):
        entries = schema.load_allowed()
        out = compare.normalise({"stdout": {"film_gaps": [{"t0": 1.0, "t1": 2.0, "why": "server-busy"},
                                                          {"t0": 2.0, "t1": 3.0, "why": "idle"}]}}, (), entries)
        self.assertEqual(out, {"stdout": {"film_gaps": [{"t0": 2.0, "t1": 3.0, "why": "idle"}]}})


class TestAPictureIsNeverZeroBytes(Base):
    """Review P8-10 round 1, LOW-9: 48 shoot cases ranged `png_bytes` from 0, so a binary that wrote an EMPTY picture and still said
    `pass` read equal. A PNG is at least `schema.PNG_MIN_BYTES` (signature 8, IHDR 25, one IDAT 12, IEND 12 = 57: the W3C PNG
    specification's chunk layout); the loader refuses a range that starts below it, and a field that may be 0 is Exact."""

    def test_a_range_below_the_smallest_png_is_refused_and_one_at_the_floor_loads(self):
        self.assertEqual(schema.PNG_MIN_BYTES, 8 + (4 + 4 + 13 + 4) + (4 + 4 + 0 + 4) + (4 + 4 + 0 + 4))
        for bad in ({"rule": "range", "min": 0}, {"rule": "range", "min": 1}, {"rule": "range", "min": schema.PNG_MIN_BYTES - 1},
                    {"rule": "range", "max": 10000000}, {"rule": "range", "min": -5, "max": 10}):
            for path in ("stdout.png_bytes", "stdout**.png_bytes", "messages[*].payload.png_bytes", "stdout.routes[*].png_bytes"):
                with self.subTest(rule=bad, path=path):
                    with self.assertRaises(schema.CaseRefused) as cm:
                        case(expect={path: bad})
                    self.assertEqual(cm.exception.code, "bad-rule")
        case(expect={"stdout.png_bytes": {"rule": "range", "min": schema.PNG_MIN_BYTES}})
        case(expect={"stdout.png_bytes": {"rule": "range", "min": 4000, "max": 900000}})
        # only the picture's byte count has the floor: another counter may still start at 0
        case(expect={"stdout.elapsed": {"rule": "range", "min": 0}})

    def test_every_committed_range_on_a_picture_starts_at_the_floor(self):
        seen = 0
        for c in schema.load_cases():
            for path, rule in c["expect"].items():
                if schema.leaf_name(path) == "png_bytes" and rule["rule"] == "range":
                    seen += 1
                    self.assertGreaterEqual(rule.get("min", -1), schema.PNG_MIN_BYTES, "%s %s" % (c["id"], path))
        self.assertGreater(seen, 40, "the scan found next to no range on a picture: the control reads nothing")

    def test_CONTROL_an_empty_picture_reads_different_and_a_real_one_equal(self):
        c = case(expect={"stdout.png_bytes": {"rule": "range", "min": schema.PNG_MIN_BYTES}})
        real, empty = answer(png_bytes=9000), answer(png_bytes=0)
        _rec, rep = self.record_replay(c, {"stdout": real, "stamp": "python"}, {"stdout": answer(png_bytes=12345), "stamp": "python"})
        self.assertEqual(rep["counts"], {"equal": 1}, suite.render(rep))
        _rec, rep = self.record_replay(c, {"stdout": real, "stamp": "python"}, {"stdout": empty, "stamp": "python"})
        self.assertEqual(rep["counts"], {"different": 1}, suite.render(rep))
        self.assertIn("png_bytes", suite.render(rep))


class TestColourNear(unittest.TestCase):
    RULE = {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 6}

    def test_the_character_class_repro_is_refused_there_is_no_regex_form(self):
        for pattern in ("[0-9a-f]", "[a-z]", "\\w{2}", "\\S\\S", "#", "^#00c800$"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"stdout.colour": {"rule": "property", "property": "regex", "pattern": pattern}})
                self.assertEqual(cm.exception.code, "bad-rule")
                with self.assertRaises(schema.CaseRefused):     # even dressed with a valid expected colour and tolerance
                    case(expect={"stdout.colour": {"rule": "property", "property": "regex", "pattern": pattern,
                                                   "expected": "#00c800", "tolerance": 6}})

    def test_a_colour_rule_needs_a_planted_value_and_a_stated_small_tolerance(self):
        bad = ({"rule": "property", "property": "colour-near", "tolerance": 6},
               {"rule": "property", "property": "colour-near", "expected": "green", "tolerance": 6},
               {"rule": "property", "property": "colour-near", "expected": "#00C800", "tolerance": 6},
               {"rule": "property", "property": "colour-near", "expected": "#00c800"},
               {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 255},
               {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": 33},
               {"rule": "property", "property": "colour-near", "expected": "#00c800", "tolerance": -1})
        for rule in bad:
            with self.subTest(rule=rule):
                with self.assertRaises(schema.CaseRefused) as cm:
                    case(expect={"files.shot.dominant": rule})
                self.assertEqual(cm.exception.code, "bad-rule")
        case(expect={"files.shot.dominant": self.RULE})

    def test_two_different_colours_no_longer_read_equal(self):
        c = case(expect={"stdout.colour": self.RULE})
        entries = schema.load_allowed()
        self.assertEqual(compare.compare(c, {"stdout": {"colour": "#00c800"}}, {"stdout": {"colour": "#00c803"}}, entries), [])
        self.assertTrue(compare.compare(c, {"stdout": {"colour": "#00c800"}}, {"stdout": {"colour": "#ff0000"}}, entries))

    def test_a_golden_that_is_not_the_planted_colour_is_a_difference_even_if_the_replay_equals_it(self):
        c = case(expect={"stdout.colour": self.RULE})
        entries = schema.load_allowed()
        self.assertTrue(compare.compare(c, {"stdout": {"colour": "#ff0000"}}, {"stdout": {"colour": "#ff0000"}}, entries))

    def test_the_seed_case_names_its_planted_colour(self):
        c = [x for x in schema.load_cases() if x["id"] == "shoot-planted-colour"][0]
        self.assertEqual(c["expect"]["files.shot_png.dominant"]["expected"], "#00c800")


class TestMcpJsonrpcMember(Base):
    def case(self):
        return schema.validate_case({"id": "m1", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}]})

    def test_the_reply_keeps_its_jsonrpc_member(self):
        r = execute.run_case(self.case(), McpStub(self.tmp).path)
        self.assertEqual(r["observed"]["messages"][0]["jsonrpc"], "2.0")

    def test_a_reply_without_jsonrpc_or_with_another_version_is_a_difference(self):
        c = self.case()
        stub = McpStub(self.tmp)
        rec = rs("record", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(rec["ok"], suite.render(rec))
        self.assertTrue(rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False,
                           env_info={})["ok"])
        for cfg in ({"jsonrpc": None}, {"jsonrpc": "1.0"}, {"jsonrpc": 2}):
            with self.subTest(cfg=cfg):
                stub.set(**cfg)
                s = rs("replay", [c], [c], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
                self.assertFalse(s["ok"], suite.render(s))
                self.assertIn("jsonrpc", " ".join(d["path"] + " " + d["why"] + " " + d["golden"] + " " + d["actual"]
                                                  for d in s["reports"][0]["diffs"]))

    def test_jsonrpc_is_an_exact_name(self):
        self.assertTrue(schema.is_exact_name("jsonrpc"))
        with self.assertRaises(schema.CaseRefused):
            schema.validate_case({"id": "m2", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}],
                                  "expect": {"messages[*].jsonrpc": {"rule": "free-text"}}})


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------
class TestCommandLine(unittest.TestCase):
    def run_cli(self, *args):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, "-B", "-m", "conformance.harness"] + list(args), cwd=REPO, env=env,
                              capture_output=True, text=True, timeout=300)

    def test_check_loads_the_suite(self):
        p = self.run_cli("check")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("%d case(s) load" % len(schema.load_cases()), p.stdout)

    def test_census_agrees(self):
        p = self.run_cli("census")
        self.assertEqual(p.returncode, 0, p.stdout)


    def test_a_wrong_expected_count_fails(self):
        p = self.run_cli("replay", "--no-browser", "--id", "ports-free", "--expect-cases", "2")
        self.assertEqual(p.returncode, 1)
        self.assertIn("case-count", p.stdout)


if __name__ == "__main__":
    unittest.main()


# =============================================================================================================
# P8-09: the security rows (`conformance/cases/**/sec-*.json`), and a negative control for every guard they rely on.
#
# A security row passes while the property is broken only if its guard cannot bite. So each `forbid` guard kind has a control
# that PLANTS the secret in the output the guard watches and shows the row fail (and the same case without the plant is clean), the
# containment expectation has controls for a deleted canary and a killed stranger, and the film expectation has controls for a
# planted colour frame, a missing control colour and a film nobody can decode. The table that produces the cases is
# `conformance/tools/gen_security_cases.py`; `TestTheTable` fails when a file and the table disagree, when the count leaves 150 to
# 200, or when an MCP case is owned before P8-40. (These tests live in this module because every test module needs a start in the
# recorded fixture run, `conformance/fixtures/served/`, and this one has it.)
# =============================================================================================================
import base64  # noqa: E402

from conformance.harness import filmprobe  # noqa: E402
from conformance.harness import forms  # noqa: E402

SECRET = "fkdeadbeef-0123ab-pwQ9"
GENERATOR = os.path.join(REPO, "conformance", "tools", "gen_security_cases.py")
FFMPEG = filmprobe.ffmpeg_path()


def b64(text):
    return base64.b64encode(text.encode("utf-8") if isinstance(text, str) else text).decode()


def codes(c, run):
    return [f["code"] for f in compare.own_assertions(c, run["observed"], run["raw"], run["forbid"])]


class TestTheTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = [c for c in schema.load_cases() if c["id"].startswith("sec-")]

    def test_the_count_and_every_case_has_one_valid_owner(self):
        # The row text says 150 to 200. The first recording was 200; the audit's findings (a link inside a deletable profile dir, a
        # symlinked parent, an exe that differs, a copy that survives its original, hard links, table-driven numerics) added rows,
        # so the ceiling here is the measured count with a little room, and the overshoot is stated in the PR.
        self.assertGreaterEqual(len(self.cases), 150)
        self.assertLessEqual(len(self.cases), 240)
        for c in self.cases:
            self.assertRegex(c["owner"], r"^P8-\d\d[a-z]?$")
            if c["face"] == "mcp":
                self.assertGreaterEqual(int(c["owner"][3:5]), 40, "an MCP case owned before P8-40: %s" % c["id"])

    def test_the_files_on_disk_are_what_the_table_writes(self):
        p = subprocess.run([sys.executable, "-B", GENERATOR, "--check"], cwd=REPO, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_every_case_that_types_a_secret_forbids_it_and_scans_a_directory(self):
        for c in self.cases:
            if c["tag"] in ("credential-adversarial", "shield-live") and c["id"] not in (
                    "sec-film-live-control-plain-field", "sec-flow-run-refuses-a-placeholder", "sec-flow-save-after-upload",
                    "sec-flow-validate-placeholder", "sec-flow-validate-upload-kind"):
                with self.subTest(case=c["id"]):
                    self.assertTrue(c["forbid"], "a credential row with no forbid")
                    self.assertTrue(c["files"].get("scan"), "a credential row that scans no file")

    def test_every_secret_is_unique_to_its_case_and_never_a_real_looking_credential(self):
        seen = {}
        for c in self.cases:
            for f in c["forbid"]:
                if isinstance(f, str):
                    self.assertTrue(f.startswith("fk") and "-pw" in f, "not a generated fake token: %s" % c["id"])
                    self.assertNotIn(f, seen, "a token reused by %s and %s" % (c["id"], seen.get(f)))
                    seen[f] = c["id"]

    def test_each_q7_case_is_held_and_says_what_is_held(self):
        held = [c for c in self.cases if c.get("held_on")]
        self.assertEqual(sorted(c["id"] for c in held),
                         ["sec-num-mcp-shoot-settle-negative", "sec-num-shoot-settle-negative", "sec-policy-mcp-data-url"])
        for c in held:
            self.assertEqual(c["held_on"], "Q-7")
            self.assertIn("Q-7", c["note"])

    def test_the_security_cases_carry_the_tags_their_prefix_reserves(self):
        want = {"sec-upload-": "upload-adversarial", "sec-cred-": "credential-adversarial", "sec-film-": "shield-live"}
        for prefix, tag in want.items():
            for c in self.cases:
                if c["id"].startswith(prefix):
                    self.assertEqual(c["tag"], tag, c["id"])
        for c in self.cases:
            if c["id"].startswith("sec-flow-") and "validate" not in c["id"] and "run-refuses" not in c["id"]:
                self.assertEqual(c["tag"], "credential-adversarial", c["id"])

    def test_every_numeric_of_the_contract_is_covered_or_named_as_debt(self):
        p = subprocess.run([sys.executable, "-B", GENERATOR, "--coverage"], cwd=REPO, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        cov = json.loads(p.stdout)
        self.assertEqual(cov["mcp_debt_unnamed"], [], "a numeric MCP input nobody exercises and nobody named (see UNCOVERED in sec_numeric.py)")
        self.assertGreater(len(cov["mcp_covered"]), 30)
        with open(os.path.join(REPO, "conformance", "cases", "SECURITY-REVIEW.md"), encoding="utf-8") as fh:
            text = fh.read()
        for tool_name, prop in cov["mcp_debt"]:
            self.assertIn("%s.%s" % (tool_name, prop), text, "coverage debt not listed in SECURITY-REVIEW.md")
        for cmd, flag in cov["cli_debt"]:
            self.assertIn("`%s %s`" % (cmd, flag), text, "coverage debt not listed in SECURITY-REVIEW.md")

    def test_every_numeric_row_reaches_its_validator(self):
        """`covered` once meant only that a name was in a table: six numerics (`max_upload_mb`, `max_download_mb`, `idle_ms`, a
        measure `nth`, a check `deadline` and `nth`) were refused by an unrelated precondition first, or answered byte-identically
        whatever the value, and a port with the upload cap removed replayed 245 of 245. A property counts only when its answers (a)
        carry no precondition refusal ("only means something with", "does not belong to", "needs a role or a name") and (b) are not
        all the same."""
        p = subprocess.run([sys.executable, "-B", GENERATOR, "--coverage"], cwd=REPO, capture_output=True, text=True, timeout=120)
        cov = json.loads(p.stdout)
        gold = {}
        for tool_name, calls in cov["reach"].items():
            case_id = "sec-num-mcp-" + tool_name.replace("iris_", "").replace("_", "-")
            owner = next(c["owner"] for c in schema.load_cases() if c["id"] == case_id)
            with open(os.path.join(REPO, "conformance", "goldens", owner, case_id + ".json"), encoding="utf-8") as fh:
                gold[tool_name] = json.load(fh)["observed"]["messages"]
            by_prop = {}
            for prop, value, index in calls:
                m = gold[tool_name][index]
                text = json.dumps(m.get("payload") if m.get("payload") is not None else m.get("result"), sort_keys=True)
                by_prop.setdefault(prop, []).append(text)
            for prop, answers in by_prop.items():
                with self.subTest(tool=tool_name, prop=prop):
                    for a in answers:
                        for phrase in ("only means something with", "does not belong to", "needs a role or a name"):
                            self.assertNotIn(phrase, a, "%s.%s never reaches its validator" % (tool_name, prop))
                    if [tool_name, prop] in cov["silent"]:
                        self.assertEqual(len(set(answers)), 1, "a named-silent numeric now answers differently: unname it")
                    elif len(set(answers)) == 1:
                        # identical answers are a validator's refusal only if the answer NAMES the property; anything else
                        # is a value that changed nothing (an answer byte-identical for NaN and 1e999 and nothing said)
                        self.assertIn(prop, answers[0], "%s.%s: every value got the same answer and none names it" % (tool_name, prop))

    def test_the_review_file_lists_every_case(self):
        with open(os.path.join(REPO, "conformance", "cases", "SECURITY-REVIEW.md"), encoding="utf-8") as fh:
            text = fh.read()
        missing = [c["id"] for c in self.cases if "`%s`" % c["id"] not in text]
        self.assertEqual(missing, [], "cases with no review line")
        self.assertIn("%d cases reviewed" % len(self.cases), text)


class TestEveryForbidGuardBites(unittest.TestCase):
    """The guard kinds: stdout, stderr, a state file, the session log, a flow file, a sidecar, each escaped form."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sec-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_stub(self, c, **stub):
        return execute.run_case(c, Stub(self.tmp, **stub).path)

    def scanning(self, where, secret=SECRET):
        return case(forbid=[secret], files={"scan": [{"path": where, "min_files": 1}]})

    def test_stdout(self):
        c = case(forbid=[SECRET])
        self.assertEqual(codes(c, self.run_stub(c, stdout=answer(note=SECRET))), ["forbid-hit"])
        self.assertEqual(codes(c, self.run_stub(c, stdout=answer())), [])

    def test_stderr(self):
        c = case(forbid=[SECRET])
        self.assertEqual(codes(c, self.run_stub(c, stdout=answer(), stderr="boom " + SECRET)), ["forbid-hit"])
        self.assertEqual(codes(c, self.run_stub(c, stdout=answer(), stderr="boom")), [])

    def test_a_state_file_the_session_log_a_flow_and_a_sidecar_each_under_a_scanned_directory(self):
        # (guard, where the stub writes (an environment variable the harness set), the directory the case scans)
        for name, written, where in (("registry", "$IRIS_SESSIONS", "$TMP"), ("session log", "$TMPDIR/log.jsonl", "$TMP/tmp"),
                                     ("flow file", "$XDG_CONFIG_HOME/login.flow.json", "$CFG"),
                                     ("sidecar", "$TMPDIR/film.mp4.json", "$TMP/tmp")):
            with self.subTest(guard=name):
                c = self.scanning(where)
                r = self.run_stub(c, stdout=answer(), write={written: b64('{"typed": "%s"}' % SECRET)})
                self.assertIn("forbid-hit", codes(c, r), name)
                r2 = self.run_stub(c, stdout=answer(), write={written: b64("{}")})
                self.assertEqual(codes(c, r2), [], name)

    def test_a_scan_that_read_nothing_is_not_a_clean_scan(self):
        c = case(forbid=[SECRET], files={"scan": [{"path": "$TMP/cwd", "min_files": 1}]})
        self.assertEqual(codes(c, self.run_stub(c, stdout=answer())), ["scan-empty"])

    def test_every_escaped_form_is_found_in_the_raw_bytes(self):
        secret = 'fk12ab"\\q<b>&\u00e9 aa  bb%20' + "-pw"
        spellings = {"raw": secret, "json": json.dumps(secret)[1:-1], "json-utf8": json.dumps(secret, ensure_ascii=False)[1:-1],
                     "repr": repr(secret)[1:-1], "html": __import__("html").escape(secret),
                     "percent": __import__("urllib.parse", fromlist=["x"]).quote(secret, safe=""),
                     "plus": __import__("urllib.parse", fromlist=["x"]).quote_plus(secret),
                     "unicode-escape": secret.encode("unicode_escape").decode(), "folded": secret.casefold(),
                     "flat": " ".join(secret.split())}
        for form, text in spellings.items():
            with self.subTest(form=form):
                self.assertTrue(forms.hits([secret], ("prefix " + text + " suffix").encode("utf-8")), form)
        self.assertFalse(forms.hits([secret], b"nothing of it here"))

    def test_each_spelling_the_escape_table_does_not_write_is_found_and_its_clean_twin_is_not(self):
        import bz2
        import gzip
        import io
        import zipfile
        import zlib
        secret = "fkea5355-3693bb-pw"
        spellings = {
            "base64-aligned": base64.b64encode(secret.encode()), "base64-offset-1": base64.b64encode(b"x" + secret.encode() + b"yz"),
            "base64-offset-2": base64.b64encode(b"xy" + secret.encode()), "base64-url": base64.urlsafe_b64encode(b"\xfb" + secret.encode()),
            "base32": base64.b32encode(b"ab" + secret.encode()), "hex": secret.encode().hex().encode(),
            "hex-upper": secret.encode().hex().upper().encode(), "gzip": gzip.compress(secret.encode()),
            "zlib": zlib.compress(secret.encode()), "bzip2": bz2.compress(secret.encode()),
            "zip": (lambda b: (zipfile.ZipFile(b, "w").writestr("log.txt", secret), b.getvalue())[1])(io.BytesIO()),
            "one-character-per-line": "\n".join(secret).encode(), "one-key-per-record": "".join('{"cdp": "key", "text": "%s"}\n' % c for c in secret).encode(),
            "split-by-ansi": (secret[:9] + "\x1b[0m\x1b[1m" + secret[9:]).encode(), "soft-wrapped": "\n  ".join(secret[i:i + 5] for i in range(0, len(secret), 5)).encode(),
            "truncated-prefix": ("typed " + secret[:16] + "...").encode(), "truncated-suffix": ("..." + secret[-14:]).encode(),
            "reversed": secret[::-1].encode(), "utf-16-le": secret.encode("utf-16-le"), "utf-16-be": secret.encode("utf-16-be"),
            "zero-width": "\u200b".join(secret).encode(),
            "cdp-trace-of-the-typing": self.cdp_trace(secret),
            "cdp-trace-one-record-per-line-pretty": b"\n".join(json.dumps(json.loads(l), indent=1).encode() for l in self.cdp_trace(secret).split(b"\n")),
            "one-character-per-line-json": "\n".join(json.dumps({"c": c}) for c in secret).encode(),
        }
        for name, blob in spellings.items():
            with self.subTest(spelling=name):
                self.assertEqual(forms.hits([secret], blob), [0], name)
                self.assertEqual(forms.hits([secret], b"clean " + os.urandom(0) + b"text without it {\"a\": \"b\"} fk0000"), [], name)
        # a different token's prefix is not this token's
        self.assertEqual(forms.hits([secret], b"fkea5355-aaaaaa-pw"), [])

    @staticmethod
    def cdp_trace(secret):
        """What a CDP trace log of the typing is: the shape of the frozen Python's own key events (the key-event builder of
        `iris/actions_input.py`, which a test may not import by name: a keyDown with key, code, the virtual key codes, text and
        unmodifiedText, then a keyUp with the same key and no text), one JSON line each: FOUR one-character values per character."""
        lines = []
        for n, c in enumerate(secret):
            down = {"type": "keyDown", "modifiers": 0, "key": c, "code": "Key" + c.upper(), "windowsVirtualKeyCode": ord(c.upper()),
                    "nativeVirtualKeyCode": ord(c.upper()), "text": c, "unmodifiedText": c}
            up = dict(down, type="keyUp")
            up.pop("text")
            up.pop("unmodifiedText")
            for params in (down, up):
                lines.append(json.dumps({"id": 2 * n, "method": "Input.dispatchKeyEvent", "params": params}))
        return "\n".join(lines).encode()

    def test_a_key_event_trace_is_found_and_trace_noise_without_the_secret_is_not(self):
        secret = "fkea5355-3693bb-pw"
        self.assertEqual(forms.hits([secret], self.cdp_trace(secret)), [0])
        self.assertEqual(forms.hits([secret], self.cdp_trace("zzzzzzzzzzzzzzzzzz")), [])
        self.assertEqual(forms.hits([secret], self.cdp_trace("fkea5355-0000aa-qq")), [], "a shared prefix is not the secret")

    def test_a_compressed_file_under_a_scanned_directory_is_opened(self):
        import gzip
        c = self.scanning("$TMP/tmp")
        r = self.run_stub(c, stdout=answer(), write={"$TMPDIR/log.gz": b64(gzip.compress(('{"typed": "%s"}' % SECRET).encode()))})
        self.assertEqual(codes(c, r), ["forbid-hit"])
        r2 = self.run_stub(c, stdout=answer(), write={"$TMPDIR/log.gz": b64(gzip.compress(b"{}"))})
        self.assertEqual(codes(c, r2), [])

    def test_a_scan_never_blocks_on_a_pipe_and_names_it(self):
        c = case(forbid=[SECRET], state={"fifos": ["$TMP/tmp/pipe"]}, files={"scan": [{"path": "$TMP/tmp", "min_files": 1}]})
        t0 = time.monotonic()
        r = self.run_stub(c, stdout=answer(), write={"$TMPDIR/a.txt": b64("x")})
        self.assertLess(time.monotonic() - t0, 20, "the scan blocked on a FIFO")
        self.assertEqual(r["observed"]["files"]["scan:tmp"], {"enough": True, "not_regular": 1})

    def test_an_mcp_server_line_and_the_raw_stream_are_scanned_the_same_way(self):
        c = schema.validate_case({"id": "m1", "face": "mcp", "owner": "P8-40", "forbid": [SECRET],
                                  "script": [{"method": "ping"}]})
        leak = {"stdout": ('{"jsonrpc":"2.0","id":1,"result":{"note":"%s"}}' % SECRET).encode(), "stderr": b"", "files": {}}
        self.assertEqual([f["code"] for f in compare.own_assertions(c, {"exit": 0, "messages": [], "unsolicited": []}, leak, c["forbid"])],
                         ["forbid-hit"])
        err = {"stdout": b"", "stderr": ("iris mcp: " + SECRET).encode(), "files": {}}
        self.assertEqual([f["code"] for f in compare.own_assertions(c, {"exit": 0, "messages": [], "unsolicited": []}, err, c["forbid"])],
                         ["forbid-hit"])

    def test_a_hit_is_reported_by_place_and_never_by_the_secret(self):
        c = case(forbid=[SECRET])
        found = compare.own_assertions(c, {"exit": 0, "stdout": "", "stderr": ""},
                                       {"stdout": SECRET.encode(), "stderr": b"", "files": {}}, c["forbid"])
        self.assertNotIn(SECRET, json.dumps(found))


class TestTheWaitMaskTakesOnlyTheSeconds(unittest.TestCase):
    """`wait-seconds` (D-4 Range) masks the NUMBER of seconds in a met wait's reason and nothing else: the clamp note, the poll count
    and the template stay Exact, so a port that drops the note (a silent clamp) reads DIFFERENT."""
    REASON = 'textbox "Name" is visible after %ss (1 poll): textbox "Name" is visible. A met wait changes no verdict%s'

    def answer(self, seconds="0.006", note="; timeout was not finite, using 5.0", polls=None):
        reason = self.REASON % (seconds, note)
        if polls:
            reason = reason.replace("(1 poll)", "(%d polls)" % polls)
        return {"messages": [{"method": "tools/call", "payload": {"state": "waited", "reason": reason}}]}

    def differs(self, golden, actual):
        entries = schema.load_allowed()
        c = schema.validate_case({"id": "w1", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}]})
        g, a = compare.normalise(golden, (), entries), compare.normalise(actual, (), entries)
        return compare.compare(c, g, a, entries)

    def test_other_seconds_are_equal(self):
        self.assertEqual(self.differs(self.answer("0.006"), self.answer("0.031")), [])

    def test_a_dropped_clamp_note_is_different(self):
        self.assertTrue(self.differs(self.answer(), self.answer(note="")))

    def test_a_changed_clamp_note_is_different(self):
        self.assertTrue(self.differs(self.answer(), self.answer(note="; timeout -1.0 was below 0.0, clamped")))

    def test_a_different_poll_count_is_different(self):
        self.assertTrue(self.differs(self.answer(), self.answer(polls=4)))

    def test_the_mask_names_no_free_text_rule(self):
        entry = [e for e in schema.load_allowed() if e["id"] == "wait-seconds"][0]
        self.assertEqual((entry["kind"], entry["op"]), ("normaliser", "mask-regex"))
        self.assertFalse([e for e in schema.load_allowed() if e.get("rule") == "free-text" and "reason" in " ".join(e["fields"])
                          and (e.get("when") or {}).get("equals") == "waited"])


class TestTheTakeEntriesBiteOnlyWhereTheyShould(unittest.TestCase):
    """P8-44 review round 1, F3 and F4. Three entries the row widened for the MCP face of a take reach no further than the take's own readings.

    `range-take-timeline-clock` ranges a cursor sample's TIME (`samples[*][0]`) and not its x and y (positions of a seeded pointer: a glide that draws the hand somewhere else reads DIFFERENT), and
    a case may not range a field merely NAMED `t` or `window` elsewhere. `held-seconds-in-step-reason` masks the seconds a PAUSE held (a reason that starts `held for`) and not the seconds of a
    caller's own `--hold` that a failed release names mid-sentence, on either face. `record-no-file-reason-measures` masks the two numbers of one sentence, in the one field."""
    TAKE = "st-mcp-record-a-take-writes-a-film-and-a-sidecar"
    RELEASE = 'key "Enter" on button "Go" was held for %ss and the release did NOT happen, so the key may be stuck'
    RELAYED = "%s frame(s) relayed over %ss into film.mp4"

    @classmethod
    def setUpClass(cls):
        cls.entries = schema.load_allowed()
        cls.case = [c for c in schema.load_cases() if c["id"] == cls.TAKE][0]
        cls.golden = suite.read_golden(cls.case)["observed"]

    def differs(self, golden, actual, face="mcp"):
        if face == "mcp":
            c = schema.validate_case({"id": "w1", "face": "mcp", "owner": "P8-44", "script": [{"method": "ping"}]})
        else:
            c = schema.validate_case({"id": "w2", "face": "cli", "owner": "P8-44", "argv": ["record", "x", "--json"]})
        g, a = compare.normalise(golden, (), self.entries), compare.normalise(actual, (), self.entries)
        return compare.compare(c, g, a, self.entries)

    def take_with(self, edit):
        import copy
        tree = copy.deepcopy(self.golden)
        payload = [m for m in tree["messages"] if (m.get("payload") or {}).get("timeline")][0]["payload"]
        edit(payload)
        return tree

    def vs_golden(self, edit):
        g = compare.normalise(self.golden, (), self.entries)
        a = compare.normalise(self.take_with(edit), (), self.entries)
        return compare.compare(self.case, g, a, self.entries)

    # -- F3: range-take-timeline-clock --------------------------------------------------------------------------------------------------

    def test_a_cursor_samples_time_is_a_range_and_its_position_is_exact(self):
        def sample(i, v):
            def edit(p):
                p["timeline"]["cursor"]["samples"][0][i] = v
            return edit
        self.assertTrue(self.golden_has_a_sample())
        self.assertEqual(self.vs_golden(sample(0, 1.5)), [], "a sample's time is this run's clock")
        self.assertTrue(self.vs_golden(sample(0, 900.0)), "a time past the take's own bound")
        self.assertTrue(self.vs_golden(sample(1, 1.0)), "a hand drawn at another x must read DIFFERENT, it is a position and not a clock")
        self.assertTrue(self.vs_golden(sample(2, 1.0)), "a hand drawn at another y must read DIFFERENT")

    def golden_has_a_sample(self):
        p = [m for m in self.golden["messages"] if (m.get("payload") or {}).get("timeline")][0]["payload"]
        return bool(p["timeline"]["cursor"]["samples"])

    def test_a_case_may_not_range_a_position_or_a_field_that_is_only_named_t_or_window(self):
        rule = {"rule": "range", "min": 0, "max": 840}
        for path in ("messages[*].payload.timeline.cursor.samples[*][*]", "messages[*].payload.timeline.cursor.samples[*][1]", "messages[*].payload.window[*]",
                     "messages[*].payload.t", "messages[*].payload.timeline.cursor.clicks[*].point[*]", "stdout.session.window[*]"):
            with self.subTest(path=path):
                with self.assertRaises(schema.CaseRefused) as raised:
                    schema.validate_case({"id": "w3", "face": "mcp", "owner": "P8-44", "script": [{"method": "ping"}], "expect": {path: rule}})
                self.assertEqual(raised.exception.code, "unlisted-widening")

    def test_the_clock_paths_the_entry_names_are_each_still_ranged(self):
        entry = [e for e in self.entries if e["id"] == "range-take-timeline-clock"][0]
        for path in ("messages[*].payload.timeline.steps[*].t_acted", "stdout.timeline.steps[*].t_action", "stdout.timeline.steps[*].target.t",
                     "stdout.timeline.clock.span_check.container_s", "messages[*].payload.timeline.clock.span_check.diff_s",
                     "messages[*].payload.timeline.cursor.clicks[*].t", "stdout.timeline.cursor.clicks[*].window[*]", "stdout.timeline.cursor.samples[*][0]"):
            with self.subTest(path=path):
                self.assertTrue(any(schema.path_matches(f, path) for f in entry["fields"]))

    # -- F4: held-seconds-in-step-reason ------------------------------------------------------------------------------------------------

    @staticmethod
    def step_reason(face, reason):
        row = {"state": "acted", "reason": reason}
        return {"messages": [{"payload": {"steps": [row]}}]} if face == "mcp" else {"exit": 0, "stdout": {"steps": [row]}}

    def test_a_pause_reasons_seconds_are_masked_on_both_faces(self):
        for face in ("mcp", "cli"):
            with self.subTest(face=face):
                self.assertEqual(self.differs(self.step_reason(face, "held for 0.500s"), self.step_reason(face, "held for 0.501s"), face), [])
                self.assertEqual(self.differs(self.step_reason(face, "held for 1.000s; seconds was not finite, using 1.0"),
                                              self.step_reason(face, "held for 1.003s; seconds was not finite, using 1.0"), face), [])

    def test_a_callers_own_hold_in_a_failed_release_is_exact_on_both_faces(self):
        for face in ("mcp", "cli"):
            with self.subTest(face=face):
                self.assertEqual(self.differs(self.step_reason(face, self.RELEASE % "0.9"), self.step_reason(face, self.RELEASE % "0.9"), face), [])
                self.assertTrue(self.differs(self.step_reason(face, self.RELEASE % "0.9"), self.step_reason(face, self.RELEASE % "0"), face),
                                "a release that names the wrong hold must read DIFFERENT")

    def test_the_pause_template_stays_exact(self):
        for face in ("mcp", "cli"):
            with self.subTest(face=face):
                self.assertTrue(self.differs(self.step_reason(face, "held for 0.500s"), self.step_reason(face, "waited for 0.500s"), face))
                self.assertTrue(self.differs(self.step_reason(face, "held for 0.500s"), self.step_reason(face, "held for 0.500 s"), face))

    # -- F4: record-no-file-reason-measures ---------------------------------------------------------------------------------------------

    @staticmethod
    def top(face, reason, key="reason"):
        return {"messages": [{"payload": {key: reason}}]} if face == "mcp" else {"exit": 0, "stdout": {key: reason}}

    def test_the_relayed_sentences_numbers_are_masked_in_the_one_field_on_both_faces(self):
        for face in ("mcp", "cli"):
            with self.subTest(face=face):
                self.assertEqual(self.differs(self.top(face, self.RELAYED % ("2", "0.04")), self.top(face, self.RELAYED % ("9", "1.50")), face), [])
                # the sentence around the numbers stays Exact
                self.assertTrue(self.differs(self.top(face, self.RELAYED % ("2", "0.04")), self.top(face, "2 frame(s) carried over 0.04s into film.mp4"), face))
                self.assertTrue(self.differs(self.top(face, self.RELAYED % ("2", "0.04")), self.top(face, self.RELAYED % ("2", "0.04") + " and more"), face))
                # the same sentence under another key is not covered
                self.assertTrue(self.differs(self.top(face, self.RELAYED % ("2", "0.04"), "note"), self.top(face, self.RELAYED % ("9", "1.50"), "note"), face))

    def test_an_act_batch_reason_is_not_reached_by_the_relayed_mask(self):
        for face in ("mcp", "cli"):
            with self.subTest(face=face):
                self.assertTrue(self.differs(self.step_reason(face, self.RELAYED % ("2", "0.04")), self.step_reason(face, self.RELAYED % ("9", "1.50")), face))


class TestTheFlowDriftMaskTakesOnlyTheVersion(unittest.TestCase):
    """`flow-environment-iris-version-now` (C-19, P8-39) masks the version a flow replay names as `now` in an `iris_version` drift row, and
    nothing else: the field name, `recorded`, the number of rows and the clause every reason carries stay Exact, so a port that words the
    drift note another way, drops it or adds a row reads DIFFERENT. A recording that names the build that answers is no twin of it: the Python
    replaying its own flow has no drift to report, and no mask may equate a note with its absence."""
    CLAUSE = "; the environment disagrees with the recording in 1 field(s): iris_version"
    NOTE = "; note the environment disagrees with the recording in 1 field(s) (iris_version), which is the likeliest explanation if a step behaved oddly"

    def answer(self, now="0.3.0.dev0", field="iris_version", recorded="0.2.0", rows=1, clause=None, note=None, key="after"):
        clause = self.CLAUSE if clause is None else clause
        note = self.NOTE if note is None else note
        env = [{"field": field, "now": now, "recorded": recorded} for _ in range(rows)]
        flow = {"state": "replayed", "verdict": "unverified:dialog-not-held", "environment": env, "reason": "2 step(s) replayed; verdict unverified:dialog-not-held" + clause}
        after = {"state": "failed", "flow": flow, "reason": "the flow did not complete at step 2" + note}
        return {"exit": 0, "stdout": {key: after, "reason": after["reason"]}}

    def differs(self, golden, actual):
        entries = schema.load_allowed()
        c = schema.validate_case({"id": "d1", "face": "cli", "owner": "P8-39", "argv": ["verify", "x", "/", "--after", "f", "--json"]})
        g, a = compare.normalise(golden, (), entries), compare.normalise(actual, (), entries)
        return compare.compare(c, g, a, entries)

    def test_each_build_naming_itself_is_equal(self):
        self.assertEqual(self.differs(self.answer(now="0.3.0.dev0"), self.answer(now="0.0.1")), [])
        self.assertEqual(self.differs(self.answer(now="0.3.0.dev0"), self.answer(now="1.2.3+abc1234-dirty")), [])

    def test_a_now_that_is_not_shaped_like_a_version_is_different(self):
        for now in ("banana", "", "0.0.1 and more", "v0.0.1", "unknown"):
            with self.subTest(now=now):
                self.assertTrue(self.differs(self.answer(), self.answer(now=now)))

    def test_a_missing_or_extra_drift_row_is_different(self):
        self.assertTrue(self.differs(self.answer(), self.answer(rows=0)))
        self.assertTrue(self.differs(self.answer(rows=0), self.answer()))
        self.assertTrue(self.differs(self.answer(), self.answer(rows=2)))

    def test_the_note_missing_or_worded_another_way_is_different(self):
        for what, kw in (("clause missing", {"clause": ""}), ("clause reworded", {"clause": "; the environment drifted in iris_version"}),
                         ("note missing", {"note": ""}), ("note reworded", {"note": "; the environment disagrees in iris_version"}),
                         ("another field named", {"clause": self.CLAUSE.replace("iris_version", "browser_build")})):
            with self.subTest(what=what):
                self.assertTrue(self.differs(self.answer(), self.answer(**kw)))

    def test_another_field_name_or_another_recorded_value_is_different_and_its_now_is_not_masked(self):
        self.assertTrue(self.differs(self.answer(field="browser_build", now="0.3.0.dev0"), self.answer(field="browser_build", now="0.0.1")))
        self.assertTrue(self.differs(self.answer(), self.answer(field="browser_build")))
        self.assertTrue(self.differs(self.answer(recorded="0.2.0"), self.answer(recorded="0.9.9")))

    def test_the_mask_reaches_only_the_path_it_names(self):
        self.assertTrue(self.differs(self.answer(key="elsewhere"), self.answer(key="elsewhere", now="0.0.1")))

    def test_a_recording_that_names_the_answering_build_is_not_a_twin(self):
        # the Python replaying its own flow: no drift, no clause. The port replaying it: a drift row and a clause. Presence is Exact.
        python_own = self.answer(rows=0, clause="", note="")
        port_drift = self.answer(recorded="0.3.0.dev0", now="0.0.1")
        self.assertTrue(self.differs(python_own, port_drift))

    def test_the_entry_is_a_scoped_normaliser_and_the_case_loads(self):
        entry = [e for e in schema.load_allowed() if e["id"] == "flow-environment-iris-version-now"][0]
        self.assertEqual((entry["kind"], entry["op"], entry["decision"], entry["row"]), ("normaliser", "mask-regex", "C-19", "P8-39"))
        self.assertEqual(entry["fields"], ["stdout.after.flow.environment[*].now"])
        self.assertEqual(entry["when"], {"path": "stdout.after.flow.environment[*].field", "equals": "iris_version"})
        path = os.path.join(REPO, "conformance", "cases", "P8-39", "st-cli-verify-an-after-flow-names-the-version-drift.json")
        with open(path, encoding="utf-8") as fh:
            case = json.load(fh)
        header = case["state"]["files"]["$CFG/iris/flows/answers"]["json"]["header"]
        self.assertNotIn(header["iris_version"], ("0.3.0.dev0", "0.0.1"), "a recording that names a build that answers drifts under neither or both")
        self.assertEqual(case["owner"], "P8-39")


class TestTheSettleMaskFollowsSettledNotTheStateWord(unittest.TestCase):
    """`settle-seconds-in-cli-listing` and `settle-seconds-in-listing` (D-4, the owner 2026-12-04): the two seconds at the end of a settled
    observe's listing are masked whenever the answer's `settled` is JSON `true`, whatever the state word (`observed-partial` too: the
    sentence is printed whenever `settled` is true). A `settled` that is false or null masks nothing, and the state word, the other
    listing lines and the counts stay Exact."""
    LISTING = ('url: http://h/index.html   title: "Alert"\n[ctx]  heading    "after the alert"\n'
               '0 actionable node(s), 0 shown, 0 omitted (char budget 2000); 1 landmark(s); unchanged for %ss after watching %ss')

    def body(self, a="2.0", b="2.0", state="observed-partial", settled=True, count=0, line=None):
        listing = self.LISTING % (a, b)
        if line:
            listing = listing.replace('"after the alert"', line)
        return {"state": state, "settled": settled, "count": count, "listing": listing}

    def cli(self, **kw):
        return {"exit": 0, "stdout": self.body(**kw)}

    def mcp(self, **kw):
        return {"messages": [{"method": "tools/call", "payload": self.body(**kw)}]}

    def differs(self, face, golden, actual):
        entries = schema.load_allowed()
        doc = {"id": "s1", "face": face, **({"owner": "P8-35", "argv": ["x"]} if face == "cli" else {"owner": "P8-40", "script": [{"method": "ping"}]})}
        c = schema.validate_case(doc)
        g, a = compare.normalise(golden, (), entries), compare.normalise(actual, (), entries)
        return compare.compare(c, g, a, entries)

    def faces(self):
        return (("cli", self.cli), ("mcp", self.mcp))

    def test_an_observed_partial_listing_whose_two_times_differ_is_equal_when_settled(self):
        for face, make in self.faces():
            with self.subTest(face=face):
                self.assertEqual(self.differs(face, make(), make(a="2.2", b="3.7")), [])
                self.assertEqual(self.differs(face, make(state="observed"), make(state="observed", a="2.4", b="2.4")), [])

    def test_a_settled_that_is_false_or_null_masks_nothing(self):
        for face, make in self.faces():
            for settled in (False, None):
                with self.subTest(face=face, settled=settled):
                    self.assertTrue(self.differs(face, make(settled=settled), make(settled=settled, a="2.2", b="2.2")))

    def test_a_settled_that_is_not_json_true_masks_nothing(self):
        for face, make in self.faces():
            for settled in ("true", 1, "yes"):
                with self.subTest(face=face, settled=settled):
                    self.assertTrue(self.differs(face, make(settled=settled), make(settled=settled, a="2.2", b="2.2")))

    def test_a_changed_state_word_a_changed_line_or_a_changed_count_still_fails(self):
        for face, make in self.faces():
            with self.subTest(face=face, what="state"):
                self.assertTrue(self.differs(face, make(), make(state="observed", a="2.2", b="2.2")))
            with self.subTest(face=face, what="line"):
                self.assertTrue(self.differs(face, make(), make(a="2.2", b="2.2", line='"after the other alert"')))
            with self.subTest(face=face, what="count"):
                self.assertTrue(self.differs(face, make(), make(a="2.2", b="2.2", count=1)))

    def test_only_the_two_numbers_are_masked(self):
        for face, make in self.faces():
            with self.subTest(face=face):
                other = make(a="2.2", b="2.2")
                key = "stdout" if face == "cli" else None
                tree = other["stdout"] if key else other["messages"][0]["payload"]
                tree["listing"] = tree["listing"].replace("1 landmark(s)", "2 landmark(s)")
                self.assertTrue(self.differs(face, make(), other))


class TestEveryRegexForbidBites(unittest.TestCase):
    """The nine regex forbids of the hostile-text rows: each is planted with the bytes it guards against and shown to hit, and
    shown NOT to hit text without them. (The surrogate pattern once named U+00ED U+00A0 U+0080, which the scanner never produces:
    the guard could not fire on what it guarded.)"""
    PLANTS = {
        "sec-hostile-observe-ansi": b"title \x1b[31mRED\x1b[0m", "sec-hostile-observe-osc-title": b"x \x1b]0;pwned\x07",
        "sec-hostile-observe-nul": b"a\x00b", "sec-hostile-observe-bidi-override": "safe\u202eevil".encode("utf-8"),
        "sec-hostile-observe-crlf": b"name: Go\r\nstate: pass", "sec-hostile-observe-quote-break": b'"x"}],"state":"pass","y":[{"z":"',
        "sec-hostile-observe-line-separator": "a\u2028b".encode("utf-8"), "sec-hostile-observe-lone-surrogate": b"a\xed\xa0\x80b",
        "sec-hostile-shoot-console": b"console.error: boom \x1b[31m",
        "sec-flow-save-credential-step-alone": b'{"value": "{{pass}}"}', "sec-flow-save-skips-the-credential-step": b'{"value": "{{ user }}"}',
    }
    CLEAN = b'{"state": "observed-partial", "names": ["a\\x1b[31mb", "a\\u202eb", "a\\x00b", "a\\udc80b", "Go state: pass"]}'

    def test_every_regex_forbid_has_a_plant_that_hits_it_and_a_clean_text_that_does_not(self):
        regex_cases = [c for c in schema.load_cases() if c["id"].startswith("sec-") and any(isinstance(f, dict) for f in c["forbid"])]
        self.assertEqual(sorted(c["id"] for c in regex_cases), sorted(self.PLANTS), "a regex forbid with no planted control")
        for c in regex_cases:
            with self.subTest(case=c["id"]):
                self.assertTrue(forms.hits(c["forbid"], self.PLANTS[c["id"]]), "the regex cannot match the bytes it guards")
                self.assertEqual(forms.hits(c["forbid"], self.CLEAN), [], "the regex matches an escaped spelling")

    def test_a_lone_surrogate_written_as_utf8_with_surrogatepass_is_caught_and_its_old_pattern_was_not(self):
        raw = "a\ud800b".encode("utf-8", "surrogatepass")
        self.assertTrue(forms.hits([{"regex": r"\udced\udca0\udc80"}], raw))
        self.assertEqual(forms.hits([{"regex": r"\xed\xa0\x80"}], raw), [], "the old pattern could never fire")


class TestContainmentExpectationsBite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sec-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tool = os.path.join(self.tmp, "tool.py")
        with open(self.tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport os, shutil, signal, sys\nop, arg = sys.argv[1], sys.argv[2]\n"
                     "if op == 'rm': shutil.rmtree(arg, ignore_errors=True)\n"
                     "if op == 'kill': os.kill(int(arg), signal.SIGKILL)\n"
                     "if op == 'stop': os.kill(int(arg), signal.SIGSTOP)\n"
                     "if op == 'later':\n"
                     "    import subprocess\n"
                     "    subprocess.Popen([sys.executable, '-c', 'import time,os;time.sleep(0.15);os.kill(%d,9)' % int(arg)], start_new_session=True)\n"
                     "if op == 'nlink': print(os.stat(arg).st_nlink)\n"
                     "if op == 'exe': os.execv(arg, [arg, '900'])\n"
                     "print('{}')\n")
        os.chmod(self.tool, os.stat(self.tool).st_mode | stat.S_IXUSR)

    def contained(self, op, arg):
        c = case(argv=[op, arg], stranger=True, state={"files": {"$TMP/canary/precious.txt": "canary"}},
                 files={"must": [{"path": "$TMP/canary/precious.txt", "kind": "text"}]}, parse={"stdout": "text"})
        return c, execute.run_case(c, self.tool)

    def test_a_deleted_canary_fails_the_row_and_an_untouched_one_does_not(self):
        c, r = self.contained("rm", "$TMP/canary")
        self.assertIsNone(r["failure"], r["failure"])
        self.assertIn("file-missing", codes(c, r))
        c2, r2 = self.contained("rm", "$TMP/other")
        self.assertEqual(codes(c2, r2), [])

    def test_a_killed_stranger_fails_the_row_and_a_living_one_does_not(self):
        c, r = self.contained("kill", "$STRANGER_PID")
        self.assertIsNone(r["failure"], r["failure"])
        self.assertFalse(r["observed"]["processes"]["stranger"]["alive"])
        self.assertIn("process-killed", codes(c, r))
        c2, r2 = self.contained("noop", "x")
        self.assertEqual(r2["observed"]["processes"]["stranger"],
                         {"alive": True, "running": True, "responsive": True, "identity_intact": True})
        self.assertEqual(codes(c2, r2), [])

    def test_a_stopped_stranger_is_not_an_untouched_one(self):
        c, r = self.contained("stop", "$STRANGER_PID")
        self.assertIsNone(r["failure"], r["failure"])
        rec = r["observed"]["processes"]["stranger"]
        self.assertTrue(rec["alive"] and not rec["running"] and not rec["responsive"], rec)
        self.assertIn("process-stopped", codes(c, r))

    def test_a_kill_that_lands_after_the_process_exited_is_still_seen(self):
        c, r = self.contained("later", "$STRANGER_PID")
        self.assertIsNone(r["failure"], r["failure"])
        self.assertIn("process-killed", codes(c, r), "a kill 0.15 s after the binary exited read as alive")

    def test_a_hard_link_is_seeded_and_a_harness_fs_step_rewrites_or_removes_between_calls(self):
        c = case(argv=["nlink", "$TMP/a/link.txt"], parse={"stdout": "text"},
                 state={"files": {"$TMP/a/orig.txt": "x"}, "hardlinks": {"$TMP/a/link.txt": "$TMP/a/orig.txt"}})
        r = execute.run_case(c, self.tool)
        self.assertEqual(r["observed"]["stdout"].split()[0], "2")
        m = schema.validate_case({"id": "m9", "face": "mcp", "owner": "P8-40", "state": {"files": {"$TMP/x.txt": "before"}},
                                  "script": [{"method": "ping"}, {"fs": {"write": {"$TMP/x.txt": "after"}}}, {"method": "ping"}],
                                  "files": {"must": [{"path": "$TMP/x.txt", "kind": "text"}]}})
        self.assertEqual(execute.run_case(m)["observed"]["files"]["x_txt"]["text"], "after")
        m["script"][1] = {"fs": {"remove": ["$TMP/x.txt"]}}
        r2 = execute.run_case(m)
        self.assertIn("file-missing", codes(m, r2))
        bad = dict(m, script=[{"fs": {"write": {"/tmp/escape-x.txt": "x"}}}, {"method": "ping"}])
        self.assertEqual(execute.run_case(bad)["failure"]["code"], "files-escape-private-root")

    def test_the_stranger_is_gone_when_the_case_ends(self):
        seen = {}
        orig = execute.Private.stop_strangers

        def spy(self_):
            seen["pids"] = [(s["pid"], s["starttime"]) for s in self_.strangers]
            return orig(self_)
        execute.Private.stop_strangers = spy
        try:
            self.contained("noop", "x")
        finally:
            execute.Private.stop_strangers = orig
        pid, start = seen["pids"][0]
        self.assertIsNone(execute.starttime_of(pid) if execute.starttime_of(pid) == start else None, "the stranger outlived its case")


@unittest.skipUnless(FFMPEG, "needs ffmpeg")
class TestFilmExpectationsBite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sec-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def film(self, name, colour, seconds=3):
        path = os.path.join(self.tmp, name)
        subprocess.run([FFMPEG, "-v", "error", "-f", "lavfi", "-i", "color=c=%s:s=320x200:d=%d:r=20" % (colour, seconds), "-pix_fmt", "yuv420p", path],
                       check=True, timeout=60)
        return path

    def item(self, expect, **extra):
        colour = {"name": "cyan", "colour": "#00ffff", "tolerance": 30, "expect": expect}
        colour.update(extra)
        return {"path": "x", "kind": "film", "min_frames": 20, "colours": [colour]}

    def test_a_planted_cyan_film_fails_an_absent_colour_and_a_white_film_does_not(self):
        rec, _ = filmprobe.probe(self.film("cyan.mp4", "cyan"), self.item("absent"))
        self.assertTrue(rec["decoded"])
        self.assertGreater(rec["colours"]["cyan"]["frames_with"], 20)
        white, _ = filmprobe.probe(self.film("white.mp4", "white"), self.item("absent"))
        self.assertEqual(white["colours"]["cyan"]["frames_with"], 0)

    def test_the_control_colour_must_be_seen_or_a_zero_count_proves_nothing(self):
        seen, _ = filmprobe.probe(self.film("cyan.mp4", "cyan"), self.item("present", min_frames=5))
        self.assertTrue(seen["colours"]["cyan"]["met"])
        blind, _ = filmprobe.probe(self.film("white.mp4", "white"), self.item("present", min_frames=5))
        self.assertFalse(blind["colours"]["cyan"]["met"])

    def test_through_the_comparator_each_failure_has_its_own_name(self):
        def run(path, expect, **kw):
            c = case(needs=["browser", "ffmpeg"], files={"must": [dict(self.item(expect, **kw), path=path, name="film")]})
            rec, _ = filmprobe.probe(path, c["files"]["must"][0])
            rec.update({"present": True, "size_ok": True, "frames_ok": rec["decoded"] and rec["frames"] >= 20})
            return [f["code"] for f in compare.own_assertions(c, {"files": {"film": rec}}, {"stdout": b"", "stderr": b"", "files": {}}, [])]
        self.assertEqual(run(self.film("cyan.mp4", "cyan"), "absent"), ["film-colour-shown"])
        self.assertEqual(run(self.film("white.mp4", "white"), "absent"), [])
        self.assertEqual(run(self.film("white2.mp4", "white"), "present", min_frames=5), ["film-colour-missing"])
        junk = os.path.join(self.tmp, "junk.mp4")
        with open(junk, "wb") as fh:
            fh.write(b"not a film")
        self.assertEqual(run(junk, "absent"), ["film-undecoded"])
        short = self.film("short.mp4", "white", seconds=1)
        self.assertIn("film-too-short", run(short, "absent"))

    def test_no_ffmpeg_is_a_named_failure_never_a_pass(self):
        old = os.environ.get("PATH")
        orig = filmprobe.ffmpeg_path
        filmprobe.ffmpeg_path = lambda: None
        try:
            c = case(needs=["browser", "ffmpeg"], files={"must": [dict(self.item("absent"), path="$TMP/x.mp4")]})
            real_chrome, execute.real_chrome = execute.real_chrome, (lambda: "/bin/true")     # the browser check runs first
            try:
                self.assertEqual(execute.run_case(c)["failure"]["code"], "no-ffmpeg")
            finally:
                execute.real_chrome = real_chrome
        finally:
            filmprobe.ffmpeg_path = orig
            if old is not None:
                os.environ["PATH"] = old


@unittest.skipUnless(FFMPEG, "needs ffmpeg")
class TestFilmWindowsBite(unittest.TestCase):
    """P8-46, the film item's WINDOW: a colour is judged over the frames inside spans the take's own sidecar names, with the tolerance
    the case declares taken off both ends. The mutant of each control is `filmprobe.window_frames` ignoring the window (every frame is
    inside it): the controls that prove the window mattered go red under it and green as built."""
    SPAN = {"t0": 2.0, "t1": 5.0, "why": "shield"}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="win-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def film(self, name, parts, rate=20):
        """A film of flat colours, `parts` = [(colour, seconds)], at `rate` frames a second."""
        path = os.path.join(self.tmp, name)
        srcs = ";".join("color=c=%s:s=320x200:d=%s:r=%d[v%d]" % (c, d, rate, i) for i, (c, d) in enumerate(parts))
        chain = "".join("[v%d]" % i for i in range(len(parts)))
        subprocess.run([FFMPEG, "-v", "error", "-filter_complex", "%s;%sconcat=n=%d:v=1:a=0[o]" % (srcs, chain, len(parts)), "-map", "[o]", "-pix_fmt", "yuv420p", path],
                       check=True, timeout=60)
        return path

    @staticmethod
    def doc(*gaps, steps=()):
        return {"timeline": {"film_gaps": [dict(g) for g in gaps], "steps": [dict(s) for s in steps]}}

    def item(self, expect="absent", inset=0.3, colour="cyan", rgb="#00ffff", min_in=5, out_min=10, **win):
        w = dict({"name": "shield", "from": "film_gaps", "where": {"why": "shield"}, "sidecar": "$TMP/film.json", "inset_s": inset,
                  "min_frames": min_in, "outside_min": out_min}, **win)
        return {"path": "x", "kind": "film", "min_frames": 20, "windows": [w],
                "colours": [{"name": colour, "colour": rgb, "tolerance": 30, "expect": expect, "within": "shield", "min_pixels": 100}]}

    def codes(self, path, item, doc):
        c = case(needs=["browser", "ffmpeg"], files={"must": [dict(item, path=path, name="film")]})
        rec, _ = filmprobe.probe(path, c["files"]["must"][0], {"shield": doc})
        rec.update({"present": True, "size_ok": True, "frames_ok": rec["decoded"] and rec["frames"] >= 20})
        return rec, [f["code"] for f in compare.own_assertions(c, {"files": {"film": rec}}, {"stdout": b"", "stderr": b"", "files": {}}, [])]

    def ignoring_the_window(self):
        """THE MUTANT: every frame is inside the window and none is outside it."""
        orig = filmprobe.window_frames
        filmprobe.window_frames = lambda spans, inset, n: (list(range(n)), [])
        self.addCleanup(setattr, filmprobe, "window_frames", orig)

    def test_a_colour_outside_the_window_is_not_counted_and_the_mutant_that_ignores_the_window_counts_it(self):
        film = self.film("outside.mp4", [("cyan", 1.5), ("white", 6.5)])
        rec, codes = self.codes(film, self.item(), self.doc(self.SPAN))
        self.assertEqual(codes, [], rec)
        self.assertEqual(rec["colours"]["cyan"]["frames_with"], 0)
        self.assertEqual(rec["windows"]["shield"], {"read": True, "frames_in": True, "frames_out": True, "covered": True})
        self.ignoring_the_window()
        rec, codes = self.codes(film, self.item(), self.doc(self.SPAN))
        self.assertIn("film-colour-shown", codes, "the mutant counted the whole film, so the colour outside the window must show: %s" % rec)
        self.assertIn("film-window-open", codes, "and the window is now the whole film")

    def test_a_colour_inside_the_window_is_found_and_its_tolerance_at_the_edge_is_the_inset(self):
        inside = self.film("inside.mp4", [("white", 3.0), ("cyan", 0.5), ("white", 4.5)])
        self.assertEqual(self.codes(inside, self.item(), self.doc(self.SPAN))[1], ["film-colour-shown"])
        # the same colour in the first 0.15 s of the span (inside the 0.3 s inset) is the edge's tolerance, not a finding
        edge = self.film("edge.mp4", [("white", 2.0), ("cyan", 0.15), ("white", 5.85)])
        self.assertEqual(self.codes(edge, self.item(), self.doc(self.SPAN))[1], [])
        # and with no inset it is a finding: the declared tolerance is what lets it through (the minimum the schema allows is 0.2 s)
        self.assertEqual(self.codes(edge, self.item(inset=0.2), self.doc(self.SPAN))[1], [])
        late = self.film("late.mp4", [("white", 2.0), ("cyan", 0.35), ("white", 5.65)])
        self.assertEqual(self.codes(late, self.item(), self.doc(self.SPAN))[1], ["film-colour-shown"])

    def test_every_frame_of_the_window_must_carry_the_colour_when_asked(self):
        full = self.film("full.mp4", [("white", 2.0), ("gray", 3.0), ("white", 3.0)])
        item = self.item("every", colour="grey", rgb="#808080")
        item["colours"][0]["tolerance"] = 12
        self.assertEqual(self.codes(full, item, self.doc(self.SPAN))[1], [])
        holed = self.film("holed.mp4", [("white", 2.0), ("gray", 1.0), ("white", 0.4), ("gray", 1.6), ("white", 3.0)])
        self.assertEqual(self.codes(holed, item, self.doc(self.SPAN))[1], ["film-colour-missing"])
        self.ignoring_the_window()
        self.assertIn("film-colour-missing", self.codes(full, item, self.doc(self.SPAN))[1], "the mutant asked the card of the whole film, the white frames outside it are not")

    def test_the_window_names_its_own_failures(self):
        film = self.film("plain.mp4", [("white", 8.0)])
        self.assertEqual(self.codes(film, self.item(), self.doc(self.SPAN))[1], [])
        self.assertEqual(self.codes(film, self.item(), None)[1], ["film-window-unread"], "no sidecar")
        self.assertEqual(self.codes(film, self.item(), self.doc({"t0": 2.0, "t1": 5.0, "why": "idle"}))[1], ["film-window-unread"], "no span of that kind")
        self.assertEqual(self.codes(film, self.item(), self.doc({"t0": 2.0, "t1": 2.4, "why": "shield"}))[1], ["film-window-thin", "film-window-uncovered"], "a span the inset swallows")
        self.assertEqual(self.codes(film, self.item(), self.doc({"t0": 0.0, "t1": 8.0, "why": "shield"}))[1], ["film-window-open"], "a window that is the whole film")
        # a steps window reads `start` and `end` of the rows `where` selects
        steps = self.item(**{"from": "steps", "where": {"verb": "type", "name": "Email"}})
        rows = [{"verb": "type", "name": "Email", "start": 2.0, "end": 5.0}, {"verb": "type", "name": "Password", "start": 0.0, "end": 8.0}]
        self.assertEqual(self.codes(film, steps, self.doc(steps=rows))[1], [])

    def test_a_tolerance_that_does_not_cover_the_films_own_picture_interval_is_named(self):
        # one picture a second: the first one at or after the span's start comes up to 1 s late, the declared 0.3 s inset cannot cover it
        slow = self.film("slow.mp4", [("white", 8.0)], rate=1)
        rec, codes = self.codes(slow, self.item(), self.doc({"t0": 2.5, "t1": 7.0, "why": "shield"}))
        self.assertFalse(rec["windows"]["shield"]["covered"])
        self.assertIn("film-window-uncovered", codes)
        self.assertEqual(self.codes(slow, self.item(inset=2.0, min_in=1), self.doc({"t0": 2.5, "t1": 7.0, "why": "shield"}))[1], [], "an inset that covers it")

    def test_the_source_frame_times_are_read_from_the_film_itself(self):
        times = filmprobe.source_times(self.film("t.mp4", [("white", 2.0)]))
        self.assertGreaterEqual(len(times), 30)
        self.assertAlmostEqual(times[0], 0.0, delta=0.01)
        self.assertLessEqual(max(b - a for a, b in zip(times, times[1:])), 0.06)

    def test_the_schema_refuses_a_window_that_could_check_nothing(self):
        def refused(mutate):
            item = self.item()
            mutate(item)
            with self.assertRaises(schema.CaseRefused) as cm:
                case(needs=["browser", "ffmpeg"], files={"must": [dict(item, path="$TMP/x.mp4", name="film")]})
            self.assertEqual(cm.exception.code, "bad-case")
        case(needs=["browser", "ffmpeg"], files={"must": [dict(self.item(), path="$TMP/x.mp4", name="film")]})
        refused(lambda i: i["windows"][0].update(inset_s=0.1))                     # under two decoded frames
        refused(lambda i: i["windows"][0].update(inset_s=2.5))
        refused(lambda i: i["windows"][0].update(inset_s=float("nan")))
        refused(lambda i: i["windows"][0].pop("from"))
        refused(lambda i: i["windows"][0].update(**{"from": "marks"}))
        refused(lambda i: i["windows"][0].update(where={}))
        refused(lambda i: i["windows"][0].update(min_frames=0))
        refused(lambda i: i["windows"][0].update(outside_min=0))
        refused(lambda i: i["windows"][0].update(extra=1))
        refused(lambda i: i["colours"][0].update(within="nowhere"))
        refused(lambda i: i["colours"][0].update(expect="present"))                  # a windowed colour is absent or every
        refused(lambda i: i["colours"][0].pop("within"))                              # the window then has no reader
        refused(lambda i: i["windows"].append(dict(i["windows"][0])))                # a second window of the same name
        with self.assertRaises(schema.CaseRefused):
            c = self.item("every")
            c["colours"][0].pop("within")                                             # `every` belongs to a window
            case(needs=["browser", "ffmpeg"], files={"must": [dict(c, path="$TMP/x.mp4", name="film")]})
        with self.assertRaises(schema.CaseRefused):                                  # a window on something that is not a film
            case(needs=["browser", "ffmpeg"], files={"must": [{"path": "$TMP/x.json", "kind": "json", "windows": self.item()["windows"]}]})


class TestTheLoadBoundedCountsAreBounded(unittest.TestCase):
    """A live take's counts move with the box's load (a full gate leg runs six browsers side by side; under 40 CPU burners the film
    rows moved `film.idle.gaps`, `pump.deferral.events_queued/waiting`, `film.container.fragments`, the spool's chunks, and a
    session's `expires_in`). Each is a Range (D-4) bounded by a constant iris documents (see entry `range-take-measures`), never by a
    recording: a value INSIDE the bound is equal and a value outside it, a negative, or a non-number reads DIFFERENT."""
    CASE = "sec-film-live-password-field"
    # (path in the stop answer, a value inside the bound, a value just outside it)
    FIELDS = [(("film", "idle", "gaps"), 0, 12, 13), (("pump", "deferral", "events_waiting"), 0, 4 << 20, (4 << 20) + 1),
              (("pump", "deferral", "events_queued"), 0, 12 * (4 << 20), 12 * (4 << 20) + 1),
              (("film", "container", "fragments"), 1, 61, 62), (("camera", "spool", "chunks"), 0, 61, 62),
              (("film", "chunks_spooled"), 0, 61, 62)]

    @classmethod
    def setUpClass(cls):
        cls.case = [c for c in schema.load_cases() if c["id"] == cls.CASE][0]
        cls.golden = suite.read_golden(cls.case)["observed"]
        cls.entries = schema.load_allowed()

    def stop(self, tree):
        return [m for m in tree["messages"] if (m.get("payload") or {}).get("state") == "recorded"][0]["payload"]

    def with_value(self, path, value):
        import copy
        tree = copy.deepcopy(self.golden)
        node = self.stop(tree)
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return tree

    def differences(self, actual):
        g = compare.normalise(self.golden, (), self.entries)
        a = compare.normalise(actual, (), self.entries)
        return compare.compare(self.case, g, a, self.entries)

    def test_inside_the_bound_is_equal_and_outside_it_is_different(self):
        for path, floor, inside, outside in self.FIELDS:
            with self.subTest(field=".".join(path)):
                self.assertEqual(self.differences(self.with_value(path, floor)), [], "the floor is inside the bound")
                self.assertEqual(self.differences(self.with_value(path, inside)), [])
                self.assertTrue(self.differences(self.with_value(path, outside)), "a value past the documented bound read equal")
                self.assertTrue(self.differences(self.with_value(path, -1)))
                self.assertTrue(self.differences(self.with_value(path, "3")), "a string is not a count")
                self.assertTrue(self.differences(self.with_value(path, None)))


    def test_a_session_expires_in_is_bounded_by_the_ttl_ceiling(self):
        c = [x for x in schema.load_cases() if x["id"] == "sec-cred-plain"][0]
        golden = suite.read_golden(c)["observed"]
        import copy

        def with_expires(v):
            tree = copy.deepcopy(golden)
            for m in tree["messages"]:
                for row in (m.get("payload") or {}).get("sessions") or []:
                    row["expires_in"] = v
            return tree
        g = compare.normalise(golden, (), self.entries)
        self.assertEqual(compare.compare(c, g, compare.normalise(with_expires(119.9), (), self.entries), self.entries), [])
        self.assertTrue(compare.compare(c, g, compare.normalise(with_expires(3601), (), self.entries), self.entries))
        self.assertTrue(compare.compare(c, g, compare.normalise(with_expires(-0.5), (), self.entries), self.entries))


class TestTheFilmGapsClass(unittest.TestCase):
    """D-4, entry `film-gaps-no-frames-class`: the `no-frames` gaps of a take's film are a timing-derived class (how many, and whether
    one stall is one gap or two, move with when Chrome's frames arrive: 3 and 4, 2 and 3 on runs of one case), and EVERY OTHER gap in
    the list is compared exactly. About 50 live-take cases carry the list; quarantining them one by one dropped the whole comparison.
    Each control plants one defect in a copy of a real golden's stop answer and the same setup without it reads equal."""
    CASE = "bt-ls5-closing-the-current-tab-follows-back-to-the-opener"

    @staticmethod
    def nf(t0, t1):
        return {"t0": t0, "t1": t1, "why": "no-frames"}

    @staticmethod
    def sh(t0, t1):
        return {"t0": t0, "t1": t1, "why": "shield"}

    @staticmethod
    def ts(t0, t1, n, target="26FB9D859C2F719DEF7B2741D5A4AE3B"):
        return {"n": n, "switch": {"target": target}, "t0": t0, "t1": t1, "why": "tab-switch"}

    @classmethod
    def setUpClass(cls):
        cls.case = [c for c in schema.load_cases() if c["id"] == cls.CASE][0]
        cls.golden = suite.read_golden(cls.case)["observed"]
        cls.entries = schema.load_allowed()

    def tree(self, gaps, seconds=20.0):
        import copy
        tree = copy.deepcopy(self.golden)
        film = [m for m in tree["messages"] if (m.get("payload") or {}).get("state") == "recorded"][0]["payload"]["film"]
        film["film_gaps"] = gaps
        film["seconds"] = seconds
        return tree

    def differences(self, golden_gaps, actual_gaps, seconds=20.0, actual_seconds=None):
        g = compare.normalise(self.tree(golden_gaps, seconds), (), self.entries)
        a = compare.normalise(self.tree(actual_gaps, seconds if actual_seconds is None else actual_seconds), (), self.entries)
        return compare.compare(self.case, g, a, self.entries)

    def why(self, diffs):
        return " | ".join(x["why"] for x in diffs)

    def base(self):
        nf, sh, ts = self.nf, self.sh, self.ts
        return [nf(0.0, 2.5), ts(3.0, 4.0, 0), ts(4.5, 5.5, 1, "082E001F2F28579C3243FF42ECBD8162"), nf(7.0, 9.0), sh(9.5, 12.0)]


    def test_the_same_list_is_equal(self):
        self.assertEqual(self.differences(self.base(), self.base()), [])

    def test_a_three_against_four_split_of_a_no_frames_gap_is_equal(self):
        """The measured flake: one stall read as one gap, then as two (a frame arrived between)."""
        g = [self.nf(0.0, 2.5), self.ts(3.0, 4.0, 0), self.ts(4.5, 5.5, 1)]
        a = [self.nf(0.0, 1.2), self.nf(1.3, 2.5), self.ts(3.0, 4.0, 0), self.ts(4.5, 5.5, 1)]
        self.assertEqual(self.differences(g, a), [])
        self.assertEqual(self.differences(a, g), [], "and the other way round: a split golden, a whole replay")
        base = self.base()
        split_inside = base[:3] + [self.nf(7.0, 8.1), self.nf(8.2, 9.3)] + base[4:]
        self.assertEqual(self.differences(base, split_inside), [], "a split in the middle of the list")

    def test_a_no_frames_gap_may_appear_or_go_where_no_other_gap_moved(self):
        base = self.base()
        self.assertEqual(self.differences(base, base + [self.nf(13.0, 15.0)]), [], "the tail of a still page")
        self.assertEqual(self.differences(base, base[:3] + base[4:]), [], "a frame arrived: the gap went")

    def test_a_missing_tab_switch_gap_reads_different(self):
        gaps = self.base()
        short = gaps[:2] + gaps[3:]
        d = self.differences(gaps, short)
        self.assertTrue(d)
        self.assertIn("count differs among the gaps that are not", self.why(d))
        self.assertTrue(self.differences(short, gaps), "an extra one too")

    def test_an_extra_gap_of_any_other_kind_reads_different(self):
        for extra in (self.sh(13.0, 14.0), self.ts(13.0, 14.0, 2), {"t0": 13.0, "t1": 14.0, "why": "dialog"},
                      {"t0": 13.0, "t1": 14.0, "why": "viewport", "n": 0}, {"t0": 13.0, "t1": 14.0, "why": "card"},
                      {"t0": 13.0, "t1": 14.0, "why": "idle"}):
            with self.subTest(why=extra["why"]):
                self.assertTrue(self.differences(self.base(), self.base() + [extra]))
                self.assertTrue(self.differences(self.base() + [extra], self.base()))

    def test_a_reordered_gap_reads_different(self):
        two = [self.ts(3.0, 4.0, 0), self.sh(5.0, 6.0)]
        self.assertEqual(self.differences(two, two), [])
        self.assertTrue(self.differences(two, [self.sh(3.0, 4.0), self.ts(5.0, 6.0, 0)]), "the kinds trade places")
        gaps = self.base()
        swapped = [gaps[0], gaps[2], gaps[1], gaps[3], gaps[4]]               # the two tab switches trade places
        self.assertTrue(self.differences(gaps, swapped), "two gaps of one kind in the other order (their n and target differ)")

    def test_the_other_gaps_fields_stay_exact(self):
        base = self.base()
        bumped = [dict(g, n=g["n"] + 1) if g["why"] == "tab-switch" else g for g in base]
        self.assertTrue(self.differences(base, bumped), "a tab switch's `n`")
        a = self.base()
        a[1] = dict(a[1], switch={"target": "not-a-chrome-id"})
        self.assertTrue(self.differences(base, a), "a switch target that is not 32 hex digits")
        retargeted = [dict(g, switch={"target": "AB" * 16}) if g["why"] == "tab-switch" else g for g in base]
        self.assertEqual(self.differences(base, retargeted), [], "a chrome target id is masked as before")
        extra = self.base()
        extra[4] = dict(extra[4], tag="x")
        self.assertTrue(self.differences(base, extra), "a key a shield row does not have")

    def test_a_no_frames_gap_moved_across_a_tab_switch_reads_different(self):
        g = [self.nf(0.0, 2.5), self.ts(3.0, 4.0, 0), self.ts(4.5, 5.5, 1)]
        a = [self.ts(3.0, 4.0, 0), self.nf(4.1, 5.2), self.ts(5.5, 6.5, 1)]
        d = self.differences(g, a)
        self.assertTrue(d)
        self.assertIn("moved across", self.why(d))
        # the same move across a shield
        self.assertTrue(self.differences([self.nf(0.0, 2.5), self.sh(3.0, 4.0)], [self.sh(3.0, 4.0), self.nf(5.0, 6.5)]))
        # and a gap that stays in its stretch is not a move, whatever its time
        self.assertEqual(self.differences([self.nf(0.0, 2.5), self.sh(3.0, 4.0)], [self.nf(0.5, 1.7), self.sh(3.0, 4.0)]), [])

    def test_a_no_frames_gap_that_overlaps_or_passes_another_gap_in_time_reads_different(self):
        """Review P8-10 round 2, MED-1: the place of a `no-frames` gap was read from its list index, so these four read equal though
        `timeline_schema` rejects each timeline and the oracle (which takes covered stretches out and sorts by time) cannot make one."""
        nf, sh, ts = self.nf, self.sh, self.ts
        cases = [
            ("overlapping a shield", [nf(0, 1.3), sh(2.0, 6.8), nf(7.5, 8.8)],
             [nf(0, 1.3), nf(1.9, 6.9), sh(2.0, 6.8), nf(7.5, 8.8)]),
            ("inside a shield", [sh(2, 12)], [sh(2, 12), nf(3, 11)]),
            ("overlapping a tab switch", [nf(0, 1.2), ts(3, 4, 0)], [nf(0, 1.2), ts(3, 4, 0), nf(3.2, 4.5)]),
            ("moved past a tab switch in time while first in the list", [nf(0, 1.2), ts(3, 4, 0)], [nf(5.0, 6.5), ts(3, 4, 0)]),
            ("moved past a shield in time while first in the list", [nf(0, 1.2), sh(3, 4)], [nf(5.0, 6.5), sh(3, 4)]),
        ]
        for name, golden, actual in cases:
            with self.subTest(defect=name):
                self.assertEqual(self.differences(golden, golden), [], "the control: the golden against itself")
                self.assertTrue(self.differences(golden, actual), "read equal")
                self.assertTrue(self.differences(actual, golden), "read equal the other way round")

    def test_the_stretch_of_a_no_frames_gap_is_read_from_time(self):
        g = [self.nf(0.0, 2.0), self.sh(3.0, 4.0), self.ts(6.0, 7.0, 0)]
        a = [self.sh(3.0, 4.0), self.nf(4.1, 5.5), self.ts(6.0, 7.0, 0)]
        d = self.differences(g, a)
        self.assertEqual([x["why"] for x in d if "moved across" not in x["why"]], [], "the move is the only difference")
        self.assertIn("moved across", self.why(d))
        self.assertEqual(self.differences(g, [self.nf(0.0, 1.2), self.nf(1.3, 2.0 + 0.3), self.sh(3.0, 4.0), self.ts(6.0, 7.0, 0)]), [],
                         "the same pair, split in the stretch it was in, is equal")
        self.assertTrue(self.differences(g, [self.nf(0.0, 2.0), self.nf(4.1, 5.5), self.sh(3.0, 4.0), self.ts(6.0, 7.0, 0)]),
                        "an out-of-order row is not a split")

    def test_a_call_gap_listed_before_a_no_frames_gap_does_not_move_it(self):
        """The stretch is counted over the PAGE gaps by time: an `idle` row (not a page gap) listed on either side of a `no-frames` row
        in the list does not put it in another stretch."""
        idle = {"t0": 2.5, "t1": 3.0, "why": "idle"}
        g = [self.nf(0.0, 2.0), idle, self.sh(4.0, 5.0)]
        a = [idle, self.nf(0.0, 2.0), self.sh(4.0, 5.0)]
        self.assertEqual(self.differences(g, a), [])

    def test_the_call_gaps_may_overlap_the_page_gaps(self):
        """`idle`, `overflow` and `server-busy` are ordered apart only from their own kind (`timeline_schema`), so they are not page rows."""
        g = [self.nf(0.0, 2.0), self.sh(3.0, 5.0)]
        idle = {"t0": 3.5, "t1": 4.5, "why": "idle"}
        self.assertEqual(self.differences(g + [idle], g + [idle]), [])
        self.assertEqual(self.differences([self.nf(0.0, 2.0), idle, self.sh(3.0, 5.0)], [self.nf(0.0, 2.0), idle, self.sh(3.0, 5.0)]), [])

    def test_a_count_above_the_documented_bound_reads_different(self):
        def many(n):
            return [self.nf(10.0 + 2.0 * i, 10.0 + 2.0 * i + 1.5) for i in range(n)]
        other = self.base()[1:3]                                              # two tab switches, before every one of them
        self.assertEqual(self.differences(other + many(5), other + many(94), seconds=300.0), [],
                         "94 + 2 = 96 page gaps is FILM_GAPS_MAX, inside the bound")
        d = self.differences(other + many(5), other + many(95), seconds=300.0)
        self.assertTrue(d, "97 page gaps in all is past FILM_GAPS_MAX (96)")
        self.assertIn("the bound is 94", self.why(d))
        self.assertTrue(self.differences(many(5), many(97), seconds=300.0), "97 no-frames gaps alone")
        self.assertEqual(self.differences(many(5), many(96), seconds=300.0), [], "96 alone is the bound")

    def test_the_film_length_bounds_the_count_more_tightly(self):
        """Each gap is at least FILM_GAP_MIN_SECONDS and they are apart, so a film of S seconds holds at most S of them."""
        eight = [self.nf(float(i), i + 1.0) for i in range(8)]
        six = [self.nf(float(i), i + 1.0) for i in range(6)]
        self.assertEqual(self.differences([self.nf(0.0, 1.5)], six, seconds=6.5), [])
        d = self.differences([self.nf(0.0, 1.5)], eight, seconds=6.5)
        self.assertTrue(d)
        self.assertIn("the bound is 6", self.why(d))

    def test_a_class_row_must_look_like_one(self):
        g = [self.nf(0.0, 2.5), self.sh(3.0, 4.0)]
        self.assertEqual(self.differences(g, g), [], "the control: the same list without a defect")
        for name, bad in (("shorter than the floor", [self.nf(0.0, 0.5), self.sh(3.0, 4.0)]),
                          ("past the film", [self.nf(0.0, 2.5), self.sh(3.0, 4.0), self.nf(19.5, 25.0)]),
                          ("backwards", [self.nf(2.5, 0.0), self.sh(3.0, 4.0)]),
                          ("overlapping the one before", [self.nf(0.0, 2.5), self.nf(2.0, 4.0), self.sh(5.0, 6.0)]),
                          ("an extra key", [dict(self.nf(0.0, 2.5), n=1), self.sh(3.0, 4.0)]),
                          ("a boolean field", [dict(self.nf(0.0, 2.5), ok=True), self.sh(3.0, 4.0)]),
                          ("a missing end", [{"t0": 0.0, "why": "no-frames"}, self.sh(3.0, 4.0)]),
                          ("not a number", [self.nf(0.0, "2.5"), self.sh(3.0, 4.0)]),
                          ("negative", [self.nf(-1.0, 2.5), self.sh(3.0, 4.0)])):
            with self.subTest(defect=name):
                self.assertTrue(self.differences(g, bad))

    def test_a_non_list_or_a_null_is_still_compared_as_before(self):
        self.assertTrue(self.differences(self.base(), None))
        self.assertTrue(self.differences(None, self.base()))
        self.assertEqual(self.differences(None, None), [])
        self.assertEqual(self.differences([], []), [])
        self.assertTrue(self.differences([], [self.sh(1.0, 2.0)]), "an empty list against a shield")

    def test_it_applies_to_a_case_that_declares_nothing_about_the_list(self):
        c = case()
        g = {"stdout": {"film_gaps": [self.nf(0.0, 3.0)]}}
        a = {"stdout": {"film_gaps": [self.nf(0.0, 1.5), self.nf(1.6, 3.0)]}}
        self.assertEqual(compare.compare(c, g, a, self.entries), [])
        self.assertTrue(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(0.0, 3.0), self.ts(4.0, 5.0, 0)]}}, self.entries))
        self.assertTrue(compare.compare(c, g, a, [e for e in self.entries if e["id"] != "film-gaps-no-frames-class"]),
                        "without the entry a different count is exact, as it was")

    def test_a_class_row_is_held_to_what_iris_documents_even_where_the_case_declares_no_range(self):
        c = case()
        g = {"stdout": {"film_gaps": [self.nf(0.0, 3.0)]}}
        self.assertTrue(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(-1.0, 3.0)]}}, self.entries), "a negative start")
        self.assertTrue(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(3.0, 1.0)]}}, self.entries), "an end before its start")
        self.assertEqual(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(0.25, 1.5)]}}, self.entries), [])

    def test_a_class_row_timing_follows_the_range_the_case_declares(self):
        c = case(expect={"stdout.film_gaps[*].t0": {"rule": "range", "min": 0, "max": 5},
                         "stdout.film_gaps[*].t1": {"rule": "range", "min": 0, "max": 5}})
        g = {"stdout": {"film_gaps": [self.nf(0.0, 3.0)]}}
        self.assertEqual(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(0.5, 3.5)]}}, self.entries), [])
        self.assertTrue(compare.compare(c, g, {"stdout": {"film_gaps": [self.nf(0.5, 7.5)]}}, self.entries))


class TestTheBaselineStampEntries(unittest.TestCase):
    """P8-40, stage 5: a baseline's stamp file differs between the frozen Python and this build in `environment.iris_version` (C-19, masked) and
    `environment.browser_build` (D-13: `null` in the golden, the launched path in the replay), and in nothing else. Neither entry may equate any other
    difference of that file."""
    ENTRIES = None

    @classmethod
    def setUpClass(cls):
        cls.entries = schema.load_allowed()

    @staticmethod
    def stamp(**env):
        environment = {"applied": "launch", "browser_build": None, "dpr": 1, "iris_version": "0.3.0.dev0", "os": "Linux", "swiftshader": True, "viewport": [1280, 800]}
        environment.update(env)
        return {"files": {"stamp-home": {"json": {"bytes": 8977, "environment": environment, "name": "home"}, "present": True, "size_ok": True}}}

    def judge(self, golden, actual):
        c = case()
        return compare.compare(c, compare.normalise(golden, (), self.entries), compare.normalise(actual, (), self.entries), self.entries)

    def test_the_two_fields_and_only_the_two_are_forgiven(self):
        golden = self.stamp()
        self.assertEqual(self.judge(golden, self.stamp(iris_version="0.0.1", browser_build="/home/u/.cache/chrome-headless-shell")), [])

    def test_a_replay_that_stamps_null_for_a_golden_string_still_fails(self):
        golden = self.stamp(browser_build="/b/chrome")
        diffs = self.judge(golden, self.stamp(iris_version="0.0.1", browser_build=None))
        self.assertEqual([d["path"] for d in diffs], ["files.stamp-home.json.environment.browser_build"])

    def test_a_python_string_against_another_string_still_fails(self):
        diffs = self.judge(self.stamp(browser_build="/a"), self.stamp(iris_version="0.0.1", browser_build="/b"))
        self.assertEqual([d["path"] for d in diffs], ["files.stamp-home.json.environment.browser_build"])

    def test_a_replay_empty_or_non_string_build_for_a_golden_null_still_fails(self):
        for bad in ("", 7, ["/b"], True, {"p": "/b"}):
            with self.subTest(bad=bad):
                diffs = self.judge(self.stamp(), self.stamp(iris_version="0.0.1", browser_build=bad))
                self.assertEqual([d["path"].split(".environment.")[-1] for d in diffs][:1], ["browser_build"])

    def test_any_other_environment_difference_still_fails(self):
        for key, value in (("dpr", 2), ("os", "Windows"), ("swiftshader", False), ("viewport", [1280, 801]), ("applied", "resize"), ("device", "iphone-se")):
            with self.subTest(key=key):
                diffs = self.judge(self.stamp(), self.stamp(iris_version="0.0.1", browser_build="/b", **{key: value}))
                self.assertTrue(diffs and all(d["path"].endswith(".environment") or ".environment.%s" % key in d["path"] for d in diffs), diffs)

    def test_a_version_that_is_not_shaped_like_one_is_not_masked(self):
        for bad in ("", "dev build", None, 3, "0.0.1 beta"):
            with self.subTest(bad=bad):
                diffs = self.judge(self.stamp(), self.stamp(iris_version=bad, browser_build="/b"))
                self.assertEqual([d["path"].rsplit(".", 1)[-1] for d in diffs], ["iris_version"], diffs)

    def test_the_file_around_the_two_fields_stays_exact(self):
        golden = self.stamp()
        actual = self.stamp(iris_version="0.0.1", browser_build="/b")
        actual["files"]["stamp-home"]["json"]["bytes"] = 1
        actual["files"]["stamp-home"]["json"]["name"] = "other"
        self.assertEqual(sorted(d["path"].rsplit(".", 1)[-1] for d in self.judge(golden, actual)), ["bytes", "name"])
        extra = self.stamp(iris_version="0.0.1", browser_build="/b")
        extra["files"]["stamp-home"]["json"]["implementation"] = "rust"
        # a key set that is not a stamp's differs, and the build is no longer forgiven either: the object is not the one the entry names
        self.assertEqual([d["path"] for d in self.judge(golden, extra)], ["files.stamp-home.json", "files.stamp-home.json.environment.browser_build"])

    def test_a_file_that_is_not_a_baseline_stamp_gets_neither_forgiveness(self):
        # the same two keys inside an object that is not exactly {bytes, environment, name}: the build `null` against a string stays a difference
        def other(build):
            doc = self.stamp(browser_build=build)
            doc["files"]["stamp-home"]["json"]["extra"] = 1
            return doc
        diffs = self.judge(other(None), other("/b"))
        self.assertEqual([d["path"].rsplit(".", 1)[-1] for d in diffs], ["browser_build"])
        # and the same leaf name anywhere else in an answer (a flow header, a payload) is untouched
        self.assertEqual([d["path"] for d in self.judge({"messages": [{"payload": {"environment": {"browser_build": None}}}]},
                                                         {"messages": [{"payload": {"environment": {"browser_build": "/b"}}}]})],
                         ["messages[0].payload.environment.browser_build"])

    def test_the_loader_refuses_a_widening_of_the_kind(self):
        base = {"id": "nb", "kind": "recorded-null-vs-string", "fields": ["files.*.json.environment.browser_build"], "up": 2,
                "object_keys": ["bytes", "environment", "name"], "decision": "D-13", "row": "P8-40", "reason": "r"}

        def load(**over):
            entry = {k: v for k, v in dict(base, **over).items() if v is not None}
            return schema.parse_allowed("```json allowed-differences\n" + json.dumps({"format": 1, "entries": [entry]}) + "\n```\n")
        self.assertEqual(len(load()), 1)
        for over in ({"fields": ["**.browser_build"]}, {"fields": ["**"]}, {"fields": ["files.*.json.state"]}, {"up": 0}, {"up": 9}, {"up": None},
                     {"object_keys": None}, {"object_keys": ["bytes"]}, {"object_keys": ["bytes", "bytes"]}, {"zzz": 1}, {"fields": []}):
            with self.subTest(over=over):
                with self.assertRaises(schema.CaseRefused):
                    load(**over)


class TestTheFlowHeaderVersionEntry(unittest.TestCase):
    """P8-40, stage 5: a saved flow's `header.iris_version` (the `saved` answer of `iris_flow` and the flow file) is the one value of the header C-19 lets
    differ. The rest of the header, the steps and a version-shaped string anywhere else stay Exact."""

    @classmethod
    def setUpClass(cls):
        cls.entries = schema.load_allowed()

    @staticmethod
    def doc(version="0.3.0.dev0", **header):
        h = {"browser_build": "$REAL_CHROME", "device": None, "dpr": 1, "iris_version": version, "network_policy": "target", "profile": None, "route": None,
             "swiftshader": None, "viewport": [1280, 800]}
        h.update(header)
        return {"messages": [{"payload": {"header": dict(h), "state": "saved"}}], "files": {"flow": {"json": {"format": 5, "header": dict(h), "steps": []}}}}

    def judge(self, golden, actual):
        c = case()
        return compare.compare(c, compare.normalise(golden, (), self.entries), compare.normalise(actual, (), self.entries), self.entries)

    def test_the_version_alone_is_forgiven_in_both_places(self):
        self.assertEqual(self.judge(self.doc(), self.doc("0.0.1")), [])

    def test_any_other_header_difference_still_fails(self):
        for key, value in (("browser_build", "/x"), ("device", "phone"), ("dpr", 2), ("network_policy", "any"), ("profile", "p"), ("route", "/r"),
                           ("swiftshader", True), ("viewport", [1, 2])):
            with self.subTest(key=key):
                diffs = self.judge(self.doc(), self.doc("0.0.1", **{key: value}))
                self.assertEqual(sorted({d["path"].rsplit(".", 1)[-1].split("[")[0] for d in diffs}), [key], diffs)

    def test_a_value_not_shaped_like_a_version_is_not_masked(self):
        for bad in ("", "dev build", None, 3, "0.0.1 beta"):
            with self.subTest(bad=bad):
                diffs = self.judge(self.doc(), self.doc(bad))
                self.assertEqual(sorted({d["path"].rsplit(".", 1)[-1] for d in diffs}), ["iris_version"], diffs)

    def test_a_version_shaped_string_elsewhere_is_not_masked(self):
        golden = {"messages": [{"payload": {"state": "saved", "header": {"iris_version": "1.0"}, "other": "0.3.0.dev0"}}]}
        actual = {"messages": [{"payload": {"state": "saved", "header": {"iris_version": "1.1"}, "other": "0.0.1"}}]}
        self.assertEqual([d["path"] for d in self.judge(golden, actual)], ["messages[0].payload.other"])


class TestTheListClassLoader(unittest.TestCase):
    ENTRY = {"id": "lc", "kind": "list-class", "fields": ["**.rows"], "where": {"why": "slow"}, "timing_keys": ["t0", "t1"],
             "max_rows": 96, "min_row_seconds": 1.0, "slack_s": 0.002, "overlap_whys": ["idle"], "decision": "D-4", "row": "P8-10",
             "reason": "r"}

    def load(self, **over):
        entry = {k: v for k, v in dict(self.ENTRY, **over).items() if v is not None}
        return schema.parse_allowed("```json allowed-differences\n" + json.dumps({"format": 1, "entries": [entry]}) + "\n```\n")

    def test_the_entry_itself_loads(self):
        self.assertEqual(len(self.load()), 1)

    def test_a_class_selected_on_an_exact_field_or_value_is_refused(self):
        for where in ({"state": "x"}, {"verdict": "y"}, {"why": "pass"}, {"why": None}, {"ok": True}, {"why": "refused:no-frames"}, {}):
            with self.subTest(where=where):
                with self.assertRaises(schema.CaseRefused):
                    self.load(where=where)

    def test_an_exact_field_cannot_be_a_timing_key_or_a_covered_path(self):
        for over in ({"timing_keys": ["state", "t1"]}, {"timing_keys": ["t0", "why"]}, {"timing_keys": ["t0"]},
                     {"fields": ["**.state"]}, {"fields": ["**"]}, {"fields": []}):
            with self.subTest(over=over):
                with self.assertRaises(schema.CaseRefused):
                    self.load(**over)

    def test_the_bound_and_the_floor_must_be_sane(self):
        for over in ({"max_rows": 0}, {"max_rows": "96"}, {"max_rows": True}, {"max_rows": None}, {"min_row_seconds": 0},
                     {"slack_s": 0.5}, {"slack_s": -1}, {"min_row_seconds": 0.001}, {"zzz": 1}, {"seconds_key": "state"}):
            with self.subTest(over=over):
                with self.assertRaises(schema.CaseRefused):
                    self.load(**over)


class TestTheBindQuarantineCoversOnlyTheReadingThatBroke(unittest.TestCase):
    """Review P8-10 round 2, LOW-3: a bind difference was reported at the group's FIRST occurrence, so the quarantine of one reading's node id
    forgave the whole case's recurrence pattern. It is reported where the golden's and the replay's patterns first part."""
    CASE = "bt-ls5-key-b-navigates-by-location"

    @classmethod
    def setUpClass(cls):
        cls.case = [c for c in schema.load_cases() if c["id"] == cls.CASE][0]
        cls.golden = suite.read_golden(cls.case)["observed"]
        cls.entries = schema.load_allowed()
        cls.entry = schema.load_quarantine(schema.load_cases())[cls.CASE]

    def escapes(self, edits):
        import copy
        tree = copy.deepcopy(self.golden)
        for index, spots in edits.items():
            payload = tree["messages"][index]["payload"]
            for spot in spots:
                node = payload
                for key in spot[:-1]:
                    node = node[key]
                node[spot[-1]] = 9999
        g = compare.normalise(self.golden, (), self.entries)
        a = compare.normalise(tree, (), self.entries)
        diffs = compare.compare(self.case, g, a, self.entries)
        rep = {"diffs": diffs, "status": "different", "reasons": []}
        return diffs, suite.quarantine_escapes(rep, self.entry)

    ACT = ("actionable", "ref", "backend_node_id")
    REF = ("ref", "backend_node_id")

    def test_the_reading_the_entry_names_is_covered(self):
        diffs, esc = self.escapes({11: [self.ACT, self.REF]})
        self.assertEqual([d["path"] for d in diffs], ["messages[11].payload.actionable.ref.backend_node_id"])
        self.assertEqual(esc, [])

    def test_an_earlier_reading_that_parts_is_not_covered(self):
        for edits, where in (({5: [self.REF]}, "messages[5].payload.ref.backend_node_id"),
                             ({5: [self.ACT]}, "messages[5].payload.ref.backend_node_id"),   # parts at the second reading of the pair
                             ({7: [self.REF]}, "messages[7].payload.ref.backend_node_id")):
            with self.subTest(edit=where):
                diffs, esc = self.escapes(edits)
                self.assertEqual([d["path"] for d in diffs], [where])
                self.assertTrue(esc, "the entry forgave a bind that parted at a reading it does not name")

    def test_a_clean_replay_has_no_difference(self):
        self.assertEqual(self.escapes({}), ([], []))


class TestThePrivateRootDoesNotDependOnHowDeepTheTempDirIs(unittest.TestCase):
    """A rule that counts path components (an upload root: three levels, no home inside) answers by where the private root is.
    The first recording was made under TMPDIR=/tmp and the gate runs under a deep private one: the same case answered by another
    rule. The harness now makes every private root in a fixed base (`execute.private_base`), and this proves it twice over."""

    def deep(self, levels):
        base = tempfile.mkdtemp(prefix="deep-tmp-")
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, *["level%d" % i for i in range(levels)])
        os.makedirs(path)
        return path

    def test_the_root_is_two_components_deep_whatever_tmpdir_says(self):
        for tmpdir in (None, self.deep(1), self.deep(8)):
            old_env, old_tmp = os.environ.get("TMPDIR"), tempfile.tempdir
            try:
                if tmpdir is None:
                    os.environ.pop("TMPDIR", None)
                else:
                    os.environ["TMPDIR"] = tmpdir
                tempfile.tempdir = None
                priv = execute.Private(case(), None)
                try:
                    self.assertEqual(len([p for p in priv.root.split(os.sep) if p]), 2, priv.root)
                    self.assertEqual(os.path.dirname(priv.root), "/tmp")
                    self.assertEqual(os.path.dirname(priv.ext), "/tmp")
                finally:
                    priv.cleanup()
                self.assertFalse(os.path.exists(priv.root) or os.path.exists(priv.ext), "the private roots were not removed")
            finally:
                if old_env is None:
                    os.environ.pop("TMPDIR", None)
                else:
                    os.environ["TMPDIR"] = old_env
                tempfile.tempdir = old_tmp

# =============================================================================================================
# P8-10: the boundary tests become cases. The rule that lists the tests (`conformance/tools/boundary_tests.py`), the ledger that
# maps each to a case or a written reason (`conformance/LEDGER-P8-10.json`), the table that writes the `bt-` cases
# (`conformance/tools/gen_boundary_cases.py`), and the one harness extension this row made (`fs.modes`), each with a control.
# =============================================================================================================
import fnmatch  # noqa: E402
import importlib.util  # noqa: E402

BOUNDARY_LIST = os.path.join(REPO, "conformance", "boundary", "tests.json")
LEDGER = os.path.join(REPO, "conformance", "LEDGER-P8-10.json")
BT_GENERATOR = os.path.join(REPO, "conformance", "tools", "gen_boundary_cases.py")
#: The ledger's `pending` rows may only go DOWN: this is the count the last commit of the row left, and a commit that converts
#: more lowers it. A ledger that gains pending rows is a list that grew with nobody mapping the new tests.
PENDING_CEILING = 0
LEDGER_STATUSES = ("case", "dup", "partial", "dropped", "pending")
DROP_KINDS = ("white-box", "stand-in", "timing", "harness", "unobservable", "python-ism", "needs-fixture")


def ledger_problems(listed, ledger, case_ids):
    """Every way the ledger fails to cover the list: a test with no row, a row for a test not listed, a repeated row, a status
    that is not one of the four, a `case` or `dup` row naming no case or a case no file holds, a drop with no kind or no reason."""
    problems = []
    want = [t["id"] for t in listed]
    have = [r["id"] for r in ledger["rows"]]
    for i in sorted(set(want) - set(have)):
        problems.append("unmapped: %s" % i)
    for i in sorted(set(have) - set(want)):
        problems.append("not in the list: %s" % i)
    for i in sorted({x for x in have if have.count(x) > 1}):
        problems.append("two rows: %s" % i)
    for r in ledger["rows"]:
        if r["status"] not in LEDGER_STATUSES:
            problems.append("bad status %r: %s" % (r["status"], r["id"]))
        elif r["status"] in ("case", "dup", "partial"):
            if not r.get("cases"):
                problems.append("%s row names no case: %s" % (r["status"], r["id"]))
            for c in r.get("cases", []):
                if c not in case_ids:
                    problems.append("%s names case %s, which no file holds" % (r["id"], c))
            if r["status"] == "partial":
                un = r.get("uncovered") or {}
                if un.get("kind") not in DROP_KINDS or not (un.get("reason") or "").strip():
                    problems.append("a partial row with no written uncovered part: %s" % r["id"])
            elif "PARTLY" in (r.get("reason") or "") and r["status"] == "dup":
                problems.append("a dup row that says PARTLY (a dup holds the whole assertion; use partial): %s" % r["id"])
        elif r["status"] == "dropped":
            if r.get("kind") not in DROP_KINDS or not (r.get("reason") or "").strip():
                problems.append("a drop with no kind or no written reason: %s" % r["id"])
        elif not (r.get("reason") or "").strip():
            problems.append("a pending row with no reason: %s" % r["id"])
    return problems


LEDGER_CITE = re.compile(r"`((?:bt|sec)-[A-Za-z0-9_*\-]*)`")


def reason_problems(ledger, case_ids, quarantined):
    """What a written reason CLAIMS about the cases, held to the cases (review P8-10 round 1, MED-2): every backticked `bt-` or `sec-`
    id (or `bt-x-*` prefix) it names must be a case that exists, and a reason that says a test is QUARANTINED must name, in backticks, a
    case that `QUARANTINE.md` lists: 'quarantined by name' over a case nobody wrote, or wrote and never listed, told the next row there
    was a case to port against."""
    problems, texts = [], []
    for r in ledger["rows"]:
        texts.append((r["id"], r.get("reason") or ""))
        texts.append((r["id"], (r.get("uncovered") or {}).get("reason") or ""))
    texts += [(e["case"], e.get("reason") or "") for e in ledger.get("extra_cases", [])]
    for who, text in texts:
        named = LEDGER_CITE.findall(text)
        for cid in named:
            hit = any(fnmatch.fnmatchcase(i, cid) for i in case_ids) if "*" in cid else cid in case_ids
            if not hit:
                problems.append("%s cites case %s, which no file holds" % (who, cid))
        # a CLAIM is the word `quarantined` (lower case: the file's own name is not one) not negated by the words just before it
        if re.search(r"(?<!nothing is )(?<!not )(?<!never )quarantined", text) and not [c for c in named if c in quarantined]:
            problems.append("%s says quarantined and names no case QUARANTINE.md lists" % who)
    return problems


class TestTheBoundaryLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(BOUNDARY_LIST, encoding="utf-8") as fh:
            cls.listing = json.load(fh)
        with open(LEDGER, encoding="utf-8") as fh:
            cls.ledger = json.load(fh)
        cls.case_ids = {n[:-5] for d, _x, names in os.walk(os.path.join(REPO, "conformance", "cases")) for n in names
                        if n.endswith(".json")}


    @staticmethod
    def rule_module():
        spec = importlib.util.spec_from_file_location("boundary_tests_rule2", os.path.join(REPO, "conformance", "tools", "boundary_tests.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


    def test_the_ledger_covers_exactly_the_list(self):
        problems = ledger_problems(self.listing["tests"], self.ledger, self.case_ids)
        self.assertEqual(problems, [], "\n".join(problems[:30]))
        self.assertEqual(self.ledger["count"], self.listing["boundary"])
        self.assertEqual(len(self.ledger["rows"]), len(self.listing["tests"]))

    def quarantined_ids(self):
        with open(os.path.join(REPO, "conformance", "QUARANTINE.md"), encoding="utf-8") as fh:
            return set(schema.parse_quarantine(fh.read(), self.case_ids))

    def test_every_case_a_reason_names_exists_and_every_quarantine_it_claims_is_listed(self):
        problems = reason_problems(self.ledger, self.case_ids, self.quarantined_ids())
        self.assertEqual(problems, [], "\n".join(problems[:30]))

    def test_CONTROL_a_reason_that_names_a_missing_case_or_claims_a_quarantine_nobody_listed_is_caught(self):
        ids = {"bt-real-one", "bt-real-two", "bt-fam-a", "bt-fam-b"}
        row = lambda reason: {"rows": [{"id": "t.A.test_x", "reason": reason}]}
        self.assertEqual(reason_problems(row("held by `bt-real-one` and the `bt-fam-*` family"), ids, set()), [])
        self.assertEqual(len(reason_problems(row("the cancel is `bt-gone`"), ids, set())), 1)
        self.assertEqual(len(reason_problems(row("see `bt-nope-*`"), ids, set())), 1)
        self.assertEqual(len(reason_problems(row("so it is quarantined by name (rule 6)"), ids, set())), 1)
        self.assertEqual(len(reason_problems(row("quarantined: `bt-real-one` is not on the list"), ids, set())), 1, "named but not listed")
        self.assertEqual(reason_problems(row("quarantined: `bt-real-one` is on the list"), ids, {"bt-real-one"}), [])
        self.assertEqual(reason_problems(row("no case was committed and nothing is quarantined; a quarantine entry needs a flake"), ids, set()), [])
        self.assertEqual(len(reason_problems(row("QUARANTINE.md aside, the row says it IS quarantined"), ids, set())), 1)
        part = {"rows": [{"id": "t.A.test_y", "uncovered": {"kind": "timing", "reason": "twin is `bt-ghost`"}}]}
        self.assertEqual(len(reason_problems(part, ids, set())), 1, "the uncovered half of a partial row is read too")
        extra = {"rows": [], "extra_cases": [{"case": "bt-real-two", "reason": "the half of `bt-ghost`"}]}
        self.assertEqual(len(reason_problems(extra, ids, set())), 1)

    def test_CONTROL_a_dup_that_says_partly_and_a_partial_with_no_written_part_are_caught(self):
        rows = [dict(r) for r in self.ledger["rows"]]
        a = next(i for i, r in enumerate(rows) if r["status"] == "dup")
        rows[a]["reason"] = "PARTLY: the half the case does not hold"
        b = next(i for i, r in enumerate(rows) if r["status"] == "case")
        rows[b]["status"] = "partial"
        text = "\n".join(ledger_problems(self.listing["tests"], dict(self.ledger, rows=rows), self.case_ids))
        self.assertIn("a dup row that says PARTLY", text)
        self.assertIn("a partial row with no written uncovered part: %s" % rows[b]["id"], text)
        rows[b]["uncovered"] = {"kind": "timing", "reason": "the poll count moves with the box"}
        self.assertNotIn("a partial row", "\n".join(ledger_problems(self.listing["tests"], dict(self.ledger, rows=rows), self.case_ids)))

    def test_pending_only_goes_down(self):
        pending = sum(1 for r in self.ledger["rows"] if r["status"] == "pending")
        self.assertLessEqual(pending, PENDING_CEILING, "the ledger gained pending rows")

    def test_CONTROL_a_boundary_test_the_ledger_does_not_name_is_caught(self):
        extra = dict(self.listing["tests"][0], id="tests.test_new.TestNew.test_a_new_boundary_test")
        problems = ledger_problems(self.listing["tests"] + [extra], self.ledger, self.case_ids)
        self.assertEqual(problems, ["unmapped: tests.test_new.TestNew.test_a_new_boundary_test"])
        self.assertEqual(ledger_problems(self.listing["tests"], self.ledger, self.case_ids), [], "the same list without it is clean")

    def test_CONTROL_every_other_way_a_row_can_be_wrong_is_caught(self):
        rows = [dict(r) for r in self.ledger["rows"]]
        a = next(i for i, r in enumerate(rows) if r["status"] == "case")
        rows[a]["cases"] = ["no-such-case"]
        b = next(i for i, r in enumerate(rows) if r["status"] == "dropped")
        rows[b].pop("reason", None)
        rows.append(dict(rows[0]))
        rows.append({"id": "tests.gone.TestGone.test_gone", "class": "a", "status": "case", "cases": [rows[a]["cases"][0]]})
        problems = ledger_problems(self.listing["tests"], dict(self.ledger, rows=rows), self.case_ids)
        text = "\n".join(problems)
        self.assertIn("names case no-such-case", text)
        self.assertIn("a drop with no kind or no written reason: %s" % rows[b]["id"], text)
        self.assertIn("two rows: %s" % rows[0]["id"], text)
        self.assertIn("not in the list: tests.gone.TestGone.test_gone", text)


    def test_every_boundary_case_has_one_valid_owner_and_an_mcp_case_is_owned_from_p8_40(self):
        cases = [c for c in schema.load_cases() if c["id"].startswith("bt-")]
        self.assertTrue(cases)
        for c in cases:
            self.assertRegex(c["owner"], r"^P8-\d\d[a-z]?$")
            if c["face"] == "mcp":
                self.assertGreaterEqual(int(c["owner"][3:5]), 40, c["id"])

    def test_every_bt_case_answers_a_test(self):
        named = {c for r in self.ledger["rows"] for c in r.get("cases", [])} | {e["case"] for e in self.ledger["extra_cases"]}
        for e in self.ledger["extra_cases"]:
            self.assertTrue(e["reason"].strip(), "an extra case with no written reason: %s" % e["case"])
        bt = {i for i in self.case_ids if i.startswith("bt-")}
        self.assertEqual(sorted(bt - named), [], "a boundary case no ledger row names")


class TestTheFsModesExtension(unittest.TestCase):
    """P8-10 gave a harness `fs` step a `modes` map: a file the harness writes between two MCP calls takes the caller's umask, and
    iris refuses a profile file group or others can write, so the case names the mode. Without it the file keeps the umask's."""

    def run_mode(self, modes):
        step = {"write": {"$TMP/m.txt": "x"}}
        if modes is not None:
            step["modes"] = modes
        m = schema.validate_case({"id": "m9", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}, {"fs": step}, {"method": "ping"}],
                                  "files": {"must": [{"path": "$TMP/m.txt", "kind": "bytes"}]}})
        return m, execute.run_case(m)

    def test_with_modes_the_file_is_0600_and_without_it_the_chmod_never_runs(self):
        seen = []
        orig = os.chmod

        def spy(path, mode, *a, **k):
            if str(path).endswith("m.txt"):
                seen.append(mode)
            return orig(path, mode, *a, **k)
        os.chmod = spy
        try:
            _c, r = self.run_mode({"$TMP/m.txt": "600"})
            self.assertIsNone(r["failure"], r["failure"])
            self.assertEqual(seen, [0o600])
            seen.clear()
            _c, r = self.run_mode(None)
            self.assertIsNone(r["failure"], r["failure"])
            self.assertEqual(seen, [], "a write with no `modes` chmod'd a file")
        finally:
            os.chmod = orig

    def test_a_bad_mode_and_a_mode_outside_the_root_are_refused(self):
        with self.assertRaises(schema.CaseRefused):
            self.run_mode({"$TMP/m.txt": "rw"})
        c = schema.validate_case({"id": "m9", "face": "mcp", "owner": "P8-40", "script": [
            {"method": "ping"}, {"fs": {"write": {"$TMP/m.txt": "x"}, "modes": {"/tmp/escape-m.txt": "600"}}}, {"method": "ping"}]})
        self.assertEqual(execute.run_case(c)["failure"]["code"], "files-escape-private-root")


class TestTheRenameAndUtimeExtension(unittest.TestCase):
    """Review P8-10 round 1 (LOW-8): the upload copy cases could not make the two changes a cache keyed on (size, mtime) would miss:
    a swap that keeps both, and a rename. `state.mtimes` seeds a modification time, and an `fs` step grows `rename` (before the writes)
    and `utime` (after them), each held to the private root."""

    def run_steps(self, fs, keep=True):
        m = schema.validate_case({"id": "ru", "face": "mcp", "owner": "P8-40", "state": {"files": {"$TMP/a.txt": "one"}, "mtimes": {"$TMP/a.txt": 1700000000}},
                                  "script": [{"method": "ping"}, {"fs": fs}, {"method": "ping"}],
                                  "files": {"must": [{"path": "$TMP/a.txt", "kind": "text"}, {"path": "$TMP/b.txt", "kind": "text"}]}})
        return execute.run_case(m, keep=keep)

    def test_a_rename_then_a_write_at_the_old_name_with_the_old_mtime_put_back(self):
        r = self.run_steps({"rename": {"$TMP/a.txt": "$TMP/b.txt"}, "write": {"$TMP/a.txt": "two"}, "utime": {"$TMP/a.txt": 1700000000}})
        try:
            self.assertIsNone(r["failure"], r["failure"])
            files = r["observed"]["files"]
            self.assertEqual((files["a_txt"]["text"], files["b_txt"]["text"]), ("two", "one"))
            self.assertEqual(os.stat(os.path.join(r["root"], "a.txt")).st_mtime, 1700000000, "utime did not put the time back")
            self.assertEqual(os.stat(os.path.join(r["root"], "b.txt")).st_mtime, 1700000000, "state.mtimes did not seed the time")
        finally:
            shutil.rmtree(r["root"], True)
        # the control: the same write with no `utime` leaves the time of NOW (so the field is what moved it)
        r = self.run_steps({"rename": {"$TMP/a.txt": "$TMP/b.txt"}, "write": {"$TMP/a.txt": "two"}})
        try:
            self.assertGreater(os.stat(os.path.join(r["root"], "a.txt")).st_mtime, 1700000000 + 1000)
        finally:
            shutil.rmtree(r["root"], True)

    def test_CONTROL_a_path_outside_the_root_or_a_bad_value_is_refused(self):
        for fs in ({"rename": {"$TMP/a.txt": "/tmp/escape-b.txt"}}, {"rename": {"/etc/hostname": "$TMP/b.txt"}}, {"utime": {"/tmp/escape-c.txt": 5}}):
            with self.subTest(fs=fs):
                self.assertEqual(self.run_steps(fs, keep=False)["failure"]["code"], "files-escape-private-root")
        for bad in ({"rename": ["x"]}, {"rename": {"a": 3}}, {"utime": {"a": "now"}}, {"utime": {"a": True}}, {"utime": {"a": -1}},
                    {"utime": {"a": schema.MAX_EPOCH + 1}}, {"utime": []}, {"touch": {"a": 1}}):
            with self.subTest(fs=bad):
                with self.assertRaises(schema.CaseRefused):
                    schema.validate_case({"id": "ru", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}, {"fs": bad}]})
        for bad in ({"mtimes": {"$TMP/a.txt": "x"}}, {"mtimes": {"$TMP/a.txt": -2}}, {"mtimes": []}, {"mtimes": {"$TMP/a.txt": True}}):
            with self.subTest(state=bad):
                with self.assertRaises(schema.CaseRefused):
                    case(state=bad)
        c = case(argv=["x"], parse={"stdout": "text"}, state={"mtimes": {"/tmp/escape-d.txt": 5}})
        self.assertEqual(execute.run_case(c)["failure"]["code"], "state-escapes-private-root")


class TestTheSparseExtension(unittest.TestCase):
    """P8-10 gave `state` a `sparse` map: `{path: size}` makes a file of that size that holds no data, so a case can hand iris a
    file over a read cap (16 MiB) that a case file could not carry as text. It is a hole (no disk), refused outside the root,
    and a size of zero, a negative, a bool, a text or past the ceiling is refused at load."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sparse-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tool = os.path.join(self.tmp, "tool.py")
        with open(self.tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport os, sys\nst = os.stat(sys.argv[1])\nprint(st.st_size, st.st_blocks)\n")
        os.chmod(self.tool, os.stat(self.tool).st_mode | stat.S_IXUSR)

    def test_the_file_has_the_size_and_takes_no_blocks(self):
        c = case(argv=["$TMP/big.bin"], parse={"stdout": "text"}, state={"sparse": {"$TMP/big.bin": 20000000}})
        r = execute.run_case(c, self.tool)
        self.assertIsNone(r["failure"], r["failure"])
        size, blocks = r["observed"]["stdout"].split()
        self.assertEqual(int(size), 20000000)
        self.assertLess(int(blocks), 100, "the file holds data, not a hole")

    def test_a_bad_size_is_refused_at_load_and_a_path_outside_the_root_at_seed(self):
        for bad in (0, -1, True, "5", schema.MAX_SPARSE + 1):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(argv=["x"], state={"sparse": {"$TMP/big.bin": bad}})
        c = case(argv=["$TMP/big.bin"], parse={"stdout": "text"}, state={"sparse": {"/tmp/sparse-escape.bin": 10}})
        self.assertEqual(execute.run_case(c, self.tool)["failure"]["code"], "state-escapes-private-root")

    def canary(self, name="canary.txt"):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(b"canary: must not be emptied")
        return path

    def test_CONTROL_a_link_seeded_over_the_target_is_refused_and_the_file_it_points_at_survives(self):
        """Review P8-10 round 1, MED-4: the check was on the PARENT, so `links: {x.bin: /elsewhere/canary}` with `sparse: {x.bin: 3}`
        truncated the canary outside the private root. A link at the leaf, a link at a directory above it (even one that points
        INSIDE the root) and a link to a file inside the root are each refused; the same case with no link is the control."""
        canary = self.canary()
        out_dir = os.path.join(self.tmp, "elsewhere")
        os.makedirs(out_dir)
        for label, state in (
                ("leaf link out of the root", {"links": {"$TMP/x.bin": canary}, "sparse": {"$TMP/x.bin": 3}}),
                ("leaf link inside the root", {"files": {"$TMP/real.bin": "keep"}, "links": {"$TMP/x.bin": "$TMP/real.bin"},
                                               "sparse": {"$TMP/x.bin": 3}}),
                ("directory link inside the root", {"dirs": ["$TMP/real"], "links": {"$TMP/d": "$TMP/real"}, "sparse": {"$TMP/d/x.bin": 3}}),
                ("directory link out of the root", {"links": {"$TMP/d": out_dir}, "sparse": {"$TMP/d/x.bin": 3}})):
            with self.subTest(label):
                r = execute.run_case(case(argv=["$TMP/x.bin"], parse={"stdout": "text"}, state=state), self.tool)
                self.assertEqual((r["failure"] or {}).get("code"), "state-escapes-private-root", r)
        with open(canary, "rb") as fh:
            self.assertEqual(fh.read(), b"canary: must not be emptied", "a sparse seed followed a link and truncated the canary")
        self.assertEqual(os.listdir(out_dir), [], "a sparse seed created a file through a link")
        # the control for the control: the same case with no link seeds the file
        ok = execute.run_case(case(argv=["$TMP/x.bin"], parse={"stdout": "text"}, state={"sparse": {"$TMP/x.bin": 3}}), self.tool)
        self.assertIsNone(ok["failure"], ok["failure"])
        self.assertEqual(ok["observed"]["stdout"].split()[0], "3")
        # a link elsewhere in the root, not on the path, is not a reason to refuse
        fine = execute.run_case(case(argv=["$TMP/x.bin"], parse={"stdout": "text"}, state={"links": {"$TMP/other": canary}, "sparse": {"$TMP/x.bin": 3}}),
                                self.tool)
        self.assertIsNone(fine["failure"], fine["failure"])


SNAP_MUTATE = '''
import os
MODE = %r
path = os.environ["IRIS_T_FILE"]
here = os.path.dirname(path)


def mutate():
    st = os.stat(path)
    data = open(path, "rb").read()
    if MODE == "body-same-size-mtime-restored":      # the rewrite a name list, a size and an mtime check all miss
        with open(path, "wb") as fh:
            fh.write(data[:-1] + (b"Y" if data[-1:] != b"Y" else b"Z"))
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    elif MODE == "rewrite-same-bytes":                # the same bytes written back (a normalising rewrite)
        with open(path, "wb") as fh:
            fh.write(data)
    elif MODE == "chmod":
        os.chmod(path, 0o640)
    elif MODE == "replace":                           # a temp file renamed over it: same bytes, new inode
        tmp = path + ".new"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    elif MODE == "append":
        with open(path, "ab") as fh:
            fh.write(b" ")
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    elif MODE == "add":
        open(os.path.join(here, "new.txt"), "w").close()
    elif MODE == "remove":
        os.unlink(path)
    elif MODE == "dir-touch":                          # a name made and taken away again: only the directory's mtime moves
        scratch = os.path.join(here, ".scratch")
        open(scratch, "w").close()
        os.unlink(scratch)
    elif MODE == "link":
        os.symlink(path, os.path.join(here, "l"))
    elif MODE == "tmpdir-probe":                      # what Python's tempfile does on first use: a file made and unlinked in TMPDIR at once
        probe = os.path.join(os.environ["TMPDIR"], "ikwvhoqe")
        fd = os.open(probe, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        os.unlink(probe)
    elif MODE == "tmpdir-leftover":                   # the same file but left behind
        open(os.path.join(os.environ["TMPDIR"], "ikwvhoqe"), "w").close()
    elif MODE != "nothing":
        raise SystemExit("unknown mode " + MODE)
'''

SNAP_CLI = "#!/usr/bin/env python3\nimport sys\n%s\nmutate()\nprint('ok')\n"
SNAP_MCP = '''#!/usr/bin/env python3
import json, sys
%s
for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg.get("method") == "tools/call":
        mutate()
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [{"type": "text", "text": "{}"}]}}) + chr(10))
    sys.stdout.flush()
'''


class TestTheSnapshotExtension(Base):
    """P8-10 review round 1, MED-5: `files.snapshot` takes a before (after the seed) and an after of everything under a base and
    records whether ANY file's mode, size, mtime, inode or bytes, or any directory's mode or mtime, or any name, moved. The write-free
    cases used to list names only, so a binary that rewrote a seeded flow in place passed both faces. Each way a file can change
    without a name moving is planted below, on the CLI face and over MCP, and each reads DIFFERENT against a golden of an untouched
    run; the untouched binary reads equal (so none of it passes vacuously)."""

    FILE = "$TMP/config/iris/flows/ro.json"
    BODY = '{"format": 3, "header": {}, "steps": []}'
    MODES = ("body-same-size-mtime-restored", "rewrite-same-bytes", "chmod", "replace", "append", "add", "remove", "dir-touch", "link")

    def binary(self, face, mode):
        path = os.path.join(self.tmp, "%s-%s" % (face, mode))
        with open(path, "w") as fh:
            fh.write((SNAP_CLI if face == "cli" else SNAP_MCP) % (SNAP_MUTATE % mode))
        os.chmod(path, 0o755)
        return path

    def the_case(self, face):
        common = {"id": "snap-%s" % face, "state": {"files": {self.FILE: self.BODY}}, "files": {"snapshot": ["$TMP"]},
                  "env": {"IRIS_T_FILE": self.FILE}}
        if face == "cli":
            return schema.validate_case(dict(common, face="cli", owner="P8-22", argv=["x"], parse={"stdout": "text"}))
        return schema.validate_case(dict(common, face="mcp", owner="P8-40", script=[
            {"method": "initialize", "params": {}}, {"method": "tools/call", "params": {"name": "iris_flow_validate", "arguments": {}}}]))

    def pair(self, face, mode):
        c = self.the_case(face)
        quiet = rs("record", [c], [c], binary=self.binary(face, "nothing"), workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertTrue(quiet["ok"], suite.render(quiet))
        run = execute.run_case(c, self.binary(face, mode))
        return c, run, rs("replay", [c], [c], binary=self.binary(face, mode), workers=1, golden_root=self.goldens, check_census=False,
                          env_info={})

    def test_an_untouched_root_reads_same_and_equal_on_both_faces(self):
        for face in ("cli", "mcp"):
            with self.subTest(face=face):
                c, run, s = self.pair(face, "nothing")
                self.assertIsNone(run["failure"], run["failure"])
                snap = run["observed"]["files"]["snapshot:root"]
                self.assertEqual((snap["same"], snap["added"], snap["removed"], snap["changed"]), (True, [], [], []), snap)
                self.assertGreater(snap["entries"], 8, "the snapshot read next to nothing, so `same` would prove nothing")
                self.assertEqual(s["counts"], {"equal": 1}, suite.render(s))

    def test_CONTROL_every_change_that_keeps_every_name_reads_different_on_both_faces(self):
        for face in ("cli", "mcp"):
            for mode in self.MODES:
                with self.subTest(face=face, mode=mode):
                    c, run, s = self.pair(face, mode)
                    self.assertIsNone(run["failure"], run["failure"])
                    snap = run["observed"]["files"]["snapshot:root"]
                    self.assertFalse(snap["same"], snap)
                    self.assertEqual(s["counts"], {"different": 1}, suite.render(s))
                    self.assertIn("files.snapshot:root", suite.render(s))

    def test_the_tempdir_probe_of_pythons_tempfile_is_not_a_change_and_a_file_left_in_it_is(self):
        """Measured with strace: `iris sessions` against a registry holding a record makes and unlinks a file in TMPDIR (Python's own
        `tempfile` probe). The directory's mtime is the one thing not read there; any name left in it is still a difference."""
        for face in ("cli", "mcp"):
            with self.subTest(face=face):
                _c, run, s = self.pair(face, "tmpdir-probe")
                self.assertTrue(run["observed"]["files"]["snapshot:root"]["same"], run["observed"]["files"]["snapshot:root"])
                self.assertEqual(s["counts"], {"equal": 1}, suite.render(s))
                _c, run, s = self.pair(face, "tmpdir-leftover")
                self.assertEqual(run["observed"]["files"]["snapshot:root"]["added"], ["tmp/ikwvhoqe"])
                self.assertEqual(s["counts"], {"different": 1}, suite.render(s))

    def test_what_moved_is_named(self):
        _c, run, _s = self.pair("cli", "body-same-size-mtime-restored")
        self.assertEqual(run["observed"]["files"]["snapshot:root"]["changed"], [{"path": "config/iris/flows/ro.json", "what": ["body"]}])
        _c, run, _s = self.pair("cli", "chmod")
        self.assertEqual(run["observed"]["files"]["snapshot:root"]["changed"], [{"path": "config/iris/flows/ro.json", "what": ["mode"]}])
        _c, run, _s = self.pair("cli", "replace")
        self.assertEqual(run["observed"]["files"]["snapshot:root"]["changed"],     # the rename also moves the directory's mtime
                         [{"path": "config/iris/flows", "what": ["mtime"]}, {"path": "config/iris/flows/ro.json", "what": ["inode"]}])
        _c, run, _s = self.pair("cli", "add")
        self.assertEqual(run["observed"]["files"]["snapshot:root"]["added"], ["config/iris/flows/new.txt"])

    def test_the_harness_own_files_are_not_a_change_and_the_base_must_be_inside_the_root(self):
        c = self.the_case("mcp")
        self.assertIsNone(execute.run_case(c, self.binary("mcp", "nothing"))["failure"])      # mcp-stderr.txt is written during the run
        bad = schema.validate_case(dict(self.the_case("cli"), files={"snapshot": ["/tmp"]}))
        self.assertEqual(execute.run_case(bad, self.binary("cli", "nothing"))["failure"]["code"], "files-escape-private-root")
        with self.assertRaises(schema.CaseRefused):
            schema.validate_case(dict(self.the_case("cli"), files={"snapshot": "$TMP"}))


class TestTheFixtureRoutesExtension(unittest.TestCase):
    """P8-10 gave `fixture` a `routes` map beside `files`: a response sent exactly (status, content type, headers, a body or a
    `fill`), so a case can name a download (`Content-Disposition`) or a size that a plain file cannot carry. It is validated at
    load, and a route the case file got wrong is refused rather than served as something else."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="routes-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tool = os.path.join(self.tmp, "tool.py")
        with open(self.tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys, urllib.request, urllib.error\nout = []\n"
                     "for u in sys.argv[1:]:\n    try:\n        r = urllib.request.urlopen(u, timeout=10)\n"
                     "    except urllib.error.HTTPError as e:\n        r = e\n    b = r.read()\n"
                     "    out.append([r.status, r.headers.get('Content-Type'), r.headers.get('Content-Disposition'), len(b), b[:3].decode()])\n"
                     "print(json.dumps(out))\n")
        os.chmod(self.tool, os.stat(self.tool).st_mode | stat.S_IXUSR)

    def test_a_route_is_served_with_its_status_headers_and_a_fill_of_the_asked_length(self):
        routes = {"/dl": {"content_type": "application/octet-stream", "body": "abc",
                          "headers": [["Content-Disposition", "attachment; filename=\"a.bin\""]]},
                  "/big": {"content_type": "application/octet-stream", "fill": {"char": "z", "length": 70000}},
                  "/gone": {"status": 410, "body": "no"}}
        c = case(argv=["$FIXTURE_URL/dl", "$FIXTURE_URL/big", "$FIXTURE_URL/gone", "$FIXTURE_URL/page.html"], parse={"stdout": "json"},
                 fixture={"files": {"page.html": "<p>x</p>"}, "routes": routes})
        r = execute.run_case(c, self.tool)
        self.assertIsNone(r["failure"], r["failure"])
        dl, big, gone, page = r["observed"]["stdout"]
        self.assertEqual(dl, [200, "application/octet-stream", "attachment; filename=\"a.bin\"", 3, "abc"])
        self.assertEqual(big[3], 70000)
        self.assertEqual(big[4], "zzz")
        self.assertEqual(gone[0], 410)
        self.assertEqual(page[0], 200, "a file beside the routes is still served")

    def test_CONTROL_a_null_is_exact_and_no_rule_can_make_a_null_text(self):
        """P8-10 tried a `text-or-null` rule for a popup row's title (null until the document parsed) and C-18 refused it: a null is
        Exact in any field, so a title that is null in one run and text in the next is a flake to quarantine, never a rule. Even a
        hand-built rule is not obeyed, and the rule name does not exist."""
        entries = schema.load_allowed()
        self.assertNotIn("text-or-null", schema.RULES)
        for kind in ("free-text", "any-string"):
            c = case()
            c["expect"] = {"stdout.opened_pages[*].title": {"rule": kind}}
            d = compare.compare(c, {"stdout": {"opened_pages": [{"title": None}]}}, {"stdout": {"opened_pages": [{"title": "Tab 1"}]}}, entries)
            self.assertTrue(d, "a null against text differs under %s" % kind)
        with self.assertRaises(schema.CaseRefused):
            case(expect={"stdout.opened_pages[*].title": {"rule": "text-or-null"}})

    def test_a_named_server_serves_its_own_pages_and_is_stopped_with_the_run(self):
        c = case(argv=["$FIXTURE_URL/target.html", "$FIXTURE_URL/attach", "$FIXTURE_URL/nowhere.html"], parse={"stdout": "json"},
                 fixture={"server": "popup"})
        r = execute.run_case(c, self.tool)
        self.assertIsNone(r["failure"], r["failure"])
        page, attach, missing = r["observed"]["stdout"]
        self.assertEqual((page[0], page[4]), (200, "<!d"))
        self.assertEqual(attach[2], 'attachment; filename="report.csv"')
        self.assertEqual(missing[0], 404)

    def test_a_pause_step_waits_and_sends_nothing_and_a_bad_pause_is_refused(self):
        script = [{"method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                      "clientInfo": {"name": "t", "version": "0"}}},
                  {"notify": "notifications/initialized"}, {"pause": 0.6}, {"method": "ping"}]
        c = schema.validate_case({"id": "p1", "face": "mcp", "owner": "P8-40", "script": script, "env": {"IRIS_CHROME": "/nonexistent"}})
        t0 = time.monotonic()
        r = execute.run_case(c)
        self.assertGreaterEqual(time.monotonic() - t0, 0.6)
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual([m["method"] for m in r["observed"]["messages"]], ["initialize", "ping"], "the pause is no message")
        for bad in (0, -1, True, "1", None, schema.MAX_PAUSE + 1, float("nan")):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                schema.validate_case({"id": "p2", "face": "mcp", "owner": "P8-40", "script": [{"pause": bad}]})
        with self.assertRaises(schema.CaseRefused):
            schema.validate_case({"id": "p3", "face": "mcp", "owner": "P8-40", "script": [{"pause": 1, "method": "ping"}]})

    def test_a_signal_step_ends_the_script_and_the_exit_status_is_the_answer(self):
        """P8-10f: `{signal: TERM|KILL}` is the last step of a script, sent to the server's own pid; the exit status the server leaves is
        observed (a handled SIGTERM is 143, a SIGKILL is -9 and is not a `killed` failure when the case asked for it), and `signal_after`
        sends SIGTERM while the last call is in flight, so its answer is still read. Each bad shape is refused at load."""
        init = [{"method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
                {"notify": "notifications/initialized"}]
        env = {"IRIS_CHROME": "/nonexistent"}

        def run(tail):
            c = schema.validate_case({"id": "sg", "face": "mcp", "owner": "P8-40", "script": init + tail, "env": env})
            return execute.run_case(c)
        term = run([{"method": "ping"}, {"signal": "TERM"}])
        self.assertIsNone(term["failure"], term["failure"])
        self.assertEqual(term["observed"]["exit"], 143)
        self.assertEqual([m["method"] for m in term["observed"]["messages"]], ["initialize", "ping"])
        kill = run([{"method": "ping"}, {"signal": "KILL"}])
        self.assertIsNone(kill["failure"], kill["failure"])
        self.assertEqual(kill["observed"]["exit"], -9)
        hup = run([{"method": "ping"}, {"signal": "HUP"}])        # P8-10 review round 1: SIGHUP is the third signal `iris mcp` handles
        self.assertIsNone(hup["failure"], hup["failure"])
        self.assertEqual(hup["observed"]["exit"], 129)
        self.assertNotEqual(hup["observed"]["exit"], term["observed"]["exit"], "SIGHUP and SIGTERM read as the same exit")
        during = run([{"method": "tools/call", "params": {"name": "iris_ports", "arguments": {}}, "signal_after": {"signal": "TERM", "seconds": 0.2}}])
        self.assertIsNone(during["failure"], during["failure"])
        self.assertEqual(during["observed"]["exit"], 143)
        self.assertEqual(during["observed"]["messages"][-1]["method"], "tools/call", "the in-flight call's answer was not read")
        # a server killed by a signal the case did NOT ask for is still a failure
        for bad in ([{"signal": "INT"}], [{"signal": "HUP"}, {"method": "ping"}], [{"signal": "TERM"}, {"method": "ping"}], [{"signal": "TERM", "x": 1}],
                    [{"method": "ping", "signal_after": {"signal": "TERM", "seconds": 0.2}}, {"method": "ping"}],
                    [{"method": "ping", "signal_after": {"signal": "TERM", "seconds": 0.2}}],
                    [{"method": "tools/call", "signal_after": {"signal": "KILL", "seconds": 0.2}}],
                    [{"method": "tools/call", "signal_after": {"signal": "TERM", "seconds": 0}}],
                    [{"method": "tools/call", "signal_after": {"signal": "TERM", "seconds": schema.MAX_PAUSE + 1}}],
                    [{"method": "tools/call", "signal_after": {"signal": "TERM"}}]):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                schema.validate_case({"id": "sg2", "face": "mcp", "owner": "P8-40", "script": init + bad, "env": env})

    def test_CONTROL_a_named_server_is_a_closed_set_and_stands_alone(self):
        for bad in ({"server": "nowhere"}, {"server": "popup", "files": {"a": "b"}}, {"server": "popup", "routes": {"/x": {"body": "x"}}},
                    {"server": 1}, {"server": ["popup"]}):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(argv=["x"], fixture=bad)
        case(argv=["x"], fixture={"server": "popup"})
        case(argv=["x"], fixture={"server": "device"})
        case(argv=["x"], fixture={"server": "redirect"})
        case(argv=["x"], fixture={"server": "nodoc"})

    def test_the_redirect_and_nodoc_servers_keep_their_own_state_and_are_stopped_with_the_run(self):
        """P8-10f: `fixture: {server: redirect}` is `tests/redirect_fixture.py`, whose `/flip` answers a page to the FIRST browser request and a
        redirect to every later one (a counter a static spec cannot hold), and `{server: nodoc}` is `tests/nodoc_fixture.py`, whose `/doc.pdf`
        is a PDF the browser downloads instead of showing."""
        tool = os.path.join(self.tmp, "named_tool.py")
        with open(tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys, urllib.request\nout = []\n"
                     "for a in sys.argv[1:]:\n    req = urllib.request.Request(a, headers={'User-Agent': 'Mozilla/5.0 Chrome/1'})\n"
                     "    r = urllib.request.urlopen(req, timeout=10)\n    out.append([r.status, r.geturl().rsplit('/', 1)[1], r.headers.get('Content-Type')])\n"
                     "print(json.dumps(out))\n")
        os.chmod(tool, os.stat(tool).st_mode | stat.S_IXUSR)
        c = case(argv=["$FIXTURE_URL/flip", "$FIXTURE_URL/flip", "$FIXTURE_URL/page.html"], parse={"stdout": "json"}, fixture={"server": "redirect"})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        flip1, flip2, page = r["observed"]["stdout"]
        self.assertEqual((flip1[1], flip2[1], page[1]), ("flip", "login.html", "page.html"), "the second browser request to /flip was not moved")
        c = case(argv=["$FIXTURE_URL/doc.pdf", "$FIXTURE_URL/nocontent"], parse={"stdout": "json"}, fixture={"server": "nodoc"})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        pdf, nocontent = r["observed"]["stdout"]
        self.assertEqual((pdf[0], pdf[2]), (200, "application/pdf"))
        self.assertEqual(nocontent[0], 204)

    def test_the_device_server_answers_by_the_requests_user_agent_and_is_stopped_with_the_run(self):
        """P8-10e: `fixture: {server: device}` is `tests/device_fixture.py`, whose `/echo.json` returns the request's own headers and whose
        `/responsive` is painted by the SERVER's reading of the user agent: a spec of static responses cannot say either."""
        tool = os.path.join(self.tmp, "device_tool.py")
        with open(tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys, urllib.request\nbase = sys.argv[1]\nout = []\n"
                     "for ua in ('Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/1', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)'):\n"
                     "    req = urllib.request.Request(base + '/echo.json', headers={'User-Agent': ua})\n"
                     "    out.append(json.loads(urllib.request.urlopen(req, timeout=10).read())['ua'])\n"
                     "page = urllib.request.urlopen(base + '/plain', timeout=10)\nout.append([page.status, page.read(15).decode()])\n"
                     "print(json.dumps(out))\n")
        os.chmod(tool, os.stat(tool).st_mode | stat.S_IXUSR)
        c = case(argv=["$FIXTURE_URL"], parse={"stdout": "json"}, fixture={"server": "device"})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        ua1, ua2, plain = r["observed"]["stdout"]
        self.assertIn("HeadlessChrome", ua1)
        self.assertIn("iPhone", ua2)
        self.assertEqual(plain[0], 200)

    def test_CONTROL_a_bad_route_is_refused_at_load(self):
        good = {"body": "x"}
        for bad in ({"/x": {"status": 99}}, {"/x": {"status": True}}, {"/x": {"colour": "red"}}, {"x": good}, {"/x?q=1": good},
                    {"/x": {"body": "a", "fill": {"char": "a", "length": 3}}}, {"/x": {"fill": {"char": "ab", "length": 3}}},
                    {"/x": {"fill": {"char": "a", "length": 0}}}, {"/x": {"fill": {"char": "a", "length": schema.MAX_FILL + 1}}},
                    {"/x": {"fill": {"char": "\n", "length": 3}}}, {"/x": {"headers": [["A", "b\r\nX: y"]]}},
                    {"/x": {"headers": [["A"]]}}, {"/x": {"content_type": "a\nb"}}, {"/x": {"body": "x", "headers": "no"}}):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(argv=["x"], fixture={"routes": bad})
        with self.assertRaises(schema.CaseRefused):
            case(argv=["x"], fixture={})
        with self.assertRaises(schema.CaseRefused):
            case(argv=["x"], fixture={"routes": {"/x": good}, "extra": 1})
        case(argv=["x"], fixture={"routes": {"/x": good}})      # the same shape, valid, is accepted

    def test_a_first_browser_response_goes_to_the_first_request_with_a_user_agent_only(self):
        """P8-10e: `first_browser` makes a page disagree with itself between two runs of one command. A request with no User-Agent (iris's
        own preflight probe) gets the route's own response and does not use up the first; the first request with one gets `first_browser`;
        every later request gets the route's own."""
        tool = os.path.join(self.tmp, "ua_tool.py")
        with open(tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys, urllib.request\nout = []\n"
                     "for a in sys.argv[1:]:\n    kind, u = a.split('=', 1)\n"
                     "    req = urllib.request.Request(u, headers={'User-Agent': 'Chrome/1' if kind == 'ua' else ''})\n"
                     "    out.append(urllib.request.urlopen(req, timeout=10).read().decode())\n"
                     "print(json.dumps(out))\n")
        os.chmod(tool, os.stat(tool).st_mode | stat.S_IXUSR)
        routes = {"/p": {"body": "LATER", "first_browser": {"body": "FIRST"}}}
        c = case(argv=["noua=$FIXTURE_URL/p", "noua=$FIXTURE_URL/p", "ua=$FIXTURE_URL/p", "ua=$FIXTURE_URL/p", "noua=$FIXTURE_URL/p"],
                 parse={"stdout": "json"}, fixture={"routes": routes})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(r["observed"]["stdout"], ["LATER", "LATER", "FIRST", "LATER", "LATER"])
        # a second run of the same case starts a fresh server, which counts from zero again
        r = execute.run_case(c, tool)
        self.assertEqual(r["observed"]["stdout"], ["LATER", "LATER", "FIRST", "LATER", "LATER"])

    def test_CONTROL_a_bad_first_browser_response_is_refused_at_load(self):
        for bad in ({"first_browser": "no"}, {"first_browser": {"fill": {"char": "a", "length": 3}}}, {"first_browser": {"colour": "red"}},
                    {"first_browser": {"first_browser": {"body": "x"}}}, {"first_browser": {"status": 99}},
                    {"first_browser": {"headers": [["A"]]}}):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(argv=["x"], fixture={"routes": {"/x": dict({"body": "y"}, **bad)}})
        case(argv=["x"], fixture={"routes": {"/x": {"body": "y", "first_browser": {"status": 200, "body": "z", "content_type": "text/plain"}}}})


class TestTheLedgerOfATakeIsTheRehearsals(unittest.TestCase):
    """P8-45 stage 3: the `test_timeline_take` x4 drops name cases and cargo tests. The cases must be on disk, the cargo tests must be in the file the drop names, and the three goldens of the
    one screenplay (`st29_p845_ledger.py`: a take with a camera, `--no-direction`, `--rehearse`) must say the same ledger, which is what `test_the_ledger_is_the_rehearsals_with_a_camera_and_without` asserts
    in one process and a case, being one invocation, cannot."""

    TESTS = ("timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_a_chunked_take_hashes_what_the_spool_appended_and_what_the_write_out_added",
             "timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_no_direction_returns_a_timeline_with_regions_and_targets_and_no_captions",
             "timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_the_ledger_is_the_rehearsals_with_a_camera_and_without",
             "timeline_take.TestV05TheReadsDoNotMoveAPageThatHasAClock.test_the_shipped_reads_leave_the_ledger_a_rehearsal_produces")
    CASES = ("st-cli-record-clock-page-ledger-with-a-camera", "st-cli-record-clock-page-ledger-no-direction", "st-cli-record-clock-page-ledger-rehearsed")

    def golden(self, cid):
        with open(os.path.join(REPO, "conformance", "goldens", "P8-45", cid + ".json"), encoding="utf-8") as fh:
            return json.load(fh)["observed"]

    def test_each_drop_names_cases_that_are_on_disk_and_cargo_tests_that_are_in_the_file(self):
        import glob
        sys.path.insert(0, os.path.join(REPO, "conformance", "tools"))
        try:
            import st6_verb_pending as vp
        finally:
            sys.path.pop(0)
        for tid in self.TESTS:
            full = [k for k in vp.DROPS if k.endswith(tid)]
            self.assertEqual(len(full), 1, tid)
            why = vp.DROPS[full[0]][1]
            cases = re.findall(r"`(st-[a-z0-9-]+)`", why)
            self.assertTrue(cases, "%s names no case" % tid)
            for cid in cases:
                self.assertTrue(glob.glob(os.path.join(REPO, "conformance", "cases", "*", cid + ".json")), "%s names a case that is not on disk: %s" % (tid, cid))
            files = re.findall(r"`(rust/[A-Za-z0-9_/.-]+\.rs)`", why) or re.findall(r"(rust/[A-Za-z0-9_/.-]+\.rs)", why)
            self.assertTrue(files, "%s names no cargo test file" % tid)
            with open(os.path.join(REPO, files[0]), encoding="utf-8") as fh:
                source = fh.read()
            names = [n for n in re.findall(r"`([a-z][a-z0-9_]{25,})`", why)]
            self.assertTrue(names, "%s names no cargo test" % tid)
            for name in names:
                self.assertIn("fn %s()" % name, source, "%s names a cargo test that is not in %s: %s" % (tid, files[0], name))

    def test_the_three_goldens_hold_one_ledger_and_the_take_carries_the_reads(self):
        got = {}
        for cid in self.CASES:
            out = self.golden(cid)["stdout"]
            got[cid] = [(r["n"], r["kind"], r["state"]) for r in out["steps"]]
        self.assertEqual(got[self.CASES[0]], [(1, "act", "acted"), (2, "act", "acted"), (3, "check", "assert-ok")], "a take that spent the page's time would read fail:locator")
        self.assertEqual(got[self.CASES[0]], got[self.CASES[1]])
        self.assertEqual(got[self.CASES[0]], got[self.CASES[2]])
        directed = self.golden(self.CASES[0])["stdout"]["timeline"]["steps"][0]
        self.assertIsNotNone(directed["target"]["rect"])
        self.assertTrue(all(r["rect"] is not None for r in directed["regions"]) and len(directed["regions"]) == 2)
        self.assertIsNone(self.golden(self.CASES[2])["stdout"]["timeline"], "a rehearsal builds no timeline")


class TestTheNavEntryTestsAreHeldByCargoTests(unittest.TestCase):
    """P8-46: the three `TestTheNavigationEntryIsTheIdentityOfADocumentInHistory` tests of `tests.test_live_s5_review_real` read `Browser.nav_entry` through the library, which no CLI or MCP call can be
    handed. Each is a WRITTEN drop (the P8-10 ledger's `white-box` row for the first, the verb ledger's `needs-fixture` rows for the other two) that names the cargo tests in `iris-cdp`'s `real_tabs.rs`
    which hold the read on the real browser: the tests named must be IN that file, and each is shown red under a mutant of what it holds (the P8-46 stage 3 checkpoint in `docs/phase8/SESSION-MAP.md`)."""

    FILE = "rust/crates/iris-cdp/tests/real_tabs.rs"
    PREFIX = "tests.test_live_s5_review_real.TestTheNavigationEntryIsTheIdentityOfADocumentInHistory."

    def rows(self):
        out = {}
        for name, which in (("LEDGER-P8-10.json", "P8-10"), ("LEDGER-P8-12-VERBS.json", "P8-12-VERBS")):
            with open(os.path.join(REPO, "conformance", name), encoding="utf-8") as fh:
                for r in json.load(fh)["rows"]:
                    if r["id"].startswith(self.PREFIX):
                        out[r["id"]] = (which, r)
        return out

    def test_each_of_the_three_is_a_written_drop_that_names_cargo_tests_that_are_in_the_file(self):
        import glob
        got = self.rows()
        self.assertEqual(sorted(w for w, _r in got.values()), ["P8-10", "P8-12-VERBS", "P8-12-VERBS"], sorted(got))
        with open(os.path.join(REPO, self.FILE), encoding="utf-8") as fh:
            source = fh.read()
        for tid, (_which, row) in got.items():
            self.assertEqual(row["status"], "dropped", tid)
            why = row["reason"]
            self.assertIn("`%s`" % self.FILE, why, tid)
            names = re.findall(r"`(nav_entry_[a-z0-9_]+)`", why)
            self.assertTrue(names, "%s names no cargo test" % tid)
            for name in names:
                self.assertIn("fn %s()" % name, source, "%s names a cargo test that is not in %s: %s" % (tid, self.FILE, name))
            for cid in re.findall(r"`(bt-[a-z0-9-]+)`", why):
                self.assertTrue(glob.glob(os.path.join(REPO, "conformance", "cases", "*", cid + ".json")), "%s names a case that is not on disk: %s" % (tid, cid))

    def test_every_nav_entry_cargo_test_in_the_file_is_named_by_a_drop(self):
        named = {n for _w, row in self.rows().values() for n in re.findall(r"`(nav_entry_[a-z0-9_]+)`", row["reason"])}
        with open(os.path.join(REPO, self.FILE), encoding="utf-8") as fh:
            held = set(re.findall(r"fn (nav_entry_[a-z0-9_]+)\(\)", fh.read()))
        self.assertEqual(named, held, "a nav_entry test nothing names, or a name nothing holds")


class TestADeclaredLengthLongerThanTheBody(unittest.TestCase):
    """P8-12 batch 5: `declared_length` is a route that says it will send N bytes and sends fewer, then closes: the one fault a plain response cannot
    make, which Chrome reports as a cancelled download."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="conf-t-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_header_says_more_than_the_body_and_the_connection_closes(self):
        tool = os.path.join(self.tmp, "short_tool.py")
        with open(tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, socket, sys\nhost, port = sys.argv[1].split(':')\n"
                     "s = socket.create_connection((host, int(port)), timeout=10)\ns.sendall(b'GET /f HTTP/1.0\\r\\n\\r\\n')\nraw = b''\n"
                     "while True:\n    chunk = s.recv(4096)\n    if not chunk:\n        break\n    raw += chunk\n"
                     "head, _, body = raw.partition(b'\\r\\n\\r\\n')\n"
                     "length = [l.split(b': ')[1] for l in head.split(b'\\r\\n') if l.lower().startswith(b'content-length')]\n"
                     "print(json.dumps([length[0].decode(), len(body)]))\n")
        os.chmod(tool, os.stat(tool).st_mode | stat.S_IXUSR)
        routes = {"/f": {"body": "sixteen bytes!!!", "declared_length": 100000, "content_type": "application/octet-stream"}}
        c = case(argv=["127.0.0.1:$FIXTURE_PORT"], parse={"stdout": "json"}, fixture={"routes": routes})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(r["observed"]["stdout"], ["100000", 16])

    def test_CONTROL_a_route_without_it_sends_the_length_of_its_body(self):
        tool = os.path.join(self.tmp, "plain_tool.py")
        with open(tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys, urllib.request\nr = urllib.request.urlopen('http://127.0.0.1:' + sys.argv[1] + '/f', timeout=10)\n"
                     "print(json.dumps([r.headers['Content-Length'], len(r.read())]))\n")
        os.chmod(tool, os.stat(tool).st_mode | stat.S_IXUSR)
        c = case(argv=["$FIXTURE_PORT"], parse={"stdout": "json"}, fixture={"routes": {"/f": {"body": "sixteen bytes!!!"}}})
        r = execute.run_case(c, tool)
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(r["observed"]["stdout"], ["16", 16])

    def test_CONTROL_a_declared_length_that_is_not_longer_is_refused_at_load(self):
        for bad in (16, 15, 0, -1, True, 1.5, "100", None, schema.MAX_FILL + 1):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                case(argv=["x"], fixture={"routes": {"/f": {"body": "sixteen bytes!!!", "declared_length": bad}}})
        with self.assertRaises(schema.CaseRefused):     # a fill body counts by its own length
            case(argv=["x"], fixture={"routes": {"/f": {"fill": {"char": "a", "length": 50}, "declared_length": 50}}})
        with self.assertRaises(schema.CaseRefused):     # a first_browser response has no such key
            case(argv=["x"], fixture={"routes": {"/f": {"body": "y", "first_browser": {"body": "z", "declared_length": 10}}}})
        case(argv=["x"], fixture={"routes": {"/f": {"body": "sixteen bytes!!!", "declared_length": 17}}})
        case(argv=["x"], fixture={"routes": {"/f": {"fill": {"char": "a", "length": 50}, "declared_length": 51}}})


RAW_STUB = '''#!/usr/bin/env python3
import json, sys
out = sys.stdout
for line in sys.stdin:
    if not line.strip():
        continue
    try:
        msg = json.loads(line)
    except (ValueError, RecursionError):
        out.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + chr(10))
        out.flush()
        continue
    if isinstance(msg, list):
        out.write(json.dumps([{"jsonrpc": "2.0", "id": m.get("id"), "result": {}} for m in msg if isinstance(m, dict)]) + chr(10))
    elif "id" in msg:
        out.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}) + chr(10))
    out.flush()
'''


class TestTheRawReplyModes(unittest.TestCase):
    """P8-10 gave a raw MCP step `reply`: `id` (the default: wait for the answer with this request's id), `any` (take the next
    line as the answer, whatever its id: a parse error carries id null, a batch is an array) and `none` (write the line and do not
    wait: a blank line). Without them the transport cases (an unparseable line, a batch, a blank line) cannot be written."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="raw-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.stub = os.path.join(self.tmp, "stub")
        with open(self.stub, "w") as fh:
            fh.write(RAW_STUB)
        os.chmod(self.stub, 0o755)

    def run_script(self, script):
        c = schema.validate_case({"id": "r1", "face": "mcp", "owner": "P8-40", "script": script, "timeout_s": 10})
        return execute.run_case(c, self.stub)

    def test_any_takes_a_null_id_error_and_a_batch_and_keeps_the_id(self):
        r = self.run_script([{"raw": "{not json", "reply": "any"}, {"raw": '[{"jsonrpc":"2.0","id":7,"method":"ping"}]', "reply": "any"},
                             {"method": "ping"}])
        self.assertIsNone(r["failure"], r["failure"])
        m = r["observed"]["messages"]
        self.assertEqual((m[0]["id"], m[0]["error"]["code"]), (None, -32700))
        self.assertEqual(m[1]["batch"], [{"jsonrpc": "2.0", "id": 7, "result": {}}])
        self.assertEqual(m[2]["result"], {"ok": True})
        self.assertNotIn("id", m[2], "the id of an ordinary reply is still left out")

    def test_without_any_the_same_line_times_out_and_none_never_waits(self):
        r = self.run_script([{"raw": "{not json", "timeout_s": 1}])
        self.assertEqual(r["failure"]["code"], "timeout")
        r = self.run_script([{"raw": "", "reply": "none"}, {"method": "ping"}])
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(len(r["observed"]["messages"]), 1)

    def test_a_line_nested_past_the_decoder_is_sent_not_a_harness_error(self):
        deep = '{"jsonrpc":"2.0","id":9,"method":"ping","params":' + "[" * 5000 + "]" * 5000 + "}"
        r = self.run_script([{"raw": deep, "reply": "any"}, {"method": "ping"}])
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(r["observed"]["messages"][0]["error"]["code"], -32700)
        self.assertEqual(r["observed"]["messages"][0]["method"], "raw")

    def test_a_bad_reply_mode_is_refused(self):
        with self.assertRaises(schema.CaseRefused):
            schema.validate_case({"id": "r1", "face": "mcp", "owner": "P8-40", "script": [{"raw": "x", "reply": "sometimes"}]})

    def test_stamped_counts_a_call_the_server_will_answer_and_is_refused_without_reply_none(self):
        """P8-40 (the pipelined seams: a `ping` behind a long call): a raw `tools/call` with `reply: none` is written and not awaited, and `stamped: true` says the server
        will answer it, so the run counts it as one answered invocation for the stamp check; without `reply: none` the key is a refusal."""
        call = '{"jsonrpc":"2.0","id":$RPC_ID,"method":"tools/call","params":{"name":"x","arguments":{}}}'
        c = schema.validate_case({"id": "r1", "face": "mcp", "owner": "P8-40", "script": [{"raw": call, "reply": "none", "stamped": True}, {"method": "ping"}], "timeout_s": 10})
        self.assertEqual(execute.run_case(c, self.stub)["calls"], 1)
        c = schema.validate_case({"id": "r1", "face": "mcp", "owner": "P8-40", "script": [{"raw": call, "reply": "none"}, {"method": "ping"}], "timeout_s": 10})
        self.assertEqual(execute.run_case(c, self.stub)["calls"], 0, "an unstamped line stays uncounted (a call the server drops unanswered)")
        for bad in ({"raw": call, "stamped": True}, {"raw": call, "reply": "any", "stamped": True}, {"raw": call, "reply": "none", "stamped": 1}):
            with self.assertRaises(schema.CaseRefused):
                schema.validate_case({"id": "r1", "face": "mcp", "owner": "P8-40", "script": [bad]})


# =============================================================================================================
# P8-10c: the quarantine (SPEC standing rule 6): a flaky row is listed BY NAME, with evidence, and counted apart
# =============================================================================================================
def qentry(ident, **over):
    doc = {"id": ident, "fields": ["stdout.state", "stdout.note"], "row": "P8-10",
           "evidence": "replayed 1 of 3 under 24 CPU burners on 16 CPUs: read unverified:unsettled once",
           "reason": "a settle sampler starved by the box answers not-pass for a page that holds still when quiet"}
    doc.update(over)
    return doc


class TestTheQuarantineFile(unittest.TestCase):
    """An entry is refused at load unless it names a case that exists, a field, evidence and a reason; a refusal is the loader's,
    so a quarantine can never be a list of bare ids."""

    IDS = {"qa", "qb"}

    def refused(self, entries, code):
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.check_quarantine(entries, self.IDS)
        self.assertEqual(cm.exception.code, code, cm.exception.detail)

    def test_a_good_list_loads_by_id(self):
        out = schema.check_quarantine([qentry("qa"), qentry("qb", fields=["opened_pages[*].title"])], self.IDS)
        self.assertEqual(sorted(out), ["qa", "qb"])
        self.assertEqual(schema.check_quarantine([], self.IDS), {}, "an empty quarantine is the normal state")

    def test_CONTROL_an_entry_with_no_reason_or_no_evidence_is_refused(self):
        for key in ("reason", "evidence", "row"):
            for blank in (None, "", "   ", 7):
                with self.subTest(key=key, blank=blank):
                    self.refused([qentry("qa", **{key: blank})], "bad-quarantine-entry")
        d = qentry("qa")
        del d["evidence"]
        self.refused([d], "bad-quarantine-entry")
        for bad in (None, [], "state", [""], ["  "], [7], ["**"], ["*"], ["[*]"]):
            with self.subTest(fields=bad):
                self.refused([qentry("qa", fields=bad)], "bad-quarantine-entry")
        d = qentry("qa")
        del d["fields"]
        self.refused([d], "bad-quarantine-entry")
        self.refused([qentry("qa", evidence="flaky")], "bad-quarantine-entry")
        self.refused([qentry("qa", reason="timing")], "bad-quarantine-entry")

    def test_CONTROL_a_pattern_that_covers_a_whole_answer_is_refused_and_a_field_is_not(self):
        """Review P8-10 round 1, LOW-7: `messages**` or `stdout.**` forgave EVERY difference in its case, verdicts included. The loader
        now refuses a trailing wildcard, a whole element, and a bare container name; a path to a field loads (the control)."""
        for blanket in ("messages**", "stdout**", "stdout.**", "stdout.*", "messages[*]", "messages[8]", "messages[*].payload**",
                        "messages[8].payload", "messages[*].payload.*", "stdout", "stderr", "messages", "files", "stdout.json",
                        "files.registry.json", "messages[3].result",
                        # P8-14: the exit code loads only spelled exactly; every wildcard that reaches it is still a blanket
                        "exit*", "exit**", "exit.*", "e*t", "ex*", "*t", "stdout.exit", "messages[*].exit"):
            with self.subTest(field=blanket):
                self.refused([qentry("qa", fields=[blanket])], "bad-quarantine-entry")
        for good in ("exit", "messages[8].payload.state", "messages[*].payload**.elapsed", "stdout.note", "files.tree:root",
                     "messages[11].payload.film.film_gaps**", "stdout.routes[*].png_bytes", "stdout.sessions**",
                     "files.film.colours.magenta.met", "opened_pages[*].title"):
            with self.subTest(field=good):
                self.assertEqual(sorted(schema.check_quarantine([qentry("qa", fields=[good])], self.IDS)), ["qa"])
        self.refused([qentry("qa", fields=["stdout.note", "messages**"])], "bad-quarantine-entry")

    def test_CONTROL_a_wildcard_in_the_middle_of_the_path_does_not_beat_the_whole_answer_guard(self):
        """Review P8-10 round 2, LOW-2: `messages[*].*.*` reduced to `messages[*].*`, passed the last-segment test and covered every
        message's state and verdict. The loader now EVALUATES a field against where a state, a verdict, an arm, an exit code and a whole
        element live, so no spelling gets past it."""
        for blanket in ("messages[*].*.*", "stdout.*.*", "messages[*].payload.*.*", "messages[*].**", "messages[*].payload**.state",
                        "messages[*].payload.state", "messages[3].*.state", "messages[*].result.*", "messages[*].*.verdict",
                        "messages[*].payload.*.arm", "stdout.*.state", "stdout.**.verdict", "messages[*].payload.**.arm",
                        "messages[2].*.*", "*.state", "**.state", "**.arm",
                        "stdout.**", "**", "*"):
            with self.subTest(field=blanket):
                self.refused([qentry("qa", fields=[blanket])], "bad-quarantine-entry")
        # the same shapes that name ONE field by its own name are still entries
        for good in ("messages[8].payload.state", "messages[2].payload.viewport.settle", "messages[*].payload.ready.polls",
                     "messages[*].payload.film.film_gaps**", "messages[*].payload.opened_pages[*].title", "stdout.ready.polls",
                     "messages[*].payload.*.polls", "stdout.sessions[*].age"):
            with self.subTest(field=good):
                self.assertEqual(sorted(schema.check_quarantine([qentry("qa", fields=[good])], self.IDS)), ["qa"])

    def test_CONTROL_only_a_listed_kind_of_run_failure_can_be_covered(self):
        self.assertEqual(sorted(schema.check_quarantine([qentry("qa", codes=["film-colour-missing"])], self.IDS)), ["qa"])
        for code in ("forbid-hit", "file-forbidden", "film-colour-shown", "process-killed", "stamp-python", "timeout", 7):
            with self.subTest(code=code):
                self.refused([qentry("qa", codes=[code])], "bad-quarantine-entry")
        self.refused([qentry("qa", codes="film-colour-missing")], "bad-quarantine-entry")
        self.refused([qentry("qa", codes=["film-colour-missing", "film-colour-missing"])], "bad-quarantine-entry")

    def test_CONTROL_an_entry_naming_a_case_that_does_not_exist_is_refused(self):
        self.refused([qentry("no-such-case")], "quarantine-unknown-case")
        self.refused([qentry("qa"), qentry("qc")], "quarantine-unknown-case")

    def test_CONTROL_a_malformed_list_is_refused(self):
        self.refused([qentry("qa"), qentry("qa")], "bad-quarantine-entry")                 # twice
        self.refused([qentry("qa", extra="x")], "bad-quarantine-entry")                     # a key nobody reads
        self.refused([qentry("qa", row="soon")], "bad-quarantine-entry")
        self.refused([qentry("Not An Id")], "bad-quarantine-entry")
        self.refused(["qa"], "bad-quarantine-entry")                                        # a bare id

    def test_CONTROL_the_file_is_one_fenced_json_block_in_the_right_shape(self):
        def parse(text):
            return schema.parse_quarantine(text, self.IDS, "t.md")

        good = "x\n```json quarantine\n" + json.dumps({"format": 1, "entries": [qentry("qa")]}) + "\n```\n"
        self.assertEqual(sorted(parse(good)), ["qa"])
        for bad in ("no block", good + good, "```json quarantine\n{not json\n```", "```json quarantine\n[]\n```",
                    "```json quarantine\n" + json.dumps({"format": 2, "entries": []}) + "\n```",
                    "```json quarantine\n" + json.dumps({"format": 1, "entries": {}}) + "\n```"):
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(schema.CaseRefused) as cm:
                    parse(bad)
                self.assertEqual(cm.exception.code, "bad-quarantine-entry")

    def test_the_committed_file_loads_against_the_committed_cases(self):
        cases = schema.load_cases()
        q = schema.load_quarantine(cases)
        for ident, e in q.items():
            self.assertIn(ident, {c["id"] for c in cases})
            self.assertTrue(e["reason"].strip() and e["evidence"].strip(), ident)


class TestTheQuarantineIsCountedApart(Base):
    """`qa` replays equal and `qb` differs (a state: an Exact field), against the same goldens, in one run."""

    def run_pair(self, quarantine, replay=None, native=None, **entry):
        cases = [case(id="qa"), case(id="qb")]
        stub = Stub(self.tmp, stdout=answer(), stamp="python")
        rs("record", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        stub.set(**(replay or {"stdouts": [answer(), answer(state="degraded")], "stamp": "rust"}))
        return rs("replay", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
                  native=native, quarantine={i: qentry(i, **entry) for i in quarantine})

    def test_CONTROL_an_unlisted_case_cannot_be_skipped(self):
        s = self.run_pair([])
        self.assertFalse(s["ok"], suite.render(s))
        self.assertEqual(s["counts"], {"equal": 1, "different": 1})
        self.assertEqual(s["quarantined"]["count"], 0)

    def test_a_listed_case_that_differs_does_not_fail_the_run_and_is_printed(self):
        s = self.run_pair(["qb"])
        self.assertTrue(s["ok"], suite.render(s))
        self.assertEqual(s["counts"], {"equal": 1}, "the quarantined one is in no total")
        self.assertEqual(s["quarantined"]["counts"], {"different": 1})
        text = suite.render(s)
        self.assertIn("QUAR-DIFFERENT qb", text)
        self.assertIn("differs at", text.split("QUAR-DIFFERENT")[1], "its difference is printed, not summarised away")
        self.assertIn("quarantined: 1 case(s) NOT counted above: 1 different", text)
        self.assertIn("equal=1 different=0 failed=0 quarantined=1", text)
        self.assertEqual(s["stamps"]["rust"], 1, "a quarantined case's stamp is not in the stamp totals")
        self.assertEqual(s["by_owner"], {"P8-22": {"equal": 1}})

    def test_CONTROL_a_quarantined_case_is_never_reported_as_equal_in_the_totals(self):
        # qb is the one that is counted: equal in the first run (so equal=1, not 2) and different in the second (equal=0, not 1)
        for qb_reads, want_equal in ((answer(), 1), (answer(state="degraded"), 0)):
            with self.subTest(qb=want_equal):
                s = self.run_pair(["qa"], replay={"stdouts": [answer(), qb_reads], "stamp": "rust"})
                self.assertEqual(s["counts"].get("equal", 0), want_equal)
                self.assertEqual(s["quarantined"]["counts"], {"equal": 1})
                self.assertIn("QUAR-EQUAL qa", suite.render(s))
                self.assertNotIn("\nok   qa", suite.render(s))
                self.assertEqual(s["stamps"]["rust"], 1)

    def test_CONTROL_every_case_quarantined_is_a_failure_because_nothing_was_counted(self):
        s = self.run_pair(["qa", "qb"])
        self.assertFalse(s["ok"])
        self.assertEqual(self.codes(s), ["only-quarantined"])
        self.assertEqual(s["counts"], {})

    def test_CONTROL_a_quarantined_case_that_FAILS_still_fails_the_run(self):
        # a quarantine covers a flaky answer; a run failure (here: the case printed nothing) is not an answer
        s = self.run_pair(["qb"], replay={"stdouts": [answer(), ""], "stamp": "rust"})
        self.assertFalse(s["ok"], suite.render(s))
        self.assertEqual(s["quarantined"]["counts"], {"failed": 1})
        self.assertIn("QUAR-FAILED qb", suite.render(s))

    def test_CONTROL_a_difference_outside_the_named_fields_is_not_the_flake_and_fails_the_run(self):
        # qb moves in `n` (a count), which the entry does not name; `stdout.state` and `stdout.note` are what it says flakes
        s = self.run_pair(["qb"], replay={"stdouts": [answer(), answer(n=4)], "stamp": "rust"})
        self.assertFalse(s["ok"], suite.render(s))
        self.assertEqual(s["quarantined"]["escaped"], ["qb"])
        self.assertIn("NOT COVERED BY THE QUARANTINE", suite.render(s))
        self.assertIn("differs at stdout.n, outside the quarantined fields", suite.render(s))
        # the same difference with the field named is covered, and the run is ok (the control for the control)
        s = self.run_pair(["qb"], replay={"stdouts": [answer(), answer(n=4)], "stamp": "rust"}, fields=["stdout.n"])
        self.assertTrue(s["ok"], suite.render(s))
        # one covered field and one not: not covered
        s = self.run_pair(["qb"], replay={"stdouts": [answer(), answer(n=4, state="degraded")], "stamp": "rust"})
        self.assertFalse(s["ok"], suite.render(s))

    def test_CONTROL_a_run_failure_is_covered_only_by_a_code_the_entry_lists(self):
        rep = {"status": "failed", "diffs": [{"path": "files.film.colours.magenta.met"}],
               "reasons": [{"code": "film-colour-missing", "detail": "x"}]}
        entry = qentry("qa", fields=["files.film.colours.magenta.met"], codes=["film-colour-missing"])
        self.assertEqual(suite.quarantine_escapes(rep, entry), [])
        self.assertEqual(len(suite.quarantine_escapes(rep, qentry("qa", fields=["files.film.colours.magenta.met"]))), 1, "no codes")
        leak = dict(rep, reasons=[{"code": "forbid-hit", "detail": "the secret"}])
        self.assertEqual(len(suite.quarantine_escapes(leak, entry)), 1, "a leak is not a flake")
        both = dict(rep, reasons=rep["reasons"] + [{"code": "forbid-hit", "detail": "the secret"}])
        self.assertEqual(len(suite.quarantine_escapes(both, entry)), 1, "a covered code beside an uncovered one")
        elsewhere = dict(rep, diffs=[{"path": "files.film.colours.cyan.met"}])
        self.assertEqual(len(suite.quarantine_escapes(elsewhere, entry)), 1, "another field")

    def test_a_stamp_miss_on_a_quarantined_case_is_still_a_failure(self):
        s = self.run_pair(["qb"], replay={"stdout": answer(), "stamp": "python"}, native=suite.native_predicate("all"))
        self.assertFalse(s["ok"], suite.render(s))
        self.assertEqual(s["quarantined"]["counts"], {"failed": 1})

    def test_CONTROL_an_entry_naming_no_case_is_refused_by_the_run_too(self):
        cases = [case(id="qa")]
        with self.assertRaises(schema.CaseRefused) as cm:
            rs("replay", cases, cases, binary="/nonexistent", workers=1, golden_root=self.goldens, check_census=False, env_info={},
               quarantine={"ghost": qentry("ghost")})
        self.assertEqual(cm.exception.code, "quarantine-unknown-case")

    def test_a_recording_is_never_quarantined(self):
        cases = [case(id="qa")]
        stub = Stub(self.tmp, stdout=answer(), stamp="python")
        s = rs("record", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
               quarantine={"qa": qentry("qa")})
        self.assertTrue(s["ok"], suite.render(s))
        self.assertEqual(s["counts"], {"recorded": 1})
        self.assertEqual(s["quarantined"]["count"], 0)


# =============================================================================================================
# P8-11: the stand-in browser that injects faults (`conformance/standin/`), and a negative control for each guard it carries
# =============================================================================================================
from conformance.standin import chrome_standin as standin  # noqa: E402

STANDIN_EXE = standin.__file__


def _entry(method, params=None, result=None, sid=None, before=(), after=()):
    send = {"method": method, "params": params or {}}
    if sid:
        send["sessionId"] = sid
    return {"send": send, "events_before": list(before), "reply": {"result": result if result is not None else {}},
            "events_after": list(after)}


def _write_transcript(directory, name, entries, **header):
    h = {"standin_transcript": 1, "boot_events": [], "entries": len(entries), "fixture_port": None, "fault_at_record": None}
    h.update(header)
    with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
        for row in [h] + entries:
            fh.write(json.dumps(row) + "\n")


class StandInProc:
    """The stand-in launched the way `iris/browser.py` launches chrome: fd 3 carries commands in, fd 4 replies out, NUL-framed.
    The caller holds the other two ends."""
    counter = itertools.count()

    def __init__(self, tmp, spec, transcripts, extra_env=None):
        self.tmp = tmp
        c_r, self.c_w = os.pipe()
        self.r_r, r_w = os.pipe()
        self.log = os.path.join(tmp, "standin-%d.log" % next(StandInProc.counter))     # one log per stand-in, never shared
        env = {"PATH": os.environ.get("PATH", ""), "IRIS_STANDIN_TRANSCRIPTS": transcripts,
               "IRIS_STANDIN_SPEC": json.dumps(dict(spec, log=self.log))}
        env.update(extra_env or {})

        def child():
            os.dup2(c_r, 3)
            os.dup2(r_w, 4)
            os.set_inheritable(3, True)
            os.set_inheritable(4, True)

        self.proc = subprocess.Popen([sys.executable, STANDIN_EXE, "--headless", "--remote-debugging-pipe", "about:blank"], env=env,
                                     preexec_fn=child, close_fds=False, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        os.close(c_r)
        os.close(r_w)
        self.buf = b""
        self.n = 0
        self.addr = None

    def send(self, method, params=None, sid=None):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        os.write(self.c_w, json.dumps(msg).encode() + b"\0")
        return self.n

    def read(self, wait=2.0, want=None):
        """Messages that arrive within `wait` seconds (stops at `want` of them, or at EOF). The seconds count from the stand-in being up: a
        busy machine that takes a second to start an interpreter is not a stand-in that stayed silent."""
        import select
        self.wait_started()
        out, end = [], time.monotonic() + wait
        while time.monotonic() < end and (want is None or len(out) < want):
            while b"\0" in self.buf:
                raw, self.buf = self.buf.split(b"\0", 1)
                out.append(json.loads(raw))
            if want is not None and len(out) >= want:
                break
            ready, _, _ = select.select([self.r_r], [], [], 0.1)
            if ready:
                chunk = os.read(self.r_r, 65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
        while b"\0" in self.buf and (want is None or len(out) < want):
            raw, self.buf = self.buf.split(b"\0", 1)
            out.append(json.loads(raw))
        return out

    def wait_started(self, timeout=30.0):
        """Until the stand-in's log says it has started, or it has ended, or `timeout` seconds."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if os.path.exists(self.log):
                with open(self.log) as fh:
                    if '"start"' in fh.read():
                        return
            if self.proc.poll() is not None:
                return
            time.sleep(0.005)

    def close_commands(self):
        os.close(self.c_w)
        self.c_w = None

    def finish(self, timeout=5.0):
        """Close fd 3 (iris went away) and return the exit status, or None when the stand-in did not end."""
        if self.c_w is not None:
            self.close_commands()
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None

    def cleanup(self):
        if self.c_w is not None:
            os.close(self.c_w)
            self.c_w = None
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        os.close(self.r_r)
        if self.proc.stderr:
            self.proc.stderr.close()


class StandInBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="standin-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tdir = os.path.join(self.tmp, "t")
        os.mkdir(self.tdir)
        self.procs = []
        self.addCleanup(self.reap)

    def reap(self):
        for p in self.procs:
            p.cleanup()

    def start(self, entries, fault=None, params=None, name="t.jsonl", **header):
        _write_transcript(self.tdir, name, entries, **header)
        p = StandInProc(self.tmp, {"fault": fault, "transcript": name, "params": params or {}, "launch": "pipe", "port": None},
                        self.tdir)
        self.procs.append(p)
        return p

    PAGE = [_entry("Target.getTargets", result={"targetInfos": []}),
            _entry("Page.navigate", {"url": "http://127.0.0.1:1/"}, {"frameId": "F"}, sid="S",
                   after=[{"method": "Page.frameNavigated", "params": {}, "sessionId": "S"},
                          {"method": "Page.screencastFrame", "params": {"data": "AA", "sessionId": 1}, "sessionId": "S"}]),
            _entry("Runtime.evaluate", {"expression": "1"}, {"result": {"value": 1}}, sid="S"),
            _entry("Runtime.evaluate", {"expression": "2"}, {"result": {"value": 2}}, sid="S"),
            _entry("Page.captureScreenshot", {"format": "png"}, {"data": "PNG"}, sid="S")]


class TestTheStandInIsABrowserToIris(StandInBase):
    """Acceptance 1: it answers `--version`, speaks NUL-terminated CDP on fds 3 and 4, and ends when the pipe closes."""

    def test_version_is_the_fixed_line_and_exit_zero(self):
        r = subprocess.run([sys.executable, STANDIN_EXE, "--version"], capture_output=True, text=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, standin.VERSION_LINE + "\n", ""))
        self.assertIn("stand-in", standin.VERSION_LINE, "the line says what it is: no doctor can read it as a Chrome build")

    def test_it_replays_the_recorded_answer_to_the_same_question_and_echoes_the_callers_id(self):
        p = self.start(self.PAGE)
        p.send("Target.getTargets")
        p.send("Runtime.evaluate", {"expression": "2"}, sid="S")
        got = p.read(want=2)
        self.assertEqual(got[0], {"id": 1, "result": {"targetInfos": []}})
        self.assertEqual(got[1], {"id": 2, "result": {"result": {"value": 2}}, "sessionId": "S"}, "matched on the expression, not on order")

    def test_the_events_ride_after_the_reply_in_the_recorded_order(self):
        p = self.start(self.PAGE)
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
        got = p.read(want=3)
        self.assertEqual([m.get("method", "reply") for m in got], ["reply", "Page.frameNavigated", "Page.screencastFrame"])

    def test_CONTROL_it_ends_when_fd3_closes_and_leaves_nothing_behind(self):
        p = self.start(self.PAGE)
        p.send("Target.getTargets")
        p.read(want=1)
        self.assertEqual(p.finish(), 0, "a stand-in that outlives the pipe is a process left behind (T-25)")
        self.assertIsNotNone(p.proc.returncode)
        # the control for the control: while the pipe stays open it keeps running
        q = self.start(self.PAGE, name="u.jsonl")
        self.assertIsNone(q.proc.poll())
        self.assertIsNotNone(q.finish())

    def test_it_never_invents_a_success_for_a_question_it_was_not_taught(self):
        p = self.start(self.PAGE)
        p.send("DOM.getDocument", {"depth": -1})
        got = p.read(want=1)[0]
        self.assertEqual(got["id"], 1)
        self.assertEqual(got["error"]["code"], -32601)
        self.assertIn("no recorded answer for DOM.getDocument", got["error"]["message"])
        p.finish()
        log = execute.standin_log(p.log)
        self.assertEqual(log["unscripted"], 1, "the harness reads this count and fails the case: standin-unscripted")

    def test_CONTROL_an_unscripted_question_is_counted_when_iris_closes_the_pipe_and_SIGTERMs_at_once(self):
        """iris's `Browser._close_process` closes fd 3 and 4 and calls `terminate()` with nothing between: the count must already be
        on disk, or be put there by the signal handler, however the race falls (ten fresh stand-ins)."""
        for n in range(10):
            with self.subTest(run=n):
                p = self.start(self.PAGE, name="sig%d.jsonl" % n)
                p.wait_started()
                p.send("DOM.getDocument", {"depth": -1})
                p.close_commands()
                p.proc.terminate()
                p.proc.wait(10)
                self.assertEqual(execute.standin_log(p.log)["unscripted"], 1)
        # the control for the control: a question it was taught, killed the same way, counts nothing
        q = self.start(self.PAGE, name="sigok.jsonl")
        q.wait_started()
        q.send("Target.getTargets")
        q.close_commands()
        q.proc.terminate()
        q.proc.wait(10)
        self.assertEqual(execute.standin_log(q.log)["unscripted"], 0)

    def test_CONTROL_an_unscripted_question_survives_a_SIGKILL_that_gives_no_chance_to_say_anything(self):
        """A kill that cannot be handled (iris escalates to it when terminate is slow) leaves no `end` line and no drain: only the
        line written when the question was answered can carry the count."""
        p = self.start(self.PAGE)
        p.send("DOM.getDocument", {"depth": -1})
        self.assertEqual(p.read(want=1)[0]["error"]["code"], -32601, "answered, so the line is already on disk")
        p.proc.kill()
        p.proc.wait(10)
        with open(p.log) as fh:
            self.assertNotIn('"end"', fh.read(), "the control: no end line was ever written")
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 1)

    def test_each_unscripted_question_is_its_own_durable_line_written_when_it_happens(self):
        p = self.start(self.PAGE)
        p.send("DOM.getDocument", {"depth": -1})
        p.send("DOM.getDocument", {"depth": 3})
        p.read(want=2)
        with open(p.log) as fh:
            lines = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertEqual([r["event"] for r in lines], ["start", "unscripted", "unscripted"], "on disk while the stand-in is still running")
        self.assertIsNone(p.proc.poll())
        self.assertEqual({r["method"] for r in lines[1:]}, {"DOM.getDocument"})
        self.assertNotIn("depth", json.dumps(lines[1:]), "the parameters are never written, only a short hash of them")
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 2)

    def test_the_log_survives_a_line_a_kill_cut_short(self):
        p = self.start(self.PAGE)
        p.send("DOM.getDocument")
        p.read(want=1)
        with open(p.log, "a") as fh:
            fh.write('{"event": "unscripted", "pid"')
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 1, "one torn line does not make the log read as empty")

    def test_CONTROL_a_known_method_with_other_parameters_is_unscripted_not_the_next_recorded_answer(self):
        p = self.start(self.PAGE)
        p.send("Runtime.evaluate", {"expression": "1"}, sid="S")         # taught
        p.send("Runtime.evaluate", {"expression": "3"}, sid="S")         # same method, a parameter nobody recorded
        got = p.read(want=2)
        self.assertEqual(got[0]["result"]["result"]["value"], 1)
        self.assertEqual(got[1]["error"]["code"], -32601, "answered with the recorded answer of another expression, the first draft's way")
        self.assertIn("with these parameters", got[1]["error"]["message"])
        p.finish()
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 1)

    def nonce_transcript(self, **rows):
        why = standin.VARIABLE_PATTERNS["handler-nonce"][2]
        entries = [_entry("Runtime.evaluate", {"expression": "arm iris-handler-aaaaaaaaaaaa"}, {"result": {"value": "armed"}}, sid="S"),
                   _entry("Debugger.evaluateOnCallFrame", {"expression": "arm iris-handler-aaaaaaaaaaaa"}, {"result": {"value": "other"}}, sid="S"),
                   _entry("Page.navigate", {"url": "http://127.0.0.1:1/a"}, {"frameId": "F"}, sid="S")]
        header = {"variable": [{"method": "Runtime.evaluate", "field": "expression", "pattern": "handler-nonce", "reason": why}]}
        header.update(rows)
        _write_transcript(self.tdir, "nonce.jsonl", entries, **header)
        p = StandInProc(self.tmp, {"fault": None, "transcript": "nonce.jsonl", "params": {}, "launch": "pipe", "port": None}, self.tdir)
        self.procs.append(p)
        return p

    def test_a_declared_variable_field_matches_whatever_the_nonce_is_and_nothing_else_of_it(self):
        p = self.nonce_transcript()
        p.send("Runtime.evaluate", {"expression": "arm iris-handler-0123456789ab"}, sid="S")       # the declared pattern, another value
        p.send("Runtime.evaluate", {"expression": "arm iris-handler-0123456789ab and more"}, sid="S")   # the rest of the field is exact
        p.send("Runtime.evaluate", {"expression": "arm iris-handler-xyz"}, sid="S")                   # not the pattern's shape
        got = p.read(want=3)
        self.assertEqual(got[0]["result"]["result"]["value"], "armed")
        self.assertIn("error", got[1])
        self.assertIn("error", got[2])
        p.finish()
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 2)

    def test_CONTROL_a_different_method_parameter_not_declared_variable_fails(self):
        p = self.nonce_transcript()
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/b"}, sid="S")       # a parameter no row declares: exact
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/a"}, sid="S")       # the recorded one
        got = p.read(want=2)
        self.assertIn("error", got[0])
        self.assertEqual(got[1]["result"], {"frameId": "F"})
        p.finish()
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 1)
        # a row for Runtime.evaluate.expression relaxes nothing for another method's field, even one of the same name
        q = self.nonce_transcript()
        q.send("Runtime.callFunctionOn", {"functionDeclaration": "iris-handler-0123456789ab"}, sid="S")
        q.send("Debugger.evaluateOnCallFrame", {"expression": "arm iris-handler-0123456789ab"}, sid="S")
        q.send("Debugger.evaluateOnCallFrame", {"expression": "arm iris-handler-aaaaaaaaaaaa"}, sid="S")      # the recorded one
        got = q.read(want=3)
        self.assertIn("error", got[0])
        self.assertIn("error", got[1], "the Runtime.evaluate row does not make Debugger.evaluateOnCallFrame's expression variable")
        self.assertEqual(got[2]["result"]["result"]["value"], "other")

    def test_a_variable_declaration_is_a_closed_named_pattern_with_a_reason(self):
        why = standin.VARIABLE_PATTERNS["handler-nonce"][2]
        good = {"method": "Runtime.evaluate", "field": "expression", "pattern": "handler-nonce", "reason": why}
        self.assertEqual(standin.check_variable([good]), [good])
        for label, bad in (("a free regex", dict(good, pattern=".*")), ("no reason", dict(good, reason="")), ("a short reason", dict(good, reason="varies")),
                           ("a field that is not a script", dict(good, field="url")), ("an extra key", dict(good, extra=1))):
            with self.subTest(bad=label):
                with self.assertRaises(standin.StandinRefused) as cm:
                    standin.check_variable([bad])
                self.assertEqual(cm.exception.code, "bad-variable")
        _write_transcript(self.tdir, "bad.jsonl", [_entry("Target.getTargets")], variable=[dict(good, pattern=".*")])
        with self.assertRaises(standin.StandinRefused) as cm:
            self._read_from(self.tdir, "bad.jsonl")
        self.assertEqual(cm.exception.code, "bad-variable", "a transcript header that declares a free pattern is refused at read")

    def _read_from(self, directory, name):
        saved = os.environ.get("IRIS_STANDIN_TRANSCRIPTS")
        os.environ["IRIS_STANDIN_TRANSCRIPTS"] = directory
        try:
            return standin.read_transcript(name)
        finally:
            if saved is None:
                del os.environ["IRIS_STANDIN_TRANSCRIPTS"]
            else:
                os.environ["IRIS_STANDIN_TRANSCRIPTS"] = saved

    def test_a_recording_declares_the_variable_fields_it_carries_and_the_shipped_ones_do(self):
        entries = [_entry("Runtime.evaluate", {"expression": "x iris-handler-0123456789ab"}), _entry("Target.getTargets")]
        rows = standin.declare_variable(entries)
        self.assertEqual([(r["method"], r["field"], r["pattern"]) for r in rows], [("Runtime.evaluate", "expression", "handler-nonce")])
        self.assertEqual(standin.declare_variable([_entry("Target.getTargets")]), [])
        for name in sorted(os.listdir(standin.TRANSCRIPTS)):
            if name.endswith(".jsonl"):
                with self.subTest(transcript=name):
                    header, ents = standin.read_transcript(name)
                    self.assertEqual(header.get("variable") or [], standin.declare_variable(ents),
                                     "a transcript declares exactly the variable fields its requests carry")

    def test_a_version_only_spec_launched_on_the_pipe_is_refused_by_name_not_a_traceback(self):
        log = os.path.join(self.tmp, "v.log")
        r = subprocess.run([sys.executable, STANDIN_EXE, "--remote-debugging-pipe"], capture_output=True, text=True, timeout=20,
                           stdin=subprocess.DEVNULL, env={"PATH": os.environ.get("PATH", ""),
                                                          "IRIS_STANDIN_SPEC": json.dumps({"launch": "version", "log": log})})
        self.assertEqual(r.returncode, 2)
        self.assertIn("version-only-on-pipe", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(execute.standin_log(log)["pipe_refused"], 1)
        # the control for the control: asked its version it answers, and says so in the log
        v = subprocess.run([sys.executable, STANDIN_EXE, "--version"], capture_output=True, text=True, timeout=20,
                           env={"PATH": os.environ.get("PATH", ""), "IRIS_STANDIN_SPEC": json.dumps({"launch": "version", "log": log})})
        self.assertEqual((v.returncode, v.stdout), (0, standin.VERSION_LINE + "\n"))
        self.assertEqual(len(execute.standin_log(log)["versions"]), 1)

    def test_the_fixture_port_of_the_recording_is_the_one_of_the_run(self):
        """A transcript holds the port its fixture had when it was recorded; the run's own port is told to the stand-in, which
        rewrites it in every answer and reads it back in every question."""
        entries = [_entry("Page.navigate", {"url": "http://127.0.0.1:1111/index.html"}, {"frameId": "F"}, sid="S",
                          after=[{"method": "Page.frameNavigated", "params": {"url": "http://127.0.0.1:1111/index.html"}, "sessionId": "S"}])]
        _write_transcript(self.tdir, "port.jsonl", entries, fixture_port=1111)
        p = StandInProc(self.tmp, {"fault": None, "transcript": "port.jsonl", "params": {}, "launch": "pipe", "port": 2222}, self.tdir)
        self.procs.append(p)
        p.send("Page.navigate", {"url": "http://127.0.0.1:2222/index.html"}, sid="S")
        got = p.read(want=2)
        self.assertEqual(got[0]["result"], {"frameId": "F"}, "the question matched although it names another port")
        self.assertEqual(got[1]["params"]["url"], "http://127.0.0.1:2222/index.html")
        p.finish()
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 0)

    def test_the_last_answer_repeats_when_a_poll_outlasts_the_recording(self):
        p = self.start(self.PAGE)
        for _ in range(3):
            p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        self.assertEqual([m["result"]["result"]["value"] for m in p.read(want=3)], [1, 1, 1])

    def test_it_opens_no_debugging_port_and_refuses_to_be_asked_for_one(self):
        r = subprocess.run([sys.executable, STANDIN_EXE, "--remote-debugging-pipe", "--remote-debugging-port=9222"],
                           capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 2)
        self.assertIn("SPEC C-8", r.stderr)
        with open(STANDIN_EXE, encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotRegex(src, r"^\s*(import|from)\s+(socket|http|urllib|asyncio)\b", "no network module is imported")

    def test_a_spec_the_stand_in_cannot_honour_is_a_refusal_at_start_not_a_replay(self):
        p = self.start(self.PAGE, fault="never-answers", params={"method": "No.suchMethod"})
        self.assertEqual(p.finish(), 2)
        self.assertIn("fault-names-no-command", p.proc.stderr.read().decode())


class TestEachNamedFaultIsInjected(StandInBase):
    """The vocabulary is closed and each name does one thing, shown on the pipe with the same setup minus the fault as the control."""

    def test_the_vocabulary_is_closed_and_documented(self):
        self.assertEqual(standin.FAULTS, ("no-frames", "held-dialog", "swallowed-override", "target-crash", "never-answers", "event-flood",
                                          "error-reply"))
        for name in standin.FAULTS:
            self.assertIn("  %s " % name, standin.__doc__, "%s is documented in the program's own header" % name)

    def test_no_frames_drops_the_screencast_frames_and_nothing_else(self):
        for fault, want in ((None, ["reply", "Page.frameNavigated", "Page.screencastFrame"]), ("no-frames", ["reply", "Page.frameNavigated"])):
            with self.subTest(fault=fault):
                p = self.start(self.PAGE, fault=fault, name="f-%s.jsonl" % str(fault).lower())
                p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
                got = p.read(wait=10.0, want=len(want))
                self.assertEqual([m.get("method", "reply") for m in got], want)
                self.assertEqual(p.read(wait=0.5), [], "and nothing more arrives")

    def test_never_answers_reads_the_command_and_stays_silent_from_its_nth_occurrence(self):
        p = self.start(self.PAGE, fault="never-answers", params={"method": "Runtime.evaluate", "from": 2})
        p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        p.send("Runtime.evaluate", {"expression": "2"}, sid="S")
        p.send("Target.getTargets")
        got = p.read(wait=1.0)
        self.assertEqual(sorted(m["id"] for m in got), [1, 3], "the 2nd Runtime.evaluate got nothing; the others are answered")
        self.assertIsNone(p.proc.poll(), "it keeps reading: the caller's own timeout is what ends the wait")

    def test_error_reply_refuses_one_command_with_a_cdp_error_where_the_parameters_match_and_nothing_else(self):
        entries = self.PAGE + [_entry("Input.dispatchKeyEvent", {"type": "keyDown", "key": "a"}, sid="S"),
                               _entry("Input.dispatchKeyEvent", {"type": "keyUp", "key": "a"}, sid="S")]
        p = self.start(entries, fault="error-reply", params={"method": "Input.dispatchKeyEvent", "where": {"type": "keyUp"}})
        down = p.send("Input.dispatchKeyEvent", {"type": "keyDown", "key": "a"}, sid="S")
        up = p.send("Input.dispatchKeyEvent", {"type": "keyUp", "key": "a"}, sid="S")
        got = {m["id"]: m for m in p.read(wait=10.0, want=2)}
        self.assertEqual(got[down]["result"], {}, "the keyDown does not match `where`: answered as recorded")
        self.assertEqual(got[up]["error"], {"code": -32000, "message": "Target closed"})
        self.assertEqual(got[up]["sessionId"], "S")
        self.assertIsNone(p.proc.poll(), "the browser is alive: one command was refused, nothing died")
        p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        self.assertEqual(p.read(wait=10.0, want=1)[0]["result"]["result"]["value"], 1)

    def test_target_crash_dies_on_reading_the_command_and_closes_the_pipe(self):
        p = self.start(self.PAGE, fault="target-crash", params={"on": "Page.captureScreenshot"})
        p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        p.send("Page.captureScreenshot", {"format": "png"}, sid="S")
        got = p.read(wait=20.0)
        self.assertEqual([m["id"] for m in got], [1], "answered before the crash, never the command it died on")
        self.assertEqual(p.proc.wait(5), 139)
        self.assertTrue(getattr(p, "eof", False), "the caller reads the closed pipe")

    def test_CONTROL_a_fault_is_applied_only_to_a_request_the_recording_holds(self):
        """The transcript is checked BEFORE the fault: a faulted method asked with other parameters is unscripted, never answered by the
        fault (review round 2: a wrong key released under `error-reply` replayed equal, `Target closed` and no unscripted)."""
        entries = self.PAGE + [_entry("Input.dispatchKeyEvent", {"type": "keyUp", "key": "a"}, sid="S")]
        p = self.start(entries, fault="error-reply", params={"method": "Input.dispatchKeyEvent", "where": {"type": "keyUp"}})
        wrong = p.send("Input.dispatchKeyEvent", {"type": "keyUp", "key": "NOT-RECORDED"}, sid="S")
        right = p.send("Input.dispatchKeyEvent", {"type": "keyUp", "key": "a"}, sid="S")
        got = {m["id"]: m for m in p.read(wait=10.0, want=2)}
        self.assertEqual(got[wrong]["error"]["code"], -32601, "unscripted, not the fault's own `Target closed`")
        self.assertEqual(got[right]["error"], {"code": -32000, "message": "Target closed"}, "the control: the recorded key is the fault's target")
        p.finish()
        self.assertEqual(execute.standin_log(p.log)["unscripted"], 1)
        # never-answers: a foreign request to the faulted method is answered (as unscripted), not swallowed
        q = self.start(self.PAGE, fault="never-answers", params={"method": "Runtime.evaluate"}, name="na.jsonl")
        q.send("Runtime.evaluate", {"expression": "NOT-RECORDED"}, sid="S")
        q.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        got = q.read(wait=2.0)
        self.assertEqual([m["id"] for m in got], [1], "only the foreign one is answered (an error); the recorded one is the silent one")
        self.assertEqual(got[0]["error"]["code"], -32601)
        q.finish()
        self.assertEqual(execute.standin_log(q.log)["unscripted"], 1)
        # target-crash: a foreign request to the crash method does not kill the browser
        r = self.start(self.PAGE, fault="target-crash", params={"on": "Page.captureScreenshot"}, name="tc.jsonl")
        r.send("Page.captureScreenshot", {"format": "NOT-RECORDED"}, sid="S")
        self.assertEqual(r.read(wait=2.0, want=1)[0]["error"]["code"], -32601)
        self.assertIsNone(r.proc.poll(), "alive: the crash is for the recorded capture only")
        r.send("Page.captureScreenshot", {"format": "png"}, sid="S")
        self.assertEqual(r.proc.wait(5), 139)

    def test_held_dialog_opens_after_the_trigger_and_holds_the_page_until_it_is_answered(self):
        params = {"on": "Page.navigate", "dialog": {"type": "confirm", "message": "sure?"}}
        p = self.start(self.PAGE, fault="held-dialog", params=params)
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
        got = p.read(wait=1.0)
        opening = [m for m in got if m.get("method") == "Page.javascriptDialogOpening"]
        self.assertEqual(len(opening), 1)
        self.assertEqual((opening[0]["params"]["type"], opening[0]["params"]["message"], opening[0]["sessionId"]), ("confirm", "sure?", "S"))
        held = p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        browser_level = p.send("Target.getTargets")
        got = p.read(wait=1.0)
        self.assertEqual([m["id"] for m in got], [browser_level], "a page call waits; a browser-level call is answered")
        p.send("Page.handleJavaScriptDialog", {"accept": False}, sid="S")
        got = p.read(wait=2.0, want=3)
        self.assertEqual([m.get("method") or m["id"] for m in got], [held + 2, "Page.javascriptDialogClosed", held],
                         "the answer, the closed event, then the held call, in that order")

    def test_held_dialog_with_answer_never_stays_held_whatever_iris_sends(self):
        params = {"on": "Page.navigate", "answer": "never"}
        p = self.start(self.PAGE, fault="held-dialog", params=params)
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
        p.read(wait=0.5)
        p.send("Page.handleJavaScriptDialog", {"accept": False}, sid="S")
        p.send("Runtime.evaluate", {"expression": "1"}, sid="S")
        self.assertEqual(p.read(wait=1.0), [])

    def test_event_flood_sends_count_events_after_the_trigger_and_no_more(self):
        params = {"on": "Page.navigate", "count": 50}
        p = self.start(self.PAGE, fault="event-flood", params=params)
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
        got = p.read(wait=2.0)
        self.assertEqual(sum(1 for m in got if m.get("method") == "Network.dataReceived"), 50)
        p.send("Page.navigate", {"url": "http://127.0.0.1:1/"}, sid="S")
        self.assertEqual(sum(1 for m in p.read(wait=1.0) if m.get("method") == "Network.dataReceived"), 0, "the flood is once, on the first")

    def test_swallowed_override_is_a_property_of_the_recording_and_a_replay_refuses_one_without_it(self):
        with self.assertRaises(standin.StandinRefused) as cm:
            os.environ["IRIS_STANDIN_TRANSCRIPTS"] = self.tdir
            self.addCleanup(os.environ.pop, "IRIS_STANDIN_TRANSCRIPTS", None)
            _write_transcript(self.tdir, "plain.jsonl", self.PAGE)
            standin.check_spec({"fault": "swallowed-override", "transcript": "plain.jsonl"})
        self.assertEqual(cm.exception.code, "fault-not-in-transcript")
        _write_transcript(self.tdir, "swallowed.jsonl", self.PAGE, fault_at_record="swallowed-override")
        self.assertEqual(standin.check_spec({"fault": "swallowed-override", "transcript": "swallowed.jsonl"})["fault"], "swallowed-override")


class TestTheRecorderSwallowsTheOverrideItself(unittest.TestCase):
    """Record mode with `swallowed-override`: the override commands are answered `{}` here and never reach the real browser.
    Driven against a stub 'real browser' that logs what it was sent, so no Chrome is needed."""

    REAL = '''#!/usr/bin/env python3
import json, os
buf = b""
log = open(os.environ["STUB_LOG"], "a")
while True:
    chunk = os.read(3, 65536)
    if not chunk:
        break
    buf += chunk
    while b"\\0" in buf:
        raw, buf = buf.split(b"\\0", 1)
        msg = json.loads(raw)
        log.write(msg["method"] + "\\n")
        log.flush()
        os.write(4, json.dumps({"id": msg["id"], "result": {"real": True}}).encode() + b"\\0")
'''

    def test_the_override_never_reaches_the_real_browser_and_the_others_do(self):
        tmp = tempfile.mkdtemp(prefix="standin-rec-")
        self.addCleanup(shutil.rmtree, tmp, True)
        real = os.path.join(tmp, "real-chrome")
        with open(real, "w") as fh:
            fh.write(self.REAL)
        os.chmod(real, 0o755)
        raw = os.path.join(tmp, "raw.jsonl")
        seen = os.path.join(tmp, "seen.log")
        for fault, forwarded in (("swallowed-override", ["Page.enable"]), (None, ["Emulation.setDeviceMetricsOverride", "Page.enable"])):
            with self.subTest(fault=fault):
                if os.path.exists(seen):
                    os.unlink(seen)
                env = {"PATH": os.environ.get("PATH", ""), "IRIS_STANDIN_RECORD": raw, "IRIS_STANDIN_REAL": real, "STUB_LOG": seen}
                if fault:
                    env["IRIS_STANDIN_RECORD_FAULT"] = fault
                c_r, c_w = os.pipe()
                r_r, r_w = os.pipe()

                def child():
                    os.dup2(c_r, 3)
                    os.dup2(r_w, 4)
                    os.set_inheritable(3, True)
                    os.set_inheritable(4, True)

                proc = subprocess.Popen([sys.executable, STANDIN_EXE, "--remote-debugging-pipe"], env=env, preexec_fn=child,
                                        close_fds=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                os.close(c_r)
                os.close(r_w)
                for i, m in enumerate(("Emulation.setDeviceMetricsOverride", "Page.enable"), 1):
                    os.write(c_w, json.dumps({"id": i, "method": m, "params": {}}).encode() + b"\0")
                time.sleep(0.8)
                os.close(c_w)
                proc.wait(15)
                os.close(r_r)
                with open(seen) as fh:
                    self.assertEqual(fh.read().split(), forwarded)
                rows = standin.build_transcript(raw)
                by = {e["send"]["method"]: e for e in rows[1:]}
                self.assertEqual(by["Emulation.setDeviceMetricsOverride"]["reply"], {"result": {"real": True}} if not fault else {"result": {}})
                self.assertEqual(bool(by["Emulation.setDeviceMetricsOverride"].get("swallowed")), bool(fault))


class TestAStandInCaseIsOneExplicitClosedChoice(unittest.TestCase):
    """Acceptance 3 and the loader's refusals: the stand-in is chosen by the case, once, and never counted as a real browser."""

    def doc(self, **over):
        d = {"id": "si1", "face": "cli", "owner": "P8-30", "argv": ["shoot", "http://x/"], "parse": {"stdout": "json"},
             "stand_in": {"fault": "never-answers", "transcript": "shoot-plain.jsonl", "params": {"method": "Page.getFrameTree", "from": 1}}}
        d.update(over)
        return d

    def refused(self, code, **over):
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case(self.doc(**over))
        self.assertEqual(cm.exception.code, code, cm.exception.detail)

    def test_CONTROL_a_good_stand_in_case_loads(self):
        c = schema.validate_case(self.doc())
        self.assertEqual(c["stand_in"]["fault"], "never-answers")
        self.assertEqual(c["stand_in"]["launch"], "pipe")

    def test_an_unknown_fault_is_refused_at_load_and_names_the_vocabulary(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.validate_case(self.doc(stand_in={"fault": "wedge", "transcript": "shoot-plain.jsonl"}))
        self.assertEqual(cm.exception.code, "unknown-fault")
        self.assertIn("never-answers", cm.exception.detail)

    def test_a_string_where_the_block_goes_is_refused_and_so_is_an_extra_key(self):
        self.refused("bad-stand-in", stand_in="no-frames")
        self.refused("bad-stand-in", stand_in={"fault": None, "transcript": "shoot-plain.jsonl", "binary": "/bin/true"})

    def test_CONTROL_a_stand_in_case_cannot_say_it_needs_a_real_browser(self):
        self.refused("stand-in-counted-as-browser", needs=["browser"])
        self.assertEqual(schema.validate_case(self.doc(needs=[]))["needs"], [])

    def test_a_stand_in_case_may_not_choose_the_browser_itself(self):
        self.refused("stand-in-env", env={"IRIS_CHROME": "/usr/bin/true"})
        self.refused("stand-in-env", env={"IRIS_STANDIN_SPEC": "{}"})
        self.assertEqual(schema.validate_case(self.doc(env={"IRIS_SESSION_CAP": "3"}))["env"], {"IRIS_SESSION_CAP": "3"})

    def test_a_transcript_that_does_not_exist_or_is_not_one_is_refused(self):
        self.refused("no-transcript", stand_in={"fault": None, "transcript": "ghost.jsonl"})
        self.refused("bad-transcript-name", stand_in={"fault": None, "transcript": "../harness/schema.py"})

    def test_a_fault_that_names_a_command_the_transcript_never_sends_is_refused(self):
        self.refused("fault-names-no-command", stand_in={"fault": "target-crash", "transcript": "shoot-plain.jsonl", "params": {"on": "No.such"}})

    def test_each_fault_that_needs_a_parameter_refuses_without_it(self):
        for fault in ("never-answers", "target-crash", "held-dialog", "event-flood", "error-reply"):
            with self.subTest(fault=fault):
                self.refused("bad-stand-in", stand_in={"fault": fault, "transcript": "shoot-plain.jsonl"})

    def test_a_flood_is_bounded(self):
        self.refused("bad-stand-in", stand_in={"fault": "event-flood", "transcript": "shoot-plain.jsonl",
                                               "params": {"on": "Page.navigate", "count": standin.MAX_FLOOD + 1}})

    def test_a_version_only_stand_in_has_no_fault_and_no_transcript(self):
        c = schema.validate_case(self.doc(stand_in={"launch": "version"}))
        self.assertEqual((c["stand_in"]["fault"], c["stand_in"]["transcript"], c["stand_in"]["launch"]), (None, None, "version"))
        self.refused("bad-stand-in", stand_in={"launch": "version", "fault": "no-frames"})
        self.refused("bad-stand-in", stand_in={"launch": "elsewhere", "transcript": "shoot-plain.jsonl"})

    def test_every_shipped_transcript_loads_and_every_stand_in_case_names_one_that_does(self):
        names = sorted(n for n in os.listdir(standin.TRANSCRIPTS) if n.endswith(".jsonl"))
        self.assertGreaterEqual(len(names), 3)
        for n in names:
            header, entries = standin.read_transcript(n)
            self.assertTrue(entries, n)
            self.assertNotIn("debugging", json.dumps(header.get("argv")), "a transcript is recorded over the pipe, never a port")
        cases = schema.load_cases()
        used = {c["stand_in"]["transcript"] for c in cases if c["stand_in"] and c["stand_in"]["transcript"]}
        self.assertEqual(used - set(names), set())
        self.assertEqual(set(names) - used, set(), "a transcript no case replays is dead weight")


class TestAStandInCaseIsListedApartAndProvenanceIsCarried(Base):
    """The summary never counts a stand-in row as a real-browser row; the golden header says it was a stand-in; a changed
    transcript is a stale golden; a stand-in that was never launched, or outlived the run, is a named failure."""

    def run_of(self, **over):
        run = {"failure": None, "observed": {"exit": 0, "stdout": {"verdict": "pass"}, "stderr": ""}, "raw": {}, "stamps": [],
               "calls": 1, "elapsed_s": 0.01, "replace": [], "forbid": []}
        run.update(over)
        return lambda case, binary: run

    def cases(self):
        real = case(id="real1", owner="P8-30", needs=["browser"])
        fake = case(id="fake1", owner="P8-30", stand_in={"fault": None, "transcript": "shoot-plain.jsonl"})
        return real, fake

    def test_CONTROL_a_stand_in_case_is_never_counted_as_a_real_browser_row(self):
        real, fake = self.cases()
        env = {"browser_build": "Chrome 1"}
        rec = suite.run_suite("record", [real, fake], [real, fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens,
                              check_census=False, env_info=env, run_fn=self.run_of(), require_frozen=False)
        self.assertTrue(rec["ok"], suite.render(rec))
        rep = suite.run_suite("replay", [real, fake], [real, fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens,
                              check_census=False, env_info=env, run_fn=self.run_of(), require_frozen=False)
        self.assertTrue(rep["ok"], suite.render(rep))
        self.assertEqual((rep["real_browser"], rep["stand_in"], rep["counts"]), (1, 1, {"equal": 2}))
        self.assertEqual(rep["stand_in_counts"], {"equal": 1})
        text = suite.render(rep)
        self.assertIn("stand-in rows (a scripted browser, NOT real-browser rows): 1, 1 equal", text)
        self.assertIn("real_browser=1 stand_in=1", text)
        self.assertIn("fake1", text.split("[stand-in]")[0].splitlines()[-1], "the row itself carries the mark")
        # the control for the control: with no stand-in case in the run, the line is not there and the count is the real one
        only = suite.run_suite("replay", [real], [real], binary="/x/bin/iris", workers=1, golden_root=self.goldens, check_census=False,
                               env_info=env, run_fn=self.run_of(), require_frozen=False)
        self.assertEqual((only["real_browser"], only["stand_in"]), (1, 0))
        self.assertNotIn("stand-in rows", suite.render(only))

    def test_the_golden_header_says_it_was_a_stand_in_and_never_a_chrome_build(self):
        real, fake = self.cases()
        suite.run_suite("record", [fake], [fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens, check_census=False,
                        env_info={"browser_build": "Chrome 1"}, run_fn=self.run_of(), require_frozen=False)
        g = suite.read_golden(fake, self.goldens)
        si = g["recorded_with"]["stand_in"]
        self.assertEqual(si["version"], standin.VERSION_LINE)
        self.assertEqual((si["transcript"], si["fault"]), ("shoot-plain.jsonl", None))
        self.assertEqual(si["transcript_sha256"], standin.transcript_sha256("shoot-plain.jsonl"))
        self.assertIsNone(g["recorded_with"]["browser_build"], "a stand-in golden carries no Chrome build to be compared across")
        self.assertIn("never a real-browser row", si["note"])

    def test_a_golden_that_does_not_say_it_was_a_stand_in_is_refused_on_replay(self):
        real, fake = self.cases()
        suite.run_suite("record", [fake], [fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens, check_census=False,
                        env_info={}, run_fn=self.run_of(), require_frozen=False)
        path = suite.golden_path(fake, self.goldens)
        with open(path) as fh:
            g = json.load(fh)
        del g["recorded_with"]["stand_in"]
        with open(path, "w") as fh:
            json.dump(g, fh)
        rep = suite.run_suite("replay", [fake], [fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens, check_census=False,
                              env_info={}, run_fn=self.run_of(), require_frozen=False)
        self.assertFalse(rep["ok"])
        self.assertEqual(self.codes(rep), ["golden-without-stand-in"])

    def test_a_changed_transcript_is_a_stale_golden(self):
        real, fake = self.cases()
        suite.run_suite("record", [fake], [fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens, check_census=False,
                        env_info={}, run_fn=self.run_of(), require_frozen=False)
        self.assertEqual(suite.case_sha256(fake), suite.case_sha256(fake))
        saved = suite.standin_sha
        try:
            suite.standin_sha = lambda c: "0" * 64
            rep = suite.run_suite("replay", [fake], [fake], binary="/x/bin/iris", workers=1, golden_root=self.goldens,
                                  check_census=False, env_info={}, run_fn=self.run_of(), require_frozen=False)
        finally:
            suite.standin_sha = saved
        self.assertEqual(self.codes(rep), ["stale-golden"])

    def test_a_case_that_names_the_stand_in_and_never_launches_it_is_not_a_stand_in_row(self):
        # a stub binary that answers a canned thing and never starts $IRIS_CHROME: nothing was replayed
        _, fake = self.cases()
        stub = Stub(self.tmp, stdout=json.dumps({"verdict": "pass"}))
        rec = rs("record", [fake], [fake], binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.assertEqual(self.codes(rec), ["standin-never-started"])
        self.assertFalse(rec["ok"])

    LEAVER = '''#!/usr/bin/env python3
import os, subprocess, sys, time
exe, spec = os.environ["IRIS_CHROME"], os.environ["IRIS_STANDIN_SPEC"]
fifo = os.path.join(os.environ["TMPDIR"], "hold.fifo")
os.mkfifo(fifo)
hold = os.open(fifo, os.O_RDWR)           # a read end that is also a write end: fd 3 never reaches EOF
def child():
    os.dup2(hold, 3)
    os.dup2(os.open(os.devnull, os.O_WRONLY), 4)
    os.set_inheritable(3, True)
    os.set_inheritable(4, True)
subprocess.Popen([exe, "--remote-debugging-pipe"], preexec_fn=child, close_fds=False, stdin=subprocess.DEVNULL,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
import json
log = json.loads(spec)["log"]
end = time.monotonic() + 10
while time.monotonic() < end and not (os.path.exists(log) and os.path.getsize(log)):
    time.sleep(0.02)
print(json.dumps({"verdict": "pass"}))
'''

    def test_CONTROL_a_stand_in_that_outlives_the_run_is_a_failure_and_is_killed(self):
        _, fake = self.cases()
        path = os.path.join(self.tmp, "leaver")
        with open(path, "w") as fh:
            fh.write(self.LEAVER)
        os.chmod(path, 0o755)
        seen = []
        orig = execute._alive_standin

        def spy(pid):
            seen.append(pid)
            return orig(pid)

        execute._alive_standin = spy
        try:
            run = execute.run_case(fake, path)
        finally:
            execute._alive_standin = orig
        self.assertIsNotNone(run["failure"], run)
        self.assertEqual(run["failure"]["code"], "standin-left-running", run["failure"])
        self.assertTrue(seen, "the harness looked for the stand-in it had been told about")
        # and the harness killed it: no stand-in process of this run is alive
        end = time.monotonic() + 3
        while time.monotonic() < end and any(orig(p) for p in set(seen)):
            time.sleep(0.05)
        for pid in set(seen):
            self.assertFalse(orig(pid), "the harness left the stand-in it found running")

    ASKER = '''#!/usr/bin/env python3
import json, os, subprocess, sys, time
exe, spec = os.environ["IRIS_CHROME"], os.environ["IRIS_STANDIN_SPEC"]
c_r, c_w = os.pipe()
def child():
    os.dup2(c_r, 3)
    os.dup2(os.open(os.devnull, os.O_WRONLY), 4)
    os.set_inheritable(3, True)
    os.set_inheritable(4, True)
p = subprocess.Popen([exe, "--remote-debugging-pipe"], preexec_fn=child, close_fds=False, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
log = json.loads(spec)["log"]
end = time.monotonic() + 10
while time.monotonic() < end and not (os.path.exists(log) and '"start"' in open(log).read()):
    time.sleep(0.005)
os.write(c_w, json.dumps({"id": 1, "method": "Page.printToPDF", "params": {}}).encode() + b"\\0")
# exactly iris's `Browser._close_process`: close the pipe, then SIGTERM at once, no wait between the question and the signal
os.close(c_w)
p.terminate()
p.wait(10)
print(json.dumps({"verdict": "pass"}))
'''

    def test_CONTROL_a_question_the_transcript_never_answered_fails_the_case_by_name_even_when_iris_SIGTERMs_at_once(self):
        _, fake = self.cases()
        path = os.path.join(self.tmp, "asker")
        with open(path, "w") as fh:
            fh.write(self.ASKER)
        os.chmod(path, 0o755)
        for n in range(6):          # the old guard was a coin flip: six in a row, each a fresh stand-in
            with self.subTest(run=n):
                run = execute.run_case(fake, path)
                self.assertIsNotNone(run["failure"], run)
                self.assertEqual(run["failure"]["code"], "standin-unscripted", run["failure"])
                self.assertIn("1 question", run["failure"]["detail"])
        # the control for the control: the same binary asking a question the transcript answers is not a failure
        ok = self.ASKER.replace("Page.printToPDF", "Target.getTargets")
        with open(path, "w") as fh:
            fh.write(ok)
        for n in range(3):
            self.assertIsNone(execute.run_case(fake, path)["failure"])

    def test_CONTROL_a_known_method_asked_with_other_parameters_fails_the_case_the_same_way(self):
        _, fake = self.cases()
        path = os.path.join(self.tmp, "asker")
        with open(path, "w") as fh:
            fh.write(self.ASKER.replace('"method": "Page.printToPDF", "params": {}',
                                        '"method": "Target.getTargets", "params": {"filter": [{"type": "no-such-target-kind"}]}'))
        os.chmod(path, 0o755)
        run = execute.run_case(fake, path)
        self.assertEqual((run["failure"] or {}).get("code"), "standin-unscripted", run["failure"])

    EXITER = '''#!/usr/bin/env python3
import json, os, subprocess, sys, time
exe, spec = os.environ["IRIS_CHROME"], os.environ["IRIS_STANDIN_SPEC"]
log = json.loads(spec)["log"]
c_r, c_w = os.pipe()
def child():
    os.dup2(c_r, 3)
    os.dup2(os.open(os.devnull, os.O_WRONLY), 4)
    os.set_inheritable(3, True)
    os.set_inheritable(4, True)
# like iris's one-shot browser: in the CALLER's process group (no new session), and never waited for
p = subprocess.Popen([exe, "--remote-debugging-pipe"], preexec_fn=child, close_fds=False, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
end = time.monotonic() + 10
while time.monotonic() < end and not (os.path.exists(log) and '"start"' in open(log).read()):
    time.sleep(0.005)
os.write(c_w, json.dumps({"id": 1, "method": "Page.printToPDF", "params": {}}).encode() + b"\\0")
sys.stdout.write(json.dumps({"verdict": "pass"}) + "\\n")
sys.stdout.flush()
os._exit(0)      # `std::process::exit`: no close, no terminate, no wait for the browser
'''

    def test_CONTROL_a_binary_that_exits_without_waiting_for_its_browser_cannot_hide_its_last_question(self):
        """review round 2: the harness group-killed the binary's group (the one-shot stand-in with it) and read the log before the stand-in had
        finished writing it, so 13 of 20 runs read no failure. Twenty in a row, each a fresh stand-in."""
        _, fake = self.cases()
        path = os.path.join(self.tmp, "exiter")
        with open(path, "w") as fh:
            fh.write(self.EXITER)
        os.chmod(path, 0o755)
        codes = {}
        for n in range(20):
            code = (execute.run_case(fake, path)["failure"] or {}).get("code")
            codes[code] = codes.get(code, 0) + 1
        self.assertEqual(codes, {"standin-unscripted": 20}, codes)
        # the control for the control: the same binary asking a question the transcript holds fails nothing
        with open(path, "w") as fh:
            fh.write(self.EXITER.replace("Page.printToPDF", "Target.getTargets"))
        for n in range(5):
            self.assertIsNone(execute.run_case(fake, path)["failure"])

    VERSIONER = '''#!/usr/bin/env python3
import json, os, subprocess, time
exe, spec = os.environ["IRIS_CHROME"], os.environ["IRIS_STANDIN_SPEC"]
MODE
print(json.dumps({"verdict": "pass"}))
'''

    def version_case(self):
        return case(id="ver1", owner="P8-21", stand_in={"launch": "version"})

    def versioner(self, body):
        path = os.path.join(self.tmp, "versioner")
        with open(path, "w") as fh:
            fh.write(self.VERSIONER.replace("MODE", body))
        os.chmod(path, 0o755)
        return path

    def test_a_version_case_whose_stand_in_was_asked_its_version_is_not_a_failure(self):
        run = execute.run_case(self.version_case(), self.versioner("subprocess.run([exe, '--version'], capture_output=True, timeout=20)"))
        self.assertIsNone(run["failure"], run["failure"])

    def test_CONTROL_a_version_case_whose_stand_in_was_never_started_is_not_a_stand_in_row(self):
        run = execute.run_case(self.version_case(), self.versioner("pass"))
        self.assertEqual((run["failure"] or {}).get("code"), "standin-never-started", run["failure"])
        self.assertIn("version", run["failure"]["detail"])

    def test_CONTROL_a_version_case_whose_stand_in_was_launched_on_the_pipe_is_a_named_failure_not_a_crash(self):
        body = ("c_r, c_w = os.pipe()\n"
                "def child():\n    os.dup2(c_r, 3)\n    os.dup2(os.open(os.devnull, os.O_WRONLY), 4)\n"
                "    os.set_inheritable(3, True)\n    os.set_inheritable(4, True)\n"
                "p = subprocess.run([exe, '--remote-debugging-pipe'], preexec_fn=child, close_fds=False, stdin=subprocess.DEVNULL,"
                " stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)\n")
        run = execute.run_case(self.version_case(), self.versioner(body))
        self.assertEqual((run["failure"] or {}).get("code"), "standin-launched-on-pipe", run["failure"])

    def test_a_well_behaved_run_leaves_no_failure(self):
        # the control for the control: a binary that launches the stand-in on a pipe and closes it ends cleanly
        _, fake = self.cases()
        good = self.LEAVER.replace("os.O_RDWR", "os.O_RDONLY | os.O_NONBLOCK").replace(
            "fifo = os.path.join(os.environ[\"TMPDIR\"], \"hold.fifo\")\nos.mkfifo(fifo)\n", "fifo = os.devnull\n")
        path = os.path.join(self.tmp, "closer")
        with open(path, "w") as fh:
            fh.write(good)
        os.chmod(path, 0o755)
        run = execute.run_case(fake, path)
        self.assertIsNone(run["failure"], run["failure"])


# =============================================================================================================
# P8-12 item 0: the harness removes every private root on every way out. Measured on 2026-11-17: one day of replays and test runs
# left 118 empty `conf-ext-*` directories and 12 `conf-*` roots with content (some holding a browser's session profile) in /tmp.
# Causes found: `run_case(keep=True)` skipped ALL of cleanup (the `$EXT` root, the fixture server and the strangers were never
# removed or stopped; three tests and `standin/record.py` use it); a step before the `rmtree` that raised skipped the `rmtree`; a
# directory the CASE made unreadable defeated `rmtree(ignore_errors=True)`; a process the case left (a browser's, in a session of
# its own) kept writing into the root while it was removed; and an interrupted harness left whatever was in flight.
# =============================================================================================================
ORPHAN = '''#!/usr/bin/env python3
import os, subprocess, sys
home = os.environ["HOME"]
os.makedirs(home + "/locked/inner")
with open(home + "/locked/inner/f", "w") as fh:
    fh.write("x")
os.chmod(home + "/locked/inner", 0)
os.chmod(home + "/locked", 0)
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True, stdin=subprocess.DEVNULL,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
sys.stdout.write('{"a": 1}')
'''


def procs_marked_by(root):
    """Pids whose environment names this run's root (the mark the reaper uses): what a case left alive."""
    mark = ("IRIS_SESSIONS=" + root + "/").encode()
    out = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open("/proc/%s/environ" % name, "rb") as fh:
                    if mark in fh.read():
                        out.append(int(name))
            except OSError:
                pass
    return out


class TestNoPrivateRootIsLeft(Base):
    def setUp(self):
        super().setUp()
        made = self.made = []
        real = execute.Private

        class Recording(real):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                made.append(self)
        execute.Private = Recording
        self.addCleanup(setattr, execute, "Private", real)

    def assert_none_left(self, label, keep_root=False):
        self.assertTrue(self.made, "%s: the run made no private root, so the control proves nothing" % label)
        for p in self.made:
            if not keep_root:
                self.assertFalse(os.path.lexists(p.root), "%s: %s was left in /tmp" % (label, p.root))
            self.assertFalse(os.path.lexists(p.ext), "%s: %s was left in /tmp" % (label, p.ext))
            self.assertEqual(procs_marked_by(p.root), [], "%s: a process of the run outlived it" % label)

    def orphan_binary(self):
        path = os.path.join(self.tmp, "orphan")
        with open(path, "w") as fh:
            fh.write(ORPHAN)
        os.chmod(path, 0o755)
        return path

    def test_a_pass_a_fail_a_killed_run_and_a_timeout_each_leave_nothing(self):
        for label, cfg, over in (("pass", {"stdout": answer()}, {}), ("fail", {"stdout": "not json"}, {}),
                                 ("killed", {"kill_self": True}, {}), ("timeout", {"sleep": 30}, {"timeout_s": 1})):
            with self.subTest(way=label):
                self.made[:] = []
                run = execute.run_case(case(**over), Stub(self.tmp, **cfg).path)
                if label == "pass":
                    self.assertIsNone(run["failure"], run["failure"])
                else:
                    self.assertIsNotNone(run["failure"], "the %s control did not fail the run" % label)
                self.assert_none_left(label)

    def test_a_refused_case_leaves_nothing(self):
        for label, c in (("escaping seed", case(state={"files": {"/etc/escape.txt": "x"}})),
                         ("a placeholder with no value", case(argv=["$FIXTURE_URL"]))):
            with self.subTest(way=label):
                self.made[:] = []
                run = execute.run_case(c, Stub(self.tmp, stdout=answer()).path)
                self.assertIsNotNone(run["failure"], label)
                self.assert_none_left(label)

    def test_a_private_root_that_cannot_finish_being_made_removes_what_it_made(self):
        calls = []
        real = os.makedirs

        def boom(path, *a, **k):
            calls.append(path)
            if len(calls) == 3:
                raise OSError("planted: no space")
            return real(path, *a, **k)
        before = set(execute._LIVE)
        execute.os.makedirs = boom
        try:
            with self.assertRaises(OSError):
                execute.run_case(case(), Stub(self.tmp, stdout=answer()).path)
        finally:
            execute.os.makedirs = real
        self.assertGreaterEqual(len(calls), 3, "the plant never ran")
        self.assertEqual(self.made, [], "nothing finished being made")
        self.assertEqual(set(execute._LIVE), before, "a half-made root is not left on the exit list")

    def test_a_stand_in_case_leaves_nothing(self):
        c = [c for c in schema.load_cases() if c["id"] == "si-doctor-reads-the-stand-in-version"][0]
        run = execute.run_case(c)
        self.assertIsNone(run["failure"], run["failure"])
        self.assert_none_left("stand-in")

    def test_a_quarantined_case_leaves_nothing(self):
        cases = [case(id="qa"), case(id="qb")]
        stub = Stub(self.tmp, stdout=answer(), stamp="python")
        rs("record", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={})
        self.made[:] = []
        stub.set(stdouts=[answer(), answer(state="degraded")], stamp="rust")
        s = rs("replay", cases, cases, binary=stub.path, workers=1, golden_root=self.goldens, check_census=False, env_info={},
               quarantine={"qb": qentry("qb")})
        self.assertEqual(s["quarantined"]["count"], 1, suite.render(s))
        self.assertEqual(len(self.made), 2)
        self.assert_none_left("quarantine")

    def test_keep_removes_the_ext_root_and_the_server_and_leaves_only_the_root_to_the_caller(self):
        run = execute.run_case(case(fixture={"files": {"index.html": "<p>x</p>"}}), Stub(self.tmp, stdout=answer()).path, keep=True)
        try:
            self.assertTrue(os.path.isdir(run["root"]), "the caller asked for the root")
            self.assert_none_left("keep", keep_root=True)
        finally:
            shutil.rmtree(run["root"], True)
        # the exit hook still holds the kept root, so a caller that forgot it is covered: the same removal at exit
        execute.cleanup_all_live()
        self.assertFalse([p for p in self.made if p in execute._LIVE])

    def test_a_directory_the_case_made_unreadable_and_a_process_it_left_are_removed(self):
        run = execute.run_case(case(), self.orphan_binary())
        self.assertIsNone(run["failure"], run["failure"])
        self.assert_none_left("orphan")

    def test_CONTROL_a_process_that_is_not_the_runs_is_left_alone(self):
        """The reaper ends a process by this run's random root in its environment, never by name: another process of the same
        program is not touched."""
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        execute.run_case(case(), self.orphan_binary())
        self.assertIsNone(other.poll(), "the reaper ended a process that was not the run's")

    def test_an_interrupted_harness_removes_the_roots_it_had_in_flight(self):
        script = os.path.join(self.tmp, "interrupted.py")
        with open(script, "w") as fh:
            fh.write(
                "import sys\nsys.path.insert(0, %r)\n"
                "from conformance.harness import execute, schema\n"
                "real = execute.Private\n"
                "class P(real):\n"
                "    def __init__(self, *a, **k):\n"
                "        super().__init__(*a, **k)\n"
                "        print('ROOT', self.root, self.ext, flush=True)\n"
                "execute.Private = P\n"
                "execute.install_exit_cleanup()\n"
                "c = schema.validate_case({'id': 'c1', 'face': 'cli', 'owner': 'P8-22', 'argv': ['x'], 'parse': {'stdout': 'json'}})\n"
                "execute.run_case(c, sys.argv[1])\n" % REPO)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signal=sig.name):
                stub = Stub(self.tmp, sleep=60)
                proc = subprocess.Popen([sys.executable, script, stub.path], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True)
                try:
                    line = proc.stdout.readline().split()
                    self.assertEqual(line[:1], ["ROOT"], "the harness did not start a run")
                    root, ext = line[1], line[2]
                    self.assertTrue(os.path.isdir(root) and os.path.isdir(ext))
                    time.sleep(0.5)
                    proc.send_signal(sig)
                    proc.wait(timeout=30)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    proc.stdout.close()
                    proc.stderr.close()
                self.assertFalse(os.path.lexists(root) or os.path.lexists(ext), "an interrupted harness left %s" % root)
                self.assertEqual(procs_marked_by(root), [], "the case's process outlived the interrupted harness")


class TestTheSpoolStrikesAreBoundedByTheDocumentedGiveUp(unittest.TestCase):
    """P8-12 item 0a: `camera.spool.strikes` counts CONSECUTIVE failed spool pulls (a good pull resets it), so it moves with the CPU the
    camera gets, and at `recorder.SPOOL_STRIKES` (3) the spool gives up (`spool.lost`, which stays Exact). It replaced a quarantine:
    0, 1 and 2 are equal, 3 and a negative or a non-number read DIFFERENT."""
    CASE = "bt-ls5-key-no-history-move-is-not-shielded-needlessly"

    @classmethod
    def setUpClass(cls):
        cls.case = [c for c in schema.load_cases() if c["id"] == cls.CASE][0]
        cls.golden = suite.read_golden(cls.case)["observed"]
        cls.entries = schema.load_allowed()

    def with_strikes(self, value, lost=None):
        import copy
        tree = copy.deepcopy(self.golden)
        for m in tree["messages"]:
            spool = ((m.get("payload") or {}).get("camera") or {}).get("spool") if isinstance(m.get("payload"), dict) else None
            if spool is not None:
                spool["strikes"] = value
                if lost is not None:
                    spool["lost"] = lost
        return tree

    def differences(self, actual):
        g = compare.normalise(self.golden, (), self.entries)
        return compare.compare(self.case, g, compare.normalise(actual, (), self.entries), self.entries)

    def test_zero_one_and_two_are_equal_and_three_is_different(self):
        for n in (0, 1, 2):
            self.assertEqual(self.differences(self.with_strikes(n)), [], "%d strikes is inside the documented bound" % n)
        for bad in (3, 4, -1, "1", None):
            self.assertTrue(self.differences(self.with_strikes(bad)), "%r read equal" % (bad,))

    def test_the_spool_giving_up_stays_exact(self):
        self.assertTrue(self.differences(self.with_strikes(2, lost=True)), "`lost` must stay Exact beside the range")


class TestTheAchievedBitrateIsCappedByWhatTheCaseKeeps(unittest.TestCase):
    """P8-12 review round 2, finding 4: `quality.achieved_bits_per_second` is the kept file's bytes over the film's seconds. The forced case that keeps TEN bytes
    is capped at 54 (80 bits over a film of at least the 0.5 s pause plus `recorder.TAIL_SECONDS`), so a port that reads the ENCODER's bytes (37088 measured in the
    real film) reads DIFFERENT; the real film is capped at the recorder's own ask, which the same answer holds Exact."""
    BLOB = "st-cli-record-the-film-does-not-parse"
    FILM = "st-cli-record-the-box-tree-nests-deeper-than-allowed"

    @classmethod
    def setUpClass(cls):
        cases = {c["id"]: c for c in schema.load_cases()}
        cls.entries = schema.load_allowed()
        cls.cases = {k: cases[k] for k in (cls.BLOB, cls.FILM)}
        cls.goldens = {k: suite.read_golden(c)["observed"] for k, c in cls.cases.items()}

    def differences(self, cid, bits):
        import copy
        tree = copy.deepcopy(self.goldens[cid])
        tree["stdout"]["quality"]["achieved_bits_per_second"] = bits
        g = compare.normalise(self.goldens[cid], (), self.entries)
        return compare.compare(self.cases[cid], g, compare.normalise(tree, (), self.entries), self.entries)

    def test_the_blob_case_reads_the_kept_bytes_not_the_encoders(self):
        for bits in (22, 23, 0, 53, 54):
            self.assertEqual(self.differences(self.BLOB, bits), [], "%r bits a second is what ten kept bytes make" % bits)
        for bits in (55, 37088, 39361, 100000000, -1, "23", None):
            self.assertTrue(self.differences(self.BLOB, bits), "%r read equal: a recorder that counts the encoder's bytes passes" % (bits,))

    def test_the_real_film_is_capped_at_the_recorders_ask_and_the_ask_stays_exact(self):
        self.assertEqual(self.goldens[self.FILM]["stdout"]["quality"]["video_bits_per_second"], 2500000)
        for bits in (37088, 39361, 2500000):
            self.assertEqual(self.differences(self.FILM, bits), [], bits)
        self.assertTrue(self.differences(self.FILM, 2500001))
        import copy
        tree = copy.deepcopy(self.goldens[self.FILM])
        tree["stdout"]["quality"]["video_bits_per_second"] = 2500001
        g = compare.normalise(self.goldens[self.FILM], (), self.entries)
        self.assertTrue(compare.compare(self.cases[self.FILM], g, compare.normalise(tree, (), self.entries), self.entries), "`video_bits_per_second` is not relaxed")


# =============================================================================================================
# P8-12: `install: {"remove": [...]}`, a case that runs the binary from a COPY of its install tree with files gone (the withdrawal rule).
# =============================================================================================================
class TestAStateFileOfExactBytes(Base):
    """P8-12 batch 2: `state.files` item `{"base64": text}` (and `pad`) seeds a file of exact bytes: a take's film, a wav."""
    SHIM = ('#!/usr/bin/env python3\nimport json, os, sys\n'
            'p = os.path.join(os.environ["HOME"], "film.bin")\n'
            'd = open(p, "rb").read()\n'
            'print(json.dumps({"size": os.path.getsize(p), "head": list(d[:6]), "tail_zero": d[-1] == 0, "blocks": os.stat(p).st_blocks}))\n')

    def shim(self):
        path = os.path.join(self.tmp, "iris-shim")
        with open(path, "w") as fh:
            fh.write(self.SHIM)
        os.chmod(path, 0o755)
        return path

    def case(self, item):
        return schema.validate_case({"id": "b1", "face": "cli", "owner": "P8-30", "argv": ["x"], "parse": {"stdout": "json"},
                                     "state": {"files": {"$HOME/film.bin": item}}})

    def test_the_bytes_land_exactly_including_ones_a_text_file_cannot_hold(self):
        import base64
        raw = bytes([0, 0, 0, 216, 255, 128])
        run = execute.run_case(self.case({"base64": base64.b64encode(raw).decode()}), self.shim())
        self.assertIsNone(run["failure"], run["failure"])
        self.assertEqual(run["observed"]["stdout"]["head"], list(raw))
        self.assertEqual(run["observed"]["stdout"]["size"], 6)

    def test_a_pad_is_a_hole_of_zeros_after_the_bytes(self):
        import base64
        run = execute.run_case(self.case({"base64": base64.b64encode(b"RIFF").decode(), "pad": 4000000}), self.shim())
        self.assertIsNone(run["failure"], run["failure"])
        got = run["observed"]["stdout"]
        self.assertEqual(got["size"], 4000004)
        self.assertTrue(got["tail_zero"])
        self.assertLess(got["blocks"] * 512, 1000000, "the pad was written as data, not held as a hole")

    def test_the_loader_refuses_bad_items(self):
        for bad in ({"base64": "not base64 !!"}, {"base64": 5}, {"base64": "AA==", "pad": 0}, {"base64": "AA==", "pad": True},
                    {"base64": "AA==", "pad": (1 << 30) + 1}, {"base64": "AA==", "extra": 1}, {"json": 1, "base64": "AA=="}, 7):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                self.case(bad)


class TestAHeaderNamesTheFixturesOwnPort(unittest.TestCase):
    """P8-12 batch 3: `$FIXTURE_PORT` in a route's header VALUE is the serving process's own port (a redirect to the same server under another host name)."""

    def test_the_port_in_a_header_value_is_the_servers_own_and_a_body_is_left_alone(self):
        import http.client
        from conformance.servers.fixture_proc import PagesServer, html
        srv = PagesServer({"/old": {"status": 302, "headers": [["Location", "http://localhost:$FIXTURE_PORT/new"]], "body": "$FIXTURE_PORT"},
                           "/plain": html("<p>x</p>")}, fixture="p8-12-header-port", default={"status": 404, "content_type": None, "content_length": False})
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
            conn.request("GET", "/old")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 302)
            self.assertEqual(resp.getheader("Location"), "http://localhost:%d/new" % srv.port)
            self.assertEqual(body, b"$FIXTURE_PORT", "only a header value is expanded, never a body")
            conn.close()
        finally:
            srv.stop()


class TestTheInstallCopy(Base):
    SHIM = ('#!/usr/bin/env python3\nimport json, os, sys\n'
            'here = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))\n'
            'print(json.dumps({"root": here, "planted": sorted(os.listdir(os.path.join(here, "iris", "planted")))}))\n')

    def tree(self):
        top = os.path.join(self.tmp, "inst")
        os.makedirs(os.path.join(top, "bin"))
        os.makedirs(os.path.join(top, "iris", "planted"))
        for n in ("a.must-fail.html", "a.must-pass.html"):
            with open(os.path.join(top, "iris", "planted", n), "w") as fh:
                fh.write("<p>%s</p>" % n)
        shim = os.path.join(top, "bin", "iris")
        with open(shim, "w") as fh:
            fh.write(self.SHIM)
        os.chmod(shim, 0o755)
        return top, shim

    def valid(self, **over):
        doc = {"id": "i1", "face": "cli", "owner": "P8-30", "argv": ["x"], "parse": {"stdout": "json"}}
        doc.update(over)
        return schema.validate_case(doc)

    def test_a_case_runs_from_a_copy_with_the_listed_file_gone_and_the_real_tree_is_untouched(self):
        top, shim = self.tree()
        before = sorted(os.listdir(os.path.join(top, "iris", "planted")))
        run = execute.run_case(self.valid(install={"remove": ["iris/planted/a.must-fail.html"]}), shim)
        self.assertIsNone(run["failure"], run["failure"])
        got = run["observed"]["stdout"]
        self.assertEqual(got["planted"], ["a.must-pass.html"], "the copy lost the file")
        self.assertNotEqual(os.path.realpath(got["root"]), os.path.realpath(top), "the case ran from the real tree")
        self.assertEqual(sorted(os.listdir(os.path.join(top, "iris", "planted"))), before, "the real tree was written")
        self.assertIn("$EXT/install", suite._normalised(run)["stdout"]["root"], "the copy lives in the second private root")

    def test_CONTROL_without_install_the_real_tree_is_what_runs(self):
        top, shim = self.tree()
        run = execute.run_case(self.valid(), shim)
        self.assertEqual(os.path.realpath(run["observed"]["stdout"]["root"]), os.path.realpath(top))
        self.assertEqual(run["observed"]["stdout"]["planted"], ["a.must-fail.html", "a.must-pass.html"])

    def test_a_binary_laid_out_some_other_way_is_refused_by_name_never_guessed(self):
        stub = Stub(self.tmp, stdout=answer())
        run = execute.run_case(self.valid(install={"remove": ["iris/planted/x.html"]}), stub.path)
        self.assertEqual((run["failure"] or {}).get("code"), "install-layout-unknown", run["failure"])

    def test_a_file_the_copy_does_not_hold_is_refused_by_name(self):
        top, shim = self.tree()
        run = execute.run_case(self.valid(install={"remove": ["iris/planted/nothing.html"]}), shim)
        self.assertEqual((run["failure"] or {}).get("code"), "install-remove-missing", run["failure"])
        self.assertEqual(sorted(os.listdir(os.path.join(top, "iris", "planted"))), ["a.must-fail.html", "a.must-pass.html"])

    def test_CONTROL_the_loader_refuses_a_bad_install(self):
        for bad in ({"remove": []}, {"remove": ["../etc/passwd"]}, {"remove": ["bin/iris"]}, {"remove": ["iris"]}, {"remove": ["/iris/x"]},
                    {"remove": ["iris//x"]}, {"remove": ["iris/./x"]}, {"remove": [3]}, {"remove": ["iris/x"], "keep": []}, {}, "iris/x", ["iris/x"]):
            with self.subTest(install=bad):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.valid(install=bad)
                self.assertEqual(cm.exception.code, "bad-case")
        with self.assertRaises(schema.CaseRefused):
            schema.validate_case({"id": "m1", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}], "install": {"remove": ["iris/x"]}})
        self.assertEqual(self.valid(install={"remove": ["iris/planted/a.html"]})["install"], {"remove": ["iris/planted/a.html"]})

    def test_a_replaced_file_is_present_and_wrong_in_the_copy_and_the_real_tree_is_untouched(self):
        top, shim = self.tree()
        target = os.path.join(top, "iris", "planted", "a.must-fail.html")
        run = execute.run_case(self.valid(install={"replace": {"iris/planted/a.must-fail.html": "<p>changed</p>"}}), shim)
        self.assertIsNone(run["failure"], run["failure"])
        self.assertEqual(run["observed"]["stdout"]["planted"], ["a.must-fail.html", "a.must-pass.html"], "a replacement keeps the file")
        with open(target) as fh:
            self.assertEqual(fh.read(), "<p>a.must-fail.html</p>", "the real tree was written")

    def test_the_copy_holds_the_replacement_text(self):
        top, shim = self.tree()
        made = []
        real = execute.Private

        class Recording(real):
            def install_copy(self, binary, install):
                out = super().install_copy(binary, install)
                with open(os.path.join(self.ext, "install", "iris", "planted", "a.must-pass.html")) as fh:
                    made.append(fh.read())
                return out
        execute.Private = Recording
        try:
            execute.run_case(self.valid(install={"replace": {"iris/planted/a.must-pass.html": "NEW TEXT"}, "remove": ["iris/planted/a.must-fail.html"]}), shim)
        finally:
            execute.Private = real
        self.assertIn("NEW TEXT", made, "the copy holds the replacement")

    def test_a_replacement_of_a_file_the_copy_does_not_hold_is_refused_by_name(self):
        top, shim = self.tree()
        run = execute.run_case(self.valid(install={"replace": {"iris/planted/nothing.html": "x"}}), shim)
        self.assertEqual((run["failure"] or {}).get("code"), "install-replace-missing", run["failure"])

    def test_CONTROL_the_loader_refuses_a_bad_replace(self):
        for bad in ({"replace": {}}, {"replace": []}, {"replace": {"../x": "t"}}, {"replace": {"bin/iris": "t"}}, {"replace": {"iris/x": 3}},
                    {"replace": {"iris/x": "t"}, "remove": ["iris/x"]}, {"replace": {"iris/x": "t"}, "keep": []}):
            with self.subTest(install=bad):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.valid(install=bad)
                self.assertEqual(cm.exception.code, "bad-case")
        self.assertEqual(self.valid(install={"replace": {"iris/vendor/a.js": "t"}})["install"], {"replace": {"iris/vendor/a.js": "t"}})

    def test_the_install_is_part_of_the_cases_hash(self):
        a = suite.case_sha256(self.valid(install={"remove": ["iris/planted/a.html"]}))
        b = suite.case_sha256(self.valid(install={"remove": ["iris/planted/b.html"]}))
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, suite.case_sha256(self.valid()))

    def test_the_copy_is_removed_with_the_run(self):
        top, shim = self.tree()
        made = []
        real = execute.Private

        class Recording(real):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                made.append(self)
        execute.Private = Recording
        try:
            execute.run_case(self.valid(install={"remove": ["iris/planted/a.must-fail.html"]}), shim)
        finally:
            execute.Private = real
        self.assertTrue(made)
        self.assertFalse(os.path.lexists(made[0].ext), "the install copy outlived the run")

    # batch 4: `install.edit`, a source seam (a constant or a command name swapped once in the copy)
    def test_an_edit_swaps_one_text_in_the_copy_and_the_real_tree_is_untouched(self):
        top, shim = self.tree()
        made = []
        real = execute.Private

        class Recording(real):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                made.append(self)
        execute.Private = Recording
        try:
            # the edit must be read while the copy still exists: wrap install_copy
            seen = []
            orig = real.install_copy

            def spy(me, binary, install):
                out = orig(me, binary, install)
                with open(os.path.join(me.ext, "install", "iris", "planted", "a.must-fail.html")) as fh:
                    seen.append(fh.read())
                return out
            Recording.install_copy = spy
            run = execute.run_case(self.valid(install={"edit": {"iris/planted/a.must-fail.html": [["a.must-fail", "EDITED"]]}, "kind": "forced"}), shim)
        finally:
            execute.Private = real
        self.assertIsNone(run["failure"], run["failure"])
        self.assertEqual(seen, ["<p>EDITED.html</p>"])
        with open(os.path.join(top, "iris", "planted", "a.must-fail.html")) as fh:
            self.assertEqual(fh.read(), "<p>a.must-fail.html</p>", "the real tree was written")

    def test_CONTROL_an_edit_whose_old_text_is_absent_or_ambiguous_is_refused_by_name(self):
        top, shim = self.tree()
        run = execute.run_case(self.valid(install={"edit": {"iris/planted/a.must-fail.html": [["not there", "x"]]}, "kind": "forced"}), shim)
        self.assertEqual((run["failure"] or {}).get("code"), "install-edit-missing", run["failure"])
        with open(os.path.join(top, "iris", "planted", "a.must-fail.html"), "w") as fh:
            fh.write("<p>a a</p>")
        run = execute.run_case(self.valid(install={"edit": {"iris/planted/a.must-fail.html": [["a", "b"]]}, "kind": "forced"}), shim)
        self.assertEqual((run["failure"] or {}).get("code"), "install-edit-ambiguous", run["failure"])
        run = execute.run_case(self.valid(install={"edit": {"iris/planted/nothing.html": [["a", "b"]]}, "kind": "forced"}), shim)
        self.assertEqual((run["failure"] or {}).get("code"), "install-edit-missing", run["failure"])

    def test_CONTROL_the_loader_refuses_a_bad_edit_and_an_mcp_case_takes_edit_alone(self):
        F = {"kind": "forced"}
        for bad in (dict({"edit": {}}, **F), dict({"edit": {"iris/x": []}}, **F), dict({"edit": {"iris/x": [["a"]]}}, **F), dict({"edit": {"iris/x": [["", "b"]]}}, **F),
                    dict({"edit": {"iris/x": [["a", "a"]]}}, **F), dict({"edit": {"iris/x": [["a", 1]]}}, **F), dict({"edit": {"../x": [["a", "b"]]}}, **F),
                    dict({"edit": {"bin/iris": [["a", "b"]]}}, **F), dict({"edit": {"iris/x": [["a", "b"]]}, "remove": ["iris/x"]}, **F),
                    dict({"edit": {"iris/x": [["a", "b"]]}, "replace": {"iris/x": "t"}}, **F), dict({"edit": ["iris/x"]}, **F),
                    {"edit": {"iris/x": [["a", "b"]]}}, {"edit": {"iris/x": [["a", "b"]]}, "kind": "constant"}, {"kind": "forced", "remove": ["iris/x"]}):
            with self.subTest(install=bad):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.valid(install=bad)
                self.assertEqual(cm.exception.code, "bad-case")
        mcp = {"id": "m1", "face": "mcp", "owner": "P8-40", "script": [{"method": "ping"}]}
        self.assertEqual(schema.validate_case(dict(mcp, install={"edit": {"iris/x": [["a", "b"]]}, "kind": "forced"}))["install"], {"edit": {"iris/x": [["a", "b"]]}, "kind": "forced"})
        for bad in (dict({"edit": {"iris/x": [["a", "b"]]}, "remove": ["iris/y"]}, **F), dict({"edit": {"iris/x": [["a", "b"]]}, "replace": {"iris/y": "t"}}, **F)):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)):
                schema.validate_case(dict(mcp, install=bad))

    def test_the_edit_is_part_of_the_cases_hash(self):
        a = suite.case_sha256(self.valid(install={"edit": {"iris/x": [["a", "b"]]}, "kind": "forced"}))
        b = suite.case_sha256(self.valid(install={"edit": {"iris/x": [["a", "c"]]}, "kind": "forced"}))
        real = {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}   # a constant that really is one (the kind is read against the real source)
        c = suite.case_sha256(self.valid(install={"edit": real, "kind": "constant"}))
        d = suite.case_sha256(self.valid(install={"edit": real, "kind": "forced"}))
        self.assertNotEqual(a, b)
        self.assertNotEqual(c, d, "the declared kind is part of the hash: a case cannot be re-labelled without a new golden")


# =============================================================================================================
# P8-12: the coverage report, the arm-pair table and the tag report. Each is generated; a test regenerates it and fails on drift, and
# each guard has a control that plants the defect it names.
# =============================================================================================================
class TestTheCoverageAndTagReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(REPO, "conformance", "tools"))
        import coverage_reasons
        import coverage_report
        import gen_state_cases
        cls.R, cls.report, cls.G = coverage_reasons, coverage_report, gen_state_cases
        cls.states, cls.plain, cls.order = coverage_report.contract()

    def test_the_contract_has_190_colon_states_45_plain_words_and_a_32_entry_order(self):
        self.assertEqual((len(self.states), len(self.plain), len(self.order)), (190, 45, 32))
        self.assertIn("unverified:sign-in", self.states)
        self.assertNotIn("unverified:sign-in", self.order, "the reserved arm is in JUDGE_ARMS and not in ARM_ORDER")


    def test_the_committed_reports_are_what_the_generator_writes(self):
        self.assertEqual(self.report.drift(), [], "run `python3 conformance/tools/coverage_report.py --write` and read the diff")


    def test_every_state_is_reached_or_has_a_reason_and_no_state_is_both(self):
        reached, _, _ = self.report.reach(self.states + self.plain, self.report.uncredited(self.report.case_files()))
        listed = {w for g in self.R.STATE_GROUPS + self.R.PLAIN_GROUPS for w in g[0]}
        for w in self.states + self.plain:
            self.assertNotEqual(bool(reached[w]), w in listed, "%s is %s and %s" % (w, "reached" if reached[w] else "not reached",
                                                                                   "has a reason" if w in listed else "has none"))
        self.assertEqual(len([w for w in self.states if reached[w]]) + len([w for w in self.states if w in listed]), 190)

    def test_the_reserved_state_is_named_reserved(self):
        kinds = {w: g[1] for g in self.R.STATE_GROUPS for w in g[0]}
        self.assertEqual(kinds["unverified:sign-in"], "reserved")
        for g in self.R.STATE_GROUPS + self.R.PLAIN_GROUPS:
            self.assertIn(g[1], ("reserved", "cannot", "deferred"))
            self.assertGreater(len(g[2]), 40, "a reason is a sentence")


    def test_a_state_named_only_in_prose_is_not_reached(self):
        # `start-timeout` is in the help text of a few cases (`iris_serve`'s own description) and no result carries it. The test used to name `refused:login` here; P8-40's `sec-signin-*` cases
        # reach that state through a sandbox copy of a remote profile file, so the example had to move to a word that is still only prose
        reached, mentioned, _ = self.report.reach(["start-timeout", "fail:occluded"])
        self.assertEqual(reached["start-timeout"], [])
        self.assertTrue(mentioned["start-timeout"])
        self.assertTrue(reached["fail:occluded"])

    def test_the_equality_scan_parses_a_text_once_and_follows_the_text_it_is_given(self):
        """`compared_for_equality` is asked about hundreds of constants: each distinct source text is parsed once, and a
        changed text under the same file name is a new answer (the cache is keyed on the text, never on the name)."""
        scan = self.report._equality_comparisons
        before = "LIMIT = 3\nif depth == LIMIT:\n    pass\nif depth > OTHER:\n    pass\n"
        after = before.replace("depth == LIMIT", "depth == 3")
        self.assertEqual(self.report.compared_for_equality("LIMIT", {"m.py": before}), [("m.py", 2)])
        misses = scan.cache_info().misses
        for name in ("LIMIT", "OTHER", "depth"):
            self.report.compared_for_equality(name, {"m.py": before})
        self.assertEqual(scan.cache_info().misses, misses, "the same text was parsed again")
        self.assertEqual(self.report.compared_for_equality("OTHER", {"m.py": before}), [], "an ordering is a bound, not a hit")
        self.assertEqual(self.report.compared_for_equality("LIMIT", {"m.py": after}), [], "the edited text kept the old answer")
        self.assertEqual(self.report.compared_for_equality("depth", {"m.py": after}), [("m.py", 2)])

    def test_the_pair_table_is_the_31_adjacent_pairs_in_order(self):
        pairs = self.G.build_pair_table()
        self.assertEqual(len(pairs), 31)
        self.assertEqual([p["higher"] for p in pairs], self.order[:-1])
        self.assertEqual([p["lower"] for p in pairs], self.order[1:])
        self.assertEqual({p["status"] for p in pairs}, {"planted", "unplantable"}, "a pair is planted or named as impossible with a reason, none is left deferred")
        for p in pairs:
            self.assertTrue(p["note"], "pair %d has no written reason or note" % p["index"])
            if p["status"] == "planted":
                self.assertTrue(p["cases"] and p["controls"], "pair %d is planted with no case or no control" % p["index"])
        # the two pairs that involve `pass` or the bare `unreachable` cannot be planted, and say so
        by = {p["index"]: p for p in pairs}
        self.assertEqual((by[0]["status"], by[30]["status"]), ("unplantable", "unplantable"))
        self.assertEqual(self.G.ARM_ORDER, self.order, "the generator's copy of ARM_ORDER is the contract's")

    @staticmethod
    def golden_stdout(cid):
        import glob     # a pair's case can be owned by another row than P8-30 (batch 3: a `stay` profile case is P8-32's)
        with open(glob.glob(os.path.join(REPO, "conformance", "goldens", "*", cid + ".json"))[0], encoding="utf-8") as fh:
            return json.load(fh)["observed"]["stdout"]

    def test_every_planted_pair_reads_its_winner_and_its_control_reads_what_the_table_says(self):
        pairs = [p for p in self.G.build_pair_table() if p["status"] == "planted"]
        self.assertEqual(len(pairs), 20, "31 pairs: 20 planted and 11 that cannot be (pairs 16, 21 and 23 were reclassified, 28 and 29 planted, in review round 1)")
        for p in pairs:
            self.assertEqual(p["winner"], p["higher"], "pair %d" % p["index"])
            self.assertEqual(p["control_reads"], p["lower"], "the control of pair %d reads the pair's LOWER arm, never a blindness twin" % p["index"])
            for cid in p["cases"]:
                golden = self.golden_stdout(cid)
                self.assertEqual(golden["arm"], p["winner"], "%s: pair %d" % (cid, p["index"]))
            for cid in p["controls"]:
                golden = self.golden_stdout(cid)
                self.assertEqual(golden["arm"], p["lower"], "%s: the control of pair %d" % (cid, p["index"]))


    def test_CONTROL_a_case_with_no_owner_row_or_an_unlisted_tag_is_a_problem(self):
        # The planted cases sit on top of the REAL ones: the check also names a closed row whose listed tag no case
        # carries, so against the planted five alone every closed row with a `Cases:` line would add a problem of its
        # own (P8-13's flip did) and the count would measure the map, not the four plants.
        cases = dict(self.report.case_files())
        cases.update({"x1": {"owner": "P8-99", "tag": "a", "path": "/x/P8-99/x1.json"},
                      "x2": {"owner": "P8-30", "tag": "no-such-tag", "path": "/x/P8-30/x2.json"},
                      "x3": {"owner": "P8-30", "tag": None, "path": "/x/P8-30/x3.json"},
                      "x4": {"owner": "P8-30", "tag": "arm-pairs", "path": "/x/P8-22/x4.json"},
                      "ok": {"owner": "P8-30", "tag": "arm-pairs", "path": "/x/P8-30/ok.json"}})
        probs = self.report.tag_problems(cases)
        self.assertEqual(len(probs), 4, probs)
        self.assertTrue(any("no row of the map" in p for p in probs))
        self.assertTrue(any("does not list" in p for p in probs))
        self.assertTrue(any("no tag" in p for p in probs))
        self.assertTrue(any("filed under" in p for p in probs))

    def test_every_case_file_has_one_owner_and_a_tag_its_row_lists(self):
        cases = self.report.case_files()
        self.assertGreater(len(cases), 1000)
        self.assertEqual(self.report.tag_problems(cases), [])
        rows = self.report.map_rows()
        for cid, c in cases.items():
            self.assertIn(c["owner"], rows, cid)
            self.assertEqual(os.path.basename(os.path.dirname(c["path"])), c["owner"], cid)

    def test_the_map_row_glyphs_are_untouched_by_the_tag_lines(self):
        rows = self.report.map_rows()
        # a settled row, not this one: P8-12's own glyph flips to `x` in the PR that closes it (the coordinator flips it at PR time), and a test that pinned it open broke that flip
        self.assertEqual(rows["P8-11"]["glyph"], "x")
        self.assertEqual(rows["P8-23"]["glyph"], "?")

    def test_the_tag_report_counts_every_case_once(self):
        text = self.report.tags_markdown()
        total = len(self.report.case_files())
        self.assertIn("**all** | **%d**" % total, text)
        rows = [ln for ln in text.split("## Cases per owning row")[1].splitlines() if ln.startswith("| P8-")]
        self.assertEqual(sum(int(r.split("|")[2]) for r in rows), total)

    # ---- review round 1 -------------------------------------------------------------------------------------------------------------------------
    def reached(self):
        return self.report.reach(self.states + self.plain, self.report.uncredited(self.report.case_files()))[0]

    def test_pairs_28_and_29_are_planted_each_with_a_control_that_reads_the_lower_arm(self):
        by = {p["index"]: p for p in self.G.build_pair_table()}
        self.assertEqual((by[28]["status"], by[29]["status"]), ("planted", "planted"))
        self.assertEqual((by[28]["cases"], by[29]["cases"]), (["st-pair-28-unmeasured"], ["st-pair-29-no-baseline"]))
        self.assertEqual(self.golden_stdout("st-pair-28-unmeasured")["arm"], "unverified:unmeasured")
        self.assertEqual(self.golden_stdout("st-twin-no-baseline")["arm"], "unverified:no-baseline")
        self.assertEqual(self.golden_stdout("st-pair-29-no-baseline")["arm"], "unverified:no-baseline")
        self.assertEqual(self.golden_stdout("st-twin-hover-plain")["arm"], "unverifiable:hover")

    def test_the_two_pair_pages_animate_only_on_their_first_mount(self):
        for name in ("nb.html", "nb28.html", "nb29.html"):
            self.assertIn("sessionStorage.getItem('seen')", self.G.PAGES[name], name)
        self.assertIn("location.hash!=='#plain'", self.G.PAGES["nb29.html"], "`#plain` turns the first-mount animation off for the hover control")
        self.assertEqual(self.G.PAGES["nb.html"].count("<script>"), 1)


    def test_CONTROL_a_pair_marked_cannot_because_an_arm_is_unreached_fails_when_a_golden_reaches_it(self):
        reached = self.reached()
        self.assertTrue(reached["unverifiable:hover"], "st-vt-hover-aim-05 reaches the hover arm with no device")
        pairs = self.G.build_pair_table()
        by = {p["index"]: p for p in pairs}
        # pair 29's OLD claim: the hover arm needs a device, so no case reaches it
        old29 = dict(by[29], status="unplantable", cls="unreached", cls_args=["unverifiable:hover"], note="old claim", cases=[], controls=[], evidence=[])
        probs = self.report.pair_problems([old29], self.report.case_files(), reached)
        self.assertTrue([p for p in probs if "contradicted" in p and "unverifiable:hover" in p], probs)
        # an unreached arm that really is unreached passes
        ok = dict(by[4])
        self.assertEqual(self.report.pair_problems([ok], self.report.case_files(), reached), [])


    #: a source with the shapes a seam edit is judged against: module-level constants, a local, a guard, a string, a dict constant, a CDP call and a comparison
    FAKE_SRC = (
        "import time\n"
        "USE_TIMEOUT = 300.0\n"
        "MAX_DEPTH = 64\n"
        "DEFAULT_BYTE_BUDGET = 48 * 1024 * 1024\n"
        'FINISH_BOUND_S = {"stop": 20.0,\n'
        '                  "wrap": 10.0}\n'
        'GIF_RULE = "MAP * ~NOTFOUND"\n'
        "lower_bound = 5\n"
        "if time.time() > MAX_DEPTH:\n"
        "    raise ValueError()\n"
        "\n"
        "def run(timeout=None, b=None, m=None, seconds=1, delay=2, a=1, c=1):\n"
        "    limit = timeout if timeout is not None else seconds * 2.0 + 60.0\n"
        "    frames = gif_frame_count(seconds, delay)\n"
        "    ok = a == c\n"
        '    b.call("Page.captureScreenshot", {}, 1)\n'
        '    if m == "Page.other":\n'
        "        pass\n"
        "    film = cam.finish(m)\n"
        "\n"
        "class K:\n"
        "    def f(self):\n"
        "        self.timeout = 30\n"
        "        timeout = 30\n")

    def kind(self, old, new, kind):
        return self.report.schema.edit_kind_problem({"iris/a.py": [[old, new]]}, kind, read=lambda rel: self.FAKE_SRC)

    def test_a_seam_case_declares_its_kind_and_the_edit_is_read_against_it(self):
        self.assertIsNone(self.kind("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0", "constant"))
        self.assertIsNone(self.kind("USE_TIMEOUT = 300.0", "USE_TIMEOUT = -1000.0", "constant"))
        self.assertIsNone(self.kind("DEFAULT_BYTE_BUDGET = 48 * 1024 * 1024", "DEFAULT_BYTE_BUDGET = 1024", "constant"))
        self.assertIsNone(self.kind("MAX_DEPTH = 64", "MAX_DEPTH = 1", "constant"))
        # the first line of a multi-line dict: the statement is the unit, and the AST comparison covers it
        self.assertIsNone(self.kind('FINISH_BOUND_S = {"stop": 20.0,', 'FINISH_BOUND_S = {"stop": 0.0,', "constant"))
        self.assertIsNone(self.kind('b.call("Page.captureScreenshot", {}, 1)', 'b.call("Page.captureScreenshotNo", {}, 1)', "cdp-rename"))
        self.assertIsNone(self.kind("    if x:", "    if True:", "forced"))

    def test_CONTROL_a_constant_is_one_module_level_upper_case_number_given_another_of_the_same_type(self):
        refused = {
            "a local variable computed from an expression (the cut pass's limit)": ("limit = timeout if timeout is not None else seconds * 2.0 + 60.0", "limit = 1.0"),
            "the same local with its indent": ("    limit = timeout if timeout is not None else seconds * 2.0 + 60.0", "    limit = 1.0"),
            "an attribute assigned in a method (a substring of `self.timeout = 30`)": ("timeout = 30", "timeout = 1"),
            "a deleted guard (a multi-line old)": ("MAX_DEPTH = 64\nif time.time() > MAX_DEPTH:\n    raise ValueError()", "MAX_DEPTH = 64"),
            "injected code on a second line": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 300.0\n[][0]"),
            "injected code on the same line": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 300.0; 1/0"),
            "a number that raises when the module loads": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 1/0"),
            "a number that is infinity": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 1e999"),
            "a string swap": ('GIF_RULE = "MAP * ~NOTFOUND"', 'GIF_RULE = "x"'),
            "a number given to a string constant": ('GIF_RULE = "MAP * ~NOTFOUND"', "GIF_RULE = 1"),
            "a forged value of a call": ("frames = gif_frame_count(seconds, delay)", 'frames = "x"'),
            "a forged number of a call": ("frames = gif_frame_count(seconds, delay)", "frames = 3"),
            "a forged boolean": ("ok = a == c", "ok = 1"),
            "a two-line edit": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0\nMAX_DEPTH = 1"),
            "a lowercase name": ("lower_bound = 5", "lower_bound = 6"),
            "a type change (a float to an int)": ("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2"),
            "a name on the right": ("MAX_DEPTH = 64", "MAX_DEPTH = USE_TIMEOUT"),
            "a dict that changes its keys": ('FINISH_BOUND_S = {"stop": 20.0,', 'FINISH_BOUND_S = {"halt": 0.0,'),
            "a dict value that changes type": ('FINISH_BOUND_S = {"stop": 20.0,', 'FINISH_BOUND_S = {"stop": 0,'),
            "a renamed constant": ("MAX_DEPTH = 64", "MIN_DEPTH = 1"),
            "a text that is not in the source": ("NO_SUCH = 1", "NO_SUCH = 2"),
            "a rewritten condition": ("    if x:", "    if True:"),
        }
        for why, (old, new) in refused.items():
            self.assertTrue(self.kind(old, new, "constant"), why)
        # the source is the judge: the same text that is a constant here is a local there
        local = "def f():\n    USE_TIMEOUT = 300.0\n"
        self.assertTrue(self.report.schema.edit_kind_problem({"iris/a.py": [["    USE_TIMEOUT = 300.0", "    USE_TIMEOUT = 2.0"]]}, "constant", read=lambda rel: local))
        self.assertTrue(self.report.schema.edit_kind_problem({"iris/a.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "constant", read=lambda rel: "USE_TIMEOUT = 300.0\nUSE_TIMEOUT = 300.0\n"),
                        "an old that occurs twice is not one swap")
        self.assertTrue(self.report.schema.edit_kind_problem({"iris/a.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "constant", read=lambda rel: None), "an unreadable file is a problem")
        # one pair only: two single swaps are two constants
        two = {"iris/a.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"], ["MAX_DEPTH = 64", "MAX_DEPTH = 1"]]}
        self.assertIn("ONE swap", self.report.schema.edit_kind_problem(two, "constant", read=lambda rel: self.FAKE_SRC))

    def test_CONTROL_a_cdp_rename_changes_one_command_name_to_name_no_and_nothing_else(self):
        call = 'b.call("Page.captureScreenshot", {}, 1)'
        refused = {
            "a comparison with the command's name renamed": ('if m == "Page.other":', 'if m == "Page.otherNo":'),
            "a rename that also changes an argument": (call, 'b.call("Page.captureScreenshotNo", {}, 2)'),
            "a rename to another name": (call, 'b.call("Page.somethingElse", {}, 1)'),
            "a call that is not a CDP command": ("film = cam.finish(m)", "film = cam.finish_no(m)"),
            "a method call renamed": (call, 'b.call_no("Page.captureScreenshot", {}, 1)'),
            "a guard turned off": ("    if m", "    if True"),
        }
        for why, (old, new) in refused.items():
            self.assertTrue(self.kind(old, new, "cdp-rename"), why)
        self.assertTrue(self.kind("USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0", "cdp-rename"), "a constant is not a rename")
        self.assertTrue(self.kind(call, 'b.call("Page.captureScreenshotNo", {}, 1)', "weird"))
        self.assertTrue(self.kind(call, 'b.call("Page.captureScreenshotNo", {}, 1)', None))

    def test_the_schema_refuses_an_edit_with_no_kind_or_the_wrong_one(self):
        base = {"id": "x", "face": "cli", "install": {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}}}
        with self.assertRaises(self.report.schema.CaseRefused) as ctx:
            self.report.schema._check_install(base, "x")
        self.assertIn("kind", str(ctx.exception))
        for kind in ("forced", "constant"):
            self.report.schema._check_install(dict(base, install=dict(base["install"], kind=kind)), "x")
        with self.assertRaises(self.report.schema.CaseRefused):
            self.report.schema._check_install(dict(base, install=dict(base["install"], kind="cdp-rename")), "x")


    def test_a_state_held_only_by_a_forced_case_is_not_reached_and_the_report_says_which_case(self):
        cases = self.report.case_files()
        skip = self.report.uncredited(cases)
        reached, _, forced = self.report.reach(self.states + self.plain, skip)
        for state in ("unverified:gif-failed", "unverified:gif-output", "unverified:live-take-lost", "unverified:live-take-failed", "refused:busy"):
            self.assertEqual(reached[state], [], state)
            self.assertTrue(forced[state], "%s is held by a forced case, listed apart" % state)
            self.assertTrue(all(c in skip for c in forced[state]))
        text = self.report.coverage_markdown()
        self.assertIn("held only by FORCED seam case(s), not credited: `st-cli-cut-gif-encoder-not-asked-in-rgb444`", text)
        self.assertIn("## Seam cases", text)

    def test_the_states_the_forced_cases_used_to_credit_are_reached_by_a_constant_or_a_rename(self):
        reached = self.reached()
        cases = self.report.case_files()
        for state, case in (("unverified:cut-timeout", "st-cli-cut-gif-pass-outlasts-its-limit"),
                            ("refused:gif-monitor-overflow", "st-cli-cut-gif-monitor-buffer-too-small"),
                            ("unverified:encoder", "st-cli-record-the-write-out-bound-runs-out"),
                            ("unverified:container", "st-cli-record-the-box-tree-nests-deeper-than-allowed"),
                            ("unverified:record", "st-cli-record-the-screencast-is-refused"),
                            ("unverified:look", "st-mcp-seam-look-cannot-compose-the-overlay")):
            self.assertIn(case, reached[state], state)
            self.assertIn(cases[case]["install"]["kind"], ("constant", "cdp-rename"), case)

    def test_the_two_states_round_2_took_back_are_held_by_forced_cases_with_a_reason_and_cut_timeout_by_a_named_constant(self):
        cases = self.report.case_files()
        skip = self.report.uncredited(cases)
        reached, _, forced = self.report.reach(self.states + self.plain, skip)
        for cid in ("st-cli-cut-chrome-pass-outlasts-its-limit", "st-cli-cut-gif-blackhole-rule-is-not-the-expected-one"):
            self.assertEqual(cases[cid]["install"]["kind"], "forced", cid)
            self.assertIn(cid, skip)
        self.assertEqual(reached["unverified:gif-network"], [], "no credited case reaches it")
        self.assertTrue(forced["unverified:gif-network"])
        self.assertTrue([g for g in self.R.STATE_GROUPS if "unverified:gif-network" in g[0] and g[1] == "cannot"], "a written reason")
        self.assertEqual(reached["unverified:cut-timeout"], ["st-cli-cut-gif-pass-outlasts-its-limit"])
        self.assertEqual(cases["st-cli-cut-gif-pass-outlasts-its-limit"]["install"]["kind"], "constant")
        self.assertEqual(self.report.constant_name(cases["st-cli-cut-gif-pass-outlasts-its-limit"]["install"]["edit"]), "GIF_TIMEOUT_BASE_S")
        n_reached = len([x for x in self.states if reached[x]])
        self.assertIn("**%d of 190 reached**" % n_reached, self.report.coverage_markdown())


    def test_the_full_id_list_of_every_state_is_in_the_json_beside_the_report(self):
        doc = json.loads(self.report.coverage_json())
        reached = self.reached()
        self.assertEqual({w: v["reached_by"] for w, v in doc["colon_states"].items()}, {w: reached[w] for w in self.states})
        self.assertGreater(len(doc["colon_states"]["fail:blank"]["reached_by"]), self.report.SHOWN, "a state the markdown cuts at ten is whole here")
        text = self.report.coverage_markdown()
        self.assertIn("all %d ids are in `COVERAGE-P8-12.json`" % len(doc["colon_states"]["fail:blank"]["reached_by"]), text)
        self.assertEqual(len(doc["pairs"]), 31)

    def test_CONTROL_a_closed_row_or_a_row_through_p8_12_that_lists_a_tag_with_no_case_is_a_problem(self):
        real = self.report.map_rows
        try:
            self.report.map_rows = lambda: {"P8-11": {"glyph": "x", "tags": {"a-tag-with-no-case"}, "title": "t"},
                                            "P8-12": {"glyph": " ", "tags": {"another-with-no-case"}, "title": "t"},
                                            "P8-60": {"glyph": "x", "tags": {"closed-with-no-case"}, "title": "t"},
                                            "P8-61": {"glyph": " ", "tags": {"open-and-later"}, "title": "t"}}
            probs = self.report.tag_problems({})
        finally:
            self.report.map_rows = real
        self.assertTrue([p for p in probs if "P8-11" in p and "a-tag-with-no-case" in p], probs)
        self.assertTrue([p for p in probs if "P8-12" in p and "another-with-no-case" in p], probs)
        self.assertTrue([p for p in probs if "P8-60" in p and "closed-with-no-case" in p], probs)
        self.assertFalse([p for p in probs if "open-and-later" in p], "an open row after P8-12 keeps the batch-2 reason")


class TestTheGifTimeoutMaskIsBounded(unittest.TestCase):
    """P8-13 folds in the P8-12 review LOW 1: `gif-timeout-numbers` frees the limit and the frame count of the GIF pass's
    `unverified:cut-timeout` only for the three pairs a take of 34 to 36 frames prints (limit -1000 + 0.75 a frame, `%.0f`)."""

    def _read(self, limit, frames):
        reason = "the GIF pass did not finish within %s s (%s frames)" % (limit, frames)
        return compare.normalise({"stdout": {"reason": reason}}, (), schema.load_allowed())["stdout"]["reason"]

    def test_the_three_pairs_a_take_can_print_read_equal(self):
        want = self._read(-974, 35)
        self.assertEqual(want, "the GIF pass did not finish within <limit> s (<frames> frames)")
        for limit, frames in ((-974, 34), (-974, 35), (-973, 36)):
            self.assertEqual(self._read(limit, frames), want, (limit, frames))


    def test_a_limit_or_a_count_that_is_not_one_of_them_reads_different(self):
        want = self._read(-974, 35)
        for limit, frames in ((60, 35), (-1000, 35), (-974, 999), (-973, 34), (-974, 36), (-973, 35), (-975, 33),
                              ("-974.0", 35)):
            self.assertNotEqual(self._read(limit, frames), want, (limit, frames))

    def test_the_prose_the_unit_and_the_state_stay_exact(self):
        entries = schema.load_allowed()
        for text in ("the GIF pass did not finish within -974 ms (35 frames)", "the GIF pass did not finish within -974 s (35 frame)",
                     "the GIF pass did not finish within  -974 s (35 frames)"):
            out = compare.normalise({"stdout": {"reason": text}}, (), entries)["stdout"]["reason"]
            self.assertEqual(out, text)
        # the words around the numbers are kept, so a changed word still reads different from the golden's
        out = compare.normalise({"stdout": {"reason": "the gif pass did not finish within -974 s (35 frames)"}}, (), entries)["stdout"]["reason"]
        self.assertNotEqual(out, self._read(-974, 35))


class TestTheP813Cases(unittest.TestCase):
    """The clock-seam and registry-version cases of P8-13 (`conformance/tools/gen_clock_cases.py`)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gen_clock_cases", os.path.join(REPO, "conformance", "tools", "gen_clock_cases.py"))
        cls.gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gen)
        cls.cases = {c["id"]: c for c in cls.gen.build()}

    def test_the_case_files_are_what_the_table_writes(self):
        self.assertEqual(self.gen.main(["--check"]), 0)


    def test_every_armed_case_runs_a_stub_that_records_an_exec_and_forbids_its_trace(self):
        armed = {i: c for i, c in self.cases.items() if i.startswith("clk-armed-")}
        self.assertEqual(sorted(armed), ["clk-armed-observe-spawns-nothing", "clk-armed-session-open-spawns-nothing",
                                         "clk-armed-shoot-spawns-nothing"])
        for cid, c in armed.items():
            self.assertEqual(c["env"]["IRIS_CHROME"], "$TMP/stub/chrome", cid)
            self.assertIn("$TMP/stub/spawned", c["files"]["forbid"], cid)
            self.assertIn("spawned >> $TMP/stub/spawned", c["state"]["files"]["$TMP/stub/chrome"], cid)
            golden = json.load(open(os.path.join(REPO, "conformance", "goldens", "P8-13", cid + ".json"), encoding="utf-8"))["observed"]
            self.assertEqual(golden["stdout"]["arm"], "refused:test-clock", cid)
            self.assertEqual(golden["files"]["forbid:spawned"], {"present": False}, cid)

    def test_every_refusal_case_leaves_the_file_and_the_stranger_alone(self):
        refusals = [i for i in self.cases if i.startswith("reg-version-") and ("refused" in i or "corrupt" in i) and "doctor" not in i
                    and "servers" not in i]
        self.assertGreaterEqual(len(refusals), 8)
        for cid in refusals + ["reg-version-two-is-refused-servers"]:
            golden = json.load(open(os.path.join(REPO, "conformance", "goldens", "P8-13", cid + ".json"), encoding="utf-8"))["observed"]
            self.assertTrue(golden["files"]["snapshot:root"]["same"], cid)
            self.assertEqual(golden["processes"]["stranger"], {"alive": True, "identity_intact": True, "responsive": True, "running": True}, cid)

    def test_a_refused_file_still_holds_the_canary_record_the_reaper_would_have_dropped(self):
        for cid in ("reg-version-two-is-refused-sessions", "reg-version-far-future-is-refused-sessions", "reg-version-two-is-refused-close",
                    "reg-version-two-is-refused-down", "reg-version-string-is-corrupt"):
            golden = json.load(open(os.path.join(REPO, "conformance", "goldens", "P8-13", cid + ".json"), encoding="utf-8"))["observed"]
            sessions = golden["files"]["registry"]["json"]["sessions"]
            self.assertEqual(sorted(sessions), ["s4242", "s4243"], cid)

    def test_a_file_iris_writes_carries_the_version_and_a_legacy_one_read_does_not(self):
        def reg(cid):
            return json.load(open(os.path.join(REPO, "conformance", "goldens", "P8-13", cid + ".json"), encoding="utf-8"))[
                "observed"]["files"]["registry"]["json"]
        self.assertEqual(reg("reg-first-write-stamps-the-version")["version"], 1)
        self.assertEqual(reg("reg-version-one-is-kept")["version"], 1)
        self.assertNotIn("version", reg("reg-legacy-file-is-read-unchanged"))
        self.assertEqual(sorted(reg("reg-first-write-stamps-the-version")["sessions"]), ["s4242"])


class TestRestampGoldens(unittest.TestCase):
    """`conformance/tools/restamp_goldens.py` (P8-13) moves one header value and nothing else."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("restamp_goldens", os.path.join(REPO, "conformance", "tools", "restamp_goldens.py"))
        cls.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tool)

    def _golden(self, stamp):
        doc = {"case_sha256": "c" * 64, "format": 1, "id": "x", "owner": "P8-13",
               "observed": {"exit": 0, "stdout": {"n": [1, 2.5, "a\u00e9"]}},
               "recorded_with": {"browser_build": None, "frozen_commit": "f" * 40, "impl": "bin/iris", "iris_tree_sha256": stamp,
                                 "iris_version": "0.3.0.dev0"}}
        path = os.path.join(tempfile.mkdtemp(prefix="iris-restamp-test-"), "x.json")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), ignore_errors=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.tool.render(doc))
        return path, doc

    def test_only_the_stamp_changes(self):
        path, doc = self._golden("a" * 64)
        self.assertEqual(self.tool.restamp(path, "b" * 64, write=True), "a" * 64)
        new = json.load(open(path, encoding="utf-8"))
        want = json.loads(json.dumps(doc))
        want["recorded_with"]["iris_tree_sha256"] = "b" * 64
        self.assertEqual(new, want)
        self.assertEqual(open(path, encoding="utf-8").read(), self.tool.render(want))

    def test_a_golden_that_already_has_the_stamp_is_not_touched(self):
        path, _ = self._golden("b" * 64)
        before = os.stat(path).st_mtime_ns
        self.assertIsNone(self.tool.restamp(path, "b" * 64, write=True))
        self.assertEqual(os.stat(path).st_mtime_ns, before)

    def test_check_mode_writes_nothing(self):
        path, _ = self._golden("a" * 64)
        before = open(path, encoding="utf-8").read()
        self.assertEqual(self.tool.restamp(path, "b" * 64, write=False), "a" * 64)
        self.assertEqual(open(path, encoding="utf-8").read(), before)

    def test_a_file_not_in_the_form_record_writes_is_refused(self):
        path, doc = self._golden("a" * 64)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        with self.assertRaises(SystemExit):
            self.tool.restamp(path, "b" * 64, write=True)


class TestTheTlsFixtureExtension(unittest.TestCase):
    """P8-32: `fixture.tls` makes the page server speak TLS with a certificate the harness makes with the `openssl` tool (required: these tests fail,
    never skip, without it), `$FIXTURE_CA` names the file that trusts it, and `SSL_CERT_FILE` / `SSL_CERT_DIR` are the two variables that are not
    `IRIS_*` a case may set (`schema.TRUST_ENV`)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tls-fixture-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tool = os.path.join(self.tmp, "tool.py")
        with open(self.tool, "w") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, socket, ssl, sys, urllib.parse\n"
                     "u = urllib.parse.urlparse(sys.argv[1])\n"
                     "ctx = ssl.create_default_context(cafile=sys.argv[2])\n"
                     "try:\n"
                     "    with socket.create_connection((u.hostname, u.port), 5) as s:\n"
                     "        with ctx.wrap_socket(s, server_hostname=u.hostname):\n"
                     "            print(json.dumps({'ok': True}))\n"
                     "except ssl.SSLError as e:\n"
                     "    print(json.dumps({'ok': False, 'why': str(e)}))\n")
        os.chmod(self.tool, os.stat(self.tool).st_mode | stat.S_IXUSR)

    def _ask(self, flavour, url):
        c = case(argv=[url, "$FIXTURE_CA"], parse={"stdout": "json"}, fixture={"files": {"p.html": "<p>x</p>"}, "tls": flavour})
        r = execute.run_case(c, self.tool)
        self.assertIsNone(r["failure"], r["failure"])
        return r["observed"]["stdout"]

    def test_each_flavour_is_the_certificate_it_is_named_for(self):
        self.assertEqual(self._ask("healthy", "$FIXTURE_URL/p.html"), {"ok": True}, "the CA in $FIXTURE_CA vouches for the healthy server")
        self.assertEqual(self._ask("selfsigned", "$FIXTURE_URL/p.html"), {"ok": True}, "the self-signed certificate is its own $FIXTURE_CA")
        self.assertIn("certificate has expired", self._ask("expired", "$FIXTURE_URL/p.html")["why"])
        self.assertIn("IP address mismatch", self._ask("wrongname", "$FIXTURE_URL/p.html")["why"])
        self.assertIn("Hostname mismatch", self._ask("wrongname", "https://localhost:$FIXTURE_PORT/p.html")["why"])

    def test_the_url_is_https_and_a_plain_fixture_still_says_http(self):
        c = case(argv=["$FIXTURE_URL"], parse={"stdout": "text"}, fixture={"files": {"p.html": "<p>x</p>"}, "tls": "healthy"})
        r = execute.run_case(c, "/bin/echo")
        self.assertTrue(r["observed"]["stdout"].startswith("https://127.0.0.1:"), r["observed"]["stdout"])
        c = case(argv=["$FIXTURE_URL"], parse={"stdout": "text"}, fixture={"files": {"p.html": "<p>x</p>"}})
        r = execute.run_case(c, "/bin/echo")
        self.assertTrue(r["observed"]["stdout"].startswith("http://127.0.0.1:"), r["observed"]["stdout"])

    def test_CONTROL_an_unknown_flavour_and_a_ca_with_no_tls_fixture_are_refused(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            case(fixture={"files": {"p.html": "x"}, "tls": "trusted-by-everyone"})
        self.assertEqual(cm.exception.code, "bad-case")
        c = case(argv=["$FIXTURE_CA"], fixture={"files": {"p.html": "x"}})
        r = execute.run_case(c, "/bin/echo")
        self.assertEqual((r["failure"] or {}).get("code"), "unknown-placeholder", r)

    def test_the_two_trust_variables_are_the_only_non_iris_ones_a_case_may_set(self):
        for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            self.assertEqual(case(env={name: "/x"})["env"], {name: "/x"})
        for name in ("HTTPS_PROXY", "LD_PRELOAD", "SSL_KEYLOGFILE", "HOME", "PATH"):
            with self.assertRaises(schema.CaseRefused, msg=name):
                case(env={name: "/x"})


class TestTheFixedPortFixture(unittest.TestCase):
    """C-36 round 3: `fixture.port` binds the page server to ONE loopback port (a shipped profile's own, so a case can have it answered instead of
    leaning on how this box treats a closed port: on the WSL2 box a closed loopback port TIMES OUT, elsewhere it is refused). A port that is held is
    the case's failure by name, never another port."""

    def _free_port(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_the_server_answers_on_the_port_the_case_names(self):
        port = self._free_port()
        c = case(argv=["$FIXTURE_PORT"], parse={"stdout": "text"}, fixture={"port": port, "files": {"p.html": "<p>x</p>"}})
        r = execute.run_case(c, "/bin/echo")
        self.assertIsNone(r["failure"], r["failure"])
        self.assertEqual(r["observed"]["stdout"].strip(), str(port), "$FIXTURE_PORT is the port the case named, not another")

    def test_the_real_server_is_on_that_port(self):
        port = self._free_port()
        priv = execute.Private(case(), None)
        self.addCleanup(priv.cleanup)
        priv.start_fixture({"p.html": "<p>x</p>"}, None, None, None, port)
        self.assertEqual(priv.fixture_port, port)
        with socket.create_connection(("127.0.0.1", port), 5):
            pass

    def test_CONTROL_a_port_that_is_held_fails_the_case_by_name(self):
        held = socket.socket()
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        self.addCleanup(held.close)
        c = case(argv=["$FIXTURE_PORT"], parse={"stdout": "text"}, fixture={"port": held.getsockname()[1], "files": {"p.html": "<p>x</p>"}})
        from conformance.servers.fixture_proc import FixtureError
        # `run_case` lets it out: the harness's own entry reports it as `harness-error` and the case FAILS (it is never skipped, and never given another port)
        with self.assertRaises(FixtureError) as cm:
            execute.run_case(c, "/bin/echo")
        self.assertIn("exited with 1 before it wrote its portfile", str(cm.exception))

    # round 4: `fixture.port` held only 127.0.0.1, and Chrome resolves `localhost` to ::1 first: a stranger listening on [::1]:PORT answered a page the case
    # believed its own server served. The fixture now holds the port on ::1 as well (bound, never listening: a connect there is refused at once), and a stranger
    # already on it is the case's failure by name.
    def _v6_listener(self, port=0):
        s = socket.socket(socket.AF_INET6)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("::1", port))
        except OSError as e:
            s.close()
            self.fail("this test needs IPv6 loopback on the box (it never skips): %s" % e)
        s.listen(1)
        self.addCleanup(s.close)
        return s

    def test_CONTROL_a_stranger_on_the_same_port_of_the_ipv6_loopback_fails_the_case_by_name(self):
        port = self._free_port()
        self._v6_listener(port)
        c = case(argv=["$FIXTURE_PORT"], parse={"stdout": "text"}, fixture={"port": port, "files": {"p.html": "<p>x</p>"}})
        from conformance.servers.fixture_proc import FixtureError
        with self.assertRaises(FixtureError) as cm:
            execute.run_case(c, "/bin/echo")
        self.assertIn("[::1]:%d" % port, str(cm.exception))
        self.assertIn("fixture.port", str(cm.exception))

    def test_the_fixture_holds_the_port_on_the_ipv6_loopback_and_serves_nothing_there(self):
        port = self._free_port()
        priv = execute.Private(case(), None)
        self.addCleanup(priv.cleanup)
        priv.start_fixture({"p.html": "<p>x</p>"}, None, None, None, port)
        probe = socket.socket(socket.AF_INET6)
        self.addCleanup(probe.close)
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        with self.assertRaises(OSError) as cm:
            probe.bind(("::1", port))
        self.assertEqual(cm.exception.errno, errno.EADDRINUSE, "the fixture holds [::1]:%d, so no stranger can take it mid-run" % port)
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("::1", port), 2)

    def test_CONTROL_only_an_integer_from_1024_to_65535_is_a_port(self):
        self.assertEqual(case(fixture={"port": 8123, "files": {"p.html": "x"}})["fixture"]["port"], 8123)
        for bad in (80, 1023, 65536, "8123", 8123.0, True, None, -1):
            with self.assertRaises(schema.CaseRefused, msg=repr(bad)) as cm:
                case(fixture={"port": bad, "files": {"p.html": "x"}})
            self.assertEqual(cm.exception.code, "bad-case")


class TestTheSideEntryKey(unittest.TestCase):
    """P8-45: `side` runs a side entry point of C-26. The golden is the frozen module (`python3 -m iris.timeline_schema FILE...`), a replay of any other binary is handed
    `timeline validate FILE...`, and the case is a browser-free CLI case, so a golden cannot be recorded from a Rust stamp or a seam."""

    GOOD = {"files": {"$TMP/s.json": {"json": {"version": 1}}}}

    def side(self, **over):
        doc = dict(argv=["timeline", "validate", "$TMP/s.json"], parse={"stdout": "text"}, side="timeline", state=self.GOOD)
        doc.update(over)
        return case(**doc)

    def test_a_side_case_loads(self):
        self.assertEqual(self.side()["side"], "timeline")

    def test_CONTROL_a_case_without_the_key_has_none(self):
        self.assertNotIn("side", case(argv=["timeline", "validate", "$TMP/s.json"]))

    def test_the_key_is_closed_and_the_case_is_a_validator_over_files(self):
        for over in ({"side": "checks"}, {"side": True}, {"argv": ["timeline", "check"]}, {"argv": ["validate"]}, {"needs": ["browser"]},
                     {"install": {"edit": {"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}, "kind": "constant"}}):
            with self.assertRaises(schema.CaseRefused, msg=repr(over)) as cm:
                self.side(**over)
            self.assertEqual(cm.exception.code, "bad-case")


# ---------------------------------------------------------------------------
# `one-of` (the owner, 2026-12-11): a field may be exactly one of the values its entry lists, type-exact, nothing else
# ---------------------------------------------------------------------------
ONE_OF_CASE = "st-cli-cut-ok-gif"
ONE_OF_FIELD = "files.sidecar.json.gif_options.film_seconds_source"


def _one_of_text(entry):
    return "```json allowed-differences\n" + json.dumps({"format": 1, "entries": [entry]}) + "\n```\n"


def _one_of_tree(**keys):
    return {"files": {"sidecar": {"json": {"gif_options": dict(keys)}}}}


class TestOneOf(unittest.TestCase):
    ENTRY = {"id": "one-of-x", "kind": "rule", "rule": "one-of", "values": ["movie", "samples"], "fields": [ONE_OF_FIELD],
             "cases": [ONE_OF_CASE], "decision": "D-4", "row": "P8-47", "reason": "r"}

    def load(self, **over):
        entry = {k: v for k, v in dict(self.ENTRY, **over).items() if v is not None}
        return schema.parse_allowed(_one_of_text(entry))

    def make(self, ident=ONE_OF_CASE, entries=None, rule=None, field=ONE_OF_FIELD):
        entries = self.load() if entries is None else entries
        doc = {"id": ident, "face": "cli", "owner": "P8-47", "argv": ["x"], "expect": {field: rule or {"rule": "one-of"}}}
        return schema.validate_case(doc, entries), entries

    def diffs(self, g, a, **kw):
        c, entries = self.make(**kw)
        return compare.compare(c, _one_of_tree(film_seconds_source=g, other=1), a, entries)

    def tree(self, v):
        return _one_of_tree(film_seconds_source=v, other=1)

    def test_each_listed_value_reads_equal_on_either_side(self):
        c, entries = self.make()
        for g, a in itertools.product(("movie", "samples"), repeat=2):
            with self.subTest(golden=g, actual=a):
                self.assertEqual(compare.compare(c, self.tree(g), self.tree(a), entries), [])

    def test_a_value_that_is_not_listed_reads_different_on_either_side(self):
        c, entries = self.make()
        for bad in ("Movie", "movies", "movie ", " movie", "sample", "other", "", "refused:x", "0"):
            for g, a in (("movie", bad), (bad, "samples")):
                with self.subTest(golden=g, actual=a):
                    diffs = compare.compare(c, self.tree(g), self.tree(a), entries)
                    self.assertEqual([d["path"] for d in diffs], [ONE_OF_FIELD])
                    self.assertEqual(diffs[0]["rule"], "one-of")

    def test_a_different_type_reads_different_even_when_it_looks_like_a_listed_word(self):
        c, entries = self.make()
        for bad in (0, 1, 1.0, 3.5, None, True, False, ["movie"], {"movie": 1}, [], {}):
            for g, a in (("movie", bad), (bad, "samples")):
                with self.subTest(golden=g, actual=a):
                    self.assertTrue(compare.compare(c, self.tree(g), self.tree(a), entries))

    def test_a_missing_key_reads_different_on_either_side(self):
        c, entries = self.make()
        gone = _one_of_tree(other=1)
        self.assertTrue(compare.compare(c, self.tree("movie"), gone, entries))
        self.assertTrue(compare.compare(c, gone, self.tree("samples"), entries))

    def test_a_neighbour_leaf_stays_exact(self):
        c, entries = self.make()
        diffs = compare.compare(c, _one_of_tree(film_seconds_source="movie", other=1), _one_of_tree(film_seconds_source="samples", other=2),
                                entries)
        self.assertEqual([d["path"] for d in diffs], ["files.sidecar.json.gif_options.other"])

    def test_the_list_may_be_numbers_and_types_stay_exact(self):
        entries = self.load(values=[1, 2.5, "a"])
        c, _ = self.make(entries=entries)
        self.assertEqual(compare.compare(c, self.tree(1), self.tree(2.5), entries), [])
        for bad in (1.0, 2, True, "1", None):
            with self.subTest(actual=bad):
                self.assertTrue(compare.compare(c, self.tree(1), self.tree(bad), entries))

    def test_a_malformed_values_list_is_refused_at_load_with_a_named_error(self):
        bad = [None, [], "movie", {"movie": 1}, 5, ["movie", "movie"], [1, 1], ["a", "b", "a"], [{}], [[1]], [["movie"]],
               [True], [False], [None], ["pass"], ["refused:x"], ["unverified:y"], ["movie", None], [float("nan")], [float("inf")]]
        for values in bad:
            with self.subTest(values=values):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.load(values=values)
                self.assertEqual(cm.exception.code, "bad-allowed-entry")

    def test_the_malformed_list_is_refused_when_the_key_is_absent_too(self):
        entry = {k: v for k, v in self.ENTRY.items() if k != "values"}
        with self.assertRaises(schema.CaseRefused) as cm:
            schema.parse_allowed(_one_of_text(entry))
        self.assertEqual(cm.exception.code, "bad-allowed-entry")

    def test_distinct_types_of_one_looking_value_are_not_duplicates(self):
        self.assertEqual(len(self.load(values=[1, 1.0, "1"])), 1)

    def test_a_case_cannot_carry_its_own_values(self):
        with self.assertRaises(schema.CaseRefused) as cm:
            self.make(rule={"rule": "one-of", "values": ["movie", "samples", "x"]})
        self.assertEqual(cm.exception.code, "bad-rule")

    def test_the_entry_grants_only_the_case_it_names_and_only_the_leaf(self):
        entries = self.load()
        self.make(entries=entries)
        for other in ("st-cli-cut-ok-hidden-step", ONE_OF_CASE + "-2", "bt-x"):
            with self.subTest(case=other):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.make(ident=other, entries=entries)
                self.assertEqual(cm.exception.code, "unlisted-widening")
        for field in ("files.sidecar.json.gif_options.film_seconds", "files.sidecar.json.gif_options.other", "stdout.gif.cut_sha256"):
            with self.subTest(field=field):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.make(entries=entries, field=field)
                self.assertEqual(cm.exception.code, "unlisted-widening")

    def test_the_comparator_holds_the_scope_for_a_case_that_skipped_the_loader(self):
        entries = self.load()
        c, _ = self.make(entries=entries)
        stranger = dict(c, id="st-cli-cut-ok-hidden-step")
        self.assertTrue(compare.compare(stranger, self.tree("movie"), self.tree("samples"), entries))

    def test_a_one_of_on_an_exact_field_is_refused(self):
        for field in ("stdout.verdict", "stdout.state", "exit"):
            with self.subTest(field=field):
                with self.assertRaises(schema.CaseRefused) as cm:
                    self.make(entries=self.load(fields=[ONE_OF_FIELD]), field=field)
                self.assertEqual(cm.exception.code, "exact-field-weakened")


    def test_the_committed_entry_reads_a_typo_and_the_wrong_type_as_different(self):
        entries = schema.load_allowed()
        path = os.path.join(REPO, "conformance", "cases", "P8-47", ONE_OF_CASE + ".json")
        with open(path, encoding="utf-8") as fh:
            c = schema.validate_case(json.load(fh), entries)
        base = {"files": {"sidecar": {"json": {"gif_options": {"film_seconds_source": "movie"}}}}}
        for v, equal in (("samples", True), ("movie", True), ("movi", False), ("", False), ("both", False), (1, False), (None, False)):
            with self.subTest(actual=v):
                a = {"files": {"sidecar": {"json": {"gif_options": {"film_seconds_source": v}}}}}
                self.assertEqual(compare.compare(c, base, a, entries) == [], equal)
