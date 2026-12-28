"""P8-10c: the conformance REPLAYS of the real cases, in a module of their own: the rest of the harness's tests are unit controls with
stub binaries and stay in `conformance/tests/test_conformance_harness.py`. The merge gate does not run this module: `bin/gate` replays the
same cases itself through `bin/gate_replay.py`, scheduled by weight (a lane for the browser-free cases, two for the browser ones, the serial
lane alone). This is the by-hand form, one pool of `REPLAY_WORKERS`, for a person with a conformance build and a quiet box.
(Moved from `tests/` at the cutover. It replays against `$IRIS_BIN`, which must be the conformance build of the front
(`cargo build -p iris --features conformance`); with no `bin/iris` and no `$IRIS_BIN` every case is the named refusal `no-binary`.
The same replay, by owner and with a native check, is `python3 -m conformance.harness replay --front --expect-native <owner> --owner <owner>`.)

Why alone: a replay drives 500+ real cases (a real browser each for most) and compares every Exact field. Two of those fields move
with the box's load (a settle sampler that did not get the CPU answers `unverified:unsettled`; Chrome has or has not parsed a
popup's document when the act reads its title), so a replay beside five sibling workers can be red for a reason that says
nothing about the code. SPEC standing rule 6 allows exactly one answer to that: the case is quarantined BY NAME with its
evidence (`conformance/QUARANTINE.md`), counted apart and printed on every run, never retried into a pass and never normalised
into one. Running these alone is the schedule, not a softening: the comparison is the same one, and a red here is `FAIL`
(the module is not on REALTIME).

A quarantined case still runs; its result goes to stderr whatever it read, and it is in no total below.
"""
import os
import shutil
import sys
import tempfile
import unittest

from conformance.harness import execute
from conformance.harness import filmprobe
from conformance.harness import schema
from conformance.harness import suite

NO_BROWSER_LEG = os.environ.get("IRIS_CHROME") == "/nonexistent"
FFMPEG = filmprobe.ffmpeg_path()


#: Browsers a replay drives at once: one per four CPUs the process may use, from 2 to 6. Six was measured (the P8-14 soak) on a box with room for them;
#: on the 8-CPU box of 2026-12-02 six workers starve each other (cpu pressure 80 percent), which is what moved a settle sampler, a popup's title and a
#: learn budget, one different case per gate, none of them a defect. The comparison is unchanged: fewer cases at once, never a looser case.
REPLAY_WORKERS = max(2, min(6, len(os.sched_getaffinity(0)) // 4))


def replay(cases, selected, **kw):
    """`run_suite("replay")` on the real cases with the committed quarantine, and the quarantined results printed.

    The binary is the front, always: with no frozen tree there is no other binary, and a case with an `install` seam is refused
    `install-layout-unknown` unless the harness is in front mode (`python3 -m conformance.harness` turns it on the same way,
    `__main__.py`: `set_front(args.front or not frozen_present())`). Front mode is switched on for the run and put back after it."""
    was = (execute.FRONT, execute.ROUTE_TABLE)
    execute.set_front(True)
    try:
        summary = suite.run_suite("replay", cases, selected, workers=REPLAY_WORKERS, expect_cases=len(selected),
                                  quarantine=schema.load_quarantine(cases), **kw)
    finally:
        execute.set_front(was[0], was[1])
    for r in summary["quarantined"]["cases"]:
        sys.stderr.write("QUARANTINED %s read %s%s\n" % (r["id"], r["status"], "".join(
            "\n    %s: %s" % (f["code"], f["detail"]) for f in r["reasons"]) + "".join(
            "\n    differs at %s: golden %s | actual %s" % (d["path"], d["golden"], d["actual"]) for d in r["diffs"][:6])))
    return summary


class Replays(unittest.TestCase):
    def assertEqualApartFromTheQuarantine(self, summary, selected, label=""):
        """Every counted case is equal, and the totals hold only counted cases: a quarantined one is in `quarantined`, never here."""
        self.assertTrue(summary["ok"], "%s\n%s" % (label, suite.render(summary)))
        self.assertEqual(summary["counts"], {"equal": len(selected) - summary["quarantined"]["count"]}, label)
        self.assertEqual(summary["ran"], summary["selected"])
        # front mode really ran: the binary stamped `rust` on the cases (C-17), and none of them was handed to a Python
        self.assertGreater(summary["stamps"]["rust"], 0, "%s: no case was stamped `rust`, so the front mode was not on" % label)
        self.assertEqual(summary["stamps"]["python"], 0, label)

    def deep(self, levels):
        base = tempfile.mkdtemp(prefix="deep-tmp-")
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, *["level%d" % i for i in range(levels)])
        os.makedirs(path)
        return path

    def real_rows(self, prefix):
        cases = schema.load_cases()
        everything = [c for c in cases if c["id"].startswith(prefix)]
        no_browser = NO_BROWSER_LEG or execute.real_chrome() is None
        selected = [c for c in everything if not (no_browser and "browser" in c["needs"])
                    and not ("ffmpeg" in c["needs"] and not FFMPEG)]
        return cases, everything, selected, no_browser


class TestTheSeedReplaysEqual(Replays):
    @classmethod
    def setUpClass(cls):
        cls.everything = schema.load_cases()
        cls.cases = [c for c in cls.everything if not c["id"].startswith(("sec-", "bt-", "si-", "st-", "clk-", "reg-", "fr-", "dr-", "rd-", "tls-", "ph-"))]

    def test_replay_equal_against_the_recorded_goldens(self):
        """The seed replays equal. In the no-browser leg the two cases that need a real browser are selected out; in
        the full leg all 20 run (a browser that is absent there is a failure, not a skip)."""
        browser = False if NO_BROWSER_LEG else None
        selected = suite.select(self.cases, browser=browser)
        self.assertEqual(len(selected), 18 if NO_BROWSER_LEG else 20)
        if not NO_BROWSER_LEG and execute.real_chrome() is None:
            self.skipTest("no chrome-headless-shell on this box: the browser half of the seed cannot run")
        self.assertEqualApartFromTheQuarantine(replay(self.everything, selected), selected)


class TestTheRowsReplayEqualAgainstTheGoldens(Replays):
    def test_every_security_row_replays_equal(self):
        """Only a missing ffmpeg drops rows, and only the rows that decode a film (`needs: ffmpeg`); every other browser row runs
        whenever a browser exists. The count is asserted (`expect_cases`), and what could not run is NAMED in the skip."""
        cases, everything, selected, no_browser = self.real_rows("sec-")
        left_out = sorted(c["id"] for c in everything if c not in selected)
        if not no_browser:
            self.assertEqual([i for i in left_out if "ffmpeg" not in next(c for c in everything if c["id"] == i)["needs"]], [],
                             "a browser row without ffmpeg was dropped")
        self.assertEqualApartFromTheQuarantine(replay(cases, selected), selected)
        if left_out and not NO_BROWSER_LEG:
            self.skipTest("replayed %d rows; NOT replayed (%s): %s" % (
                len(selected), "no browser" if no_browser else "no ffmpeg", ", ".join(left_out)))

    def test_the_whole_case_set_replays_equal_under_a_shallow_and_a_deep_tmpdir(self):
        cases, _everything, selected, _nb = self.real_rows("sec-")
        for label, tmpdir in (("shallow", self.deep(1)), ("deep", self.deep(8))):
            old_env, old_tmp = os.environ.get("TMPDIR"), tempfile.tempdir
            try:
                os.environ["TMPDIR"] = tmpdir
                tempfile.tempdir = None
                summary = replay(cases, selected)
            finally:
                if old_env is None:
                    os.environ.pop("TMPDIR", None)
                else:
                    os.environ["TMPDIR"] = old_env
                tempfile.tempdir = old_tmp
            self.assertEqualApartFromTheQuarantine(summary, selected, "TMPDIR %s (%s)" % (tmpdir, label))


class TestTheReadyRefusalsReplayEqualAgainstTheGoldens(Replays):
    def test_every_ready_refusal_replays_equal(self):
        """P8-28: the 23 `rd-ready-*` cases are the `--ready-*` refusals `cmd_shoot` answers before any browser, so none needs one."""
        cases, everything, selected, _nb = self.real_rows("rd-")
        self.assertEqual(len(everything), 23)
        self.assertEqual(selected, everything, "no `rd-` case needs a browser")
        self.assertEqualApartFromTheQuarantine(replay(cases, selected), selected)


class TestTheBoundaryCasesReplayEqualAgainstTheGoldens(Replays):
    def test_every_boundary_case_replays_equal(self):
        cases, everything, selected, _nb = self.real_rows("bt-")
        left_out = sorted(c["id"] for c in everything if c not in selected)
        self.assertEqualApartFromTheQuarantine(replay(cases, selected), selected)
        if left_out and not NO_BROWSER_LEG:
            self.skipTest("replayed %d rows; NOT replayed: %s" % (len(selected), ", ".join(left_out)))


class TestTheStateRowsReplayEqualAgainstTheGoldens(Replays):
    """P8-12: the `st-*` rows (arm pairs, settle twins, planted pages, the withdrawal rule, and the browser-free CLI refusals). The browser
    rows are selected out in the no-browser leg; the CLI refusals run in both."""

    def test_every_state_row_replays_equal(self):
        cases, everything, selected, no_browser = self.real_rows("st-")
        self.assertGreaterEqual(len(everything), 167)
        self.assertEqual(len([c for c in everything if "browser" not in c["needs"]]), 254, "the browser-free rows run in every leg (70 at P8-31, 254 with the rows of P8-32 to P8-48c)")
        self.assertEqualApartFromTheQuarantine(replay(cases, selected), selected)
        left_out = sorted(c["id"] for c in everything if c not in selected)
        if left_out and not NO_BROWSER_LEG:
            self.skipTest("replayed %d rows; NOT replayed: %s" % (len(selected), ", ".join(left_out)))


class TestTheStandInRowsReplayEqualAgainstTheGoldens(Replays):
    """P8-11: every `si-*` row drives the scripted stand-in browser (`conformance/standin/`), so none needs a real chrome and ALL of them
    run in the no-browser leg too: that is the point of a stand-in. They are never counted as real-browser rows."""

    def test_every_stand_in_row_replays_equal_and_none_is_a_real_browser_row(self):
        cases = schema.load_cases()
        selected = [c for c in cases if c["id"].startswith("si-")]
        self.assertGreaterEqual(len(selected), 11)
        self.assertTrue(all(c["stand_in"] and "browser" not in c["needs"] for c in selected))
        summary = replay(cases, selected)
        self.assertEqualApartFromTheQuarantine(summary, selected)
        self.assertEqual((summary["stand_in"], summary["real_browser"]), (len(selected), 0))
        self.assertEqual(summary["stand_in_counts"], {"equal": len(selected)})


if __name__ == "__main__":
    unittest.main()
