"""`bin/gate_replay.py`: the lanes, the sample and the phases of the gate's contract replay, over the REAL cases.

No browser and no binary: these tests load the committed cases (`conformance/cases/`) and the quarantine list and check how the
replay would schedule them. What a lane does when it RUNS is the gate's own replay (and `bin/tests/test_gate.py`, which drives
the helper with a stub contract suite and reads every refusal); what a case answers is `conformance/`.
"""
import importlib.util
import os
import sys
import unittest

from bin.tests.vendor_pin import REPO_ROOT

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from conformance.harness import schema, suite  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location("gate_replay", os.path.join(REPO_ROOT, "bin", "gate_replay.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate_replay = _load()


class TestTheReplayIsScheduledByWeightAndNothingIsDropped(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = schema.load_cases()
        cls.quarantine = schema.load_quarantine(cls.cases)
        cls.replayed = gate_replay.replayed(cls.cases)
        cls.by_id = {c["id"]: c for c in cls.cases}

    def ids(self, plan_phase):
        return [c["id"] for c in plan_phase[2]]

    def test_every_loaded_case_is_replayed_and_the_exclusion_file_names_nothing_today(self):
        # The five families the old module skipped (fr, reg, tls, clk, dr: 101 cases) replay equal against the Rust front and are in the set.
        self.assertEqual(len(self.replayed), len(self.cases))
        families = {c["id"].split("-")[0] for c in self.replayed}
        self.assertTrue({"fr", "reg", "tls", "clk", "dr"} <= families)
        self.assertEqual(gate_replay.load_excluded(self.cases, REPO_ROOT), {})

    def test_an_exclusion_needs_a_loaded_id_a_reason_and_a_named_step(self):
        import json
        import tempfile
        d = tempfile.mkdtemp(prefix="iris-excl-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        os.makedirs(os.path.join(d, "conformance", "contract"))
        path = os.path.join(d, gate_replay.EXCLUDED_FILE)
        known = self.cases[0]["id"]
        for what, body in (("stale", {"no-such-case": {"reason": "r", "proven_by": "s"}}), ("no reason", {known: {"proven_by": "s"}}),
                           ("no step", {known: {"reason": "r", "proven_by": ""}}), ("not an object", [known])):
            with self.subTest(what=what):
                with open(path, "w") as fh:
                    json.dump(body, fh)
                with self.assertRaises(gate_replay.Refused):
                    gate_replay.load_excluded(self.cases, d)
        with open(path, "w") as fh:
            json.dump({known: {"reason": "r", "proven_by": "s"}}, fh)
        excluded = gate_replay.load_excluded(self.cases, d)
        self.assertEqual(list(excluded), [known])
        plan = gate_replay.phases("full", self.cases, self.quarantine, suite, excluded)
        self.assertNotIn(known, {cid for p in plan for cid in self.ids(p)})

    def test_the_lanes_partition_the_replayed_set_exactly(self):
        lanes = gate_replay.lanes(self.replayed, self.quarantine)
        flat = [c["id"] for lane in lanes.values() for c in lane]
        self.assertEqual(len(flat), len(set(flat)), "a case is in two lanes")
        self.assertEqual(set(flat), {c["id"] for c in self.replayed})

    def test_a_case_that_needs_no_browser_is_free_and_one_that_needs_one_never_is(self):
        lanes = gate_replay.lanes(self.replayed, self.quarantine)
        for c in lanes["free"]:
            self.assertNotIn("browser", c["needs"], c["id"])
            self.assertEqual(c["lane"], "parallel", c["id"])
        for lane in ("light", "heavy"):
            for c in lanes[lane]:
                self.assertIn("browser", c["needs"], c["id"])
                self.assertEqual(c["lane"], "parallel", c["id"])
        for c in lanes["serial"]:
            self.assertEqual(c["lane"], "serial")

    def test_every_quarantined_browser_case_runs_in_the_heavy_lane(self):
        lanes = gate_replay.lanes(self.replayed, self.quarantine)
        heavy = {c["id"] for c in lanes["heavy"]}
        for cid in self.quarantine:
            case = self.by_id[cid]
            if "browser" in case["needs"] and case["lane"] == "parallel":
                self.assertIn(cid, heavy, cid)

    def test_the_timing_sensitive_families_are_heavy(self):
        lanes = gate_replay.lanes(self.replayed, self.quarantine)
        heavy = {c["id"] for c in lanes["heavy"]}
        for c in self.replayed:
            if c["id"].startswith(("bt-tab", "bt-vp", "bt-ls")) and "browser" in c["needs"] and c["lane"] == "parallel":
                self.assertIn(c["id"], heavy, c["id"])

    def test_each_lane_is_heaviest_first(self):
        for name, lane in gate_replay.lanes(self.replayed, self.quarantine).items():
            ceilings = [c["timeout_s"] for c in lane]
            self.assertEqual(ceilings, sorted(ceilings, reverse=True), name)

    def test_the_workers_are_ordered_by_how_much_each_lane_minds_the_box(self):
        # The timing-sensitive lane never runs wider than the one that is not, and none is wider than the box this was measured on.
        self.assertLessEqual(gate_replay.HEAVY_WORKERS, gate_replay.LIGHT_WORKERS)
        self.assertLessEqual(gate_replay.LIGHT_WORKERS, gate_replay.FREE_WORKERS)
        self.assertLessEqual(gate_replay.FREE_WORKERS, 8)
        self.assertGreaterEqual(gate_replay.HEAVY_WORKERS, 2)

    def test_a_full_replay_replays_every_replayed_case_and_the_serial_ones_alone_and_last(self):
        plan = gate_replay.phases("full", self.cases, self.quarantine, suite)
        names = [p[0] for p in plan]
        self.assertEqual(names[:4], ["free", "light", "heavy", "serial"])
        self.assertEqual(plan[3][1], 1, "the serial lane runs one at a time")
        once = {cid for p in plan if p[3] is None for cid in self.ids(p)}
        self.assertEqual(once, {c["id"] for c in self.replayed})
        for p in plan[:4]:
            self.assertIsNone(p[3])

    def test_a_full_replay_repeats_exactly_the_security_rows_that_print_a_path_under_a_deep_tmpdir(self):
        plan = gate_replay.phases("full", self.cases, self.quarantine, suite)
        deep = [p for p in plan if p[3]]
        self.assertEqual([p[0] for p in deep], ["sec-deep-tmpdir"])
        self.assertEqual(deep[0][3], 8)
        for c in deep[0][2]:
            self.assertTrue(c["id"].startswith("sec-"))
            self.assertTrue(gate_replay.carries_tmp(c, suite), c["id"])
        wanted = {c["id"] for c in self.replayed if c["id"].startswith("sec-") and gate_replay.carries_tmp(c, suite)}
        self.assertEqual({c["id"] for c in deep[0][2]}, wanted)
        self.assertGreater(len(wanted), 100)       # measured 121 at the cutover; a golden that stopped naming `$TMP` would shrink it

    def test_the_nightly_replay_adds_every_security_row_under_a_shallow_and_a_deep_tmpdir(self):
        plan = gate_replay.phases("nightly", self.cases, self.quarantine, suite)
        extra = {p[0]: p for p in plan if p[3]}
        self.assertEqual(sorted(extra), ["sec-deep-tmpdir", "sec-shallow-tmpdir"])
        sec = {c["id"] for c in self.replayed if c["id"].startswith("sec-")}
        self.assertEqual({c["id"] for c in extra["sec-shallow-tmpdir"][2]}, sec)
        self.assertEqual({c["id"] for c in extra["sec-deep-tmpdir"][2]}, sec)
        self.assertEqual(extra["sec-shallow-tmpdir"][3], 1)
        self.assertEqual(extra["sec-deep-tmpdir"][3], 8)
        full = gate_replay.phases("full", self.cases, self.quarantine, suite)
        self.assertEqual([p[:3] for p in plan[:4]], [p[:3] for p in full[:4]])

    def test_the_fast_replay_is_a_sample_and_says_so(self):
        plan = gate_replay.phases("fast", self.cases, self.quarantine, suite)
        sampled = [cid for p in plan for cid in self.ids(p)]
        self.assertEqual(len(sampled), len(set(sampled)))
        full_ids = {c["id"] for c in self.replayed}
        self.assertLess(len(sampled), len(full_ids) * 4 // 10)
        self.assertTrue(set(sampled) < full_ids)
        # every browser-free case that is not serial runs, and no case that needs a browser runs beyond the sample
        free = {c["id"] for c in self.replayed if "browser" not in c["needs"] and c["lane"] == "parallel"}
        self.assertTrue(free <= set(sampled))
        # no serial case in a fast gate: the serial lane is the one that must be alone, and a fast gate does not wait for it
        self.assertFalse({c["id"] for c in self.replayed if c["lane"] == "serial"} & set(sampled))

    def test_the_sample_takes_one_browser_case_per_owner_tag_and_face_and_the_same_ones_every_time(self):
        browser = [c for c in self.replayed if "browser" in c["needs"] and c["lane"] == "parallel"]
        first = gate_replay.sample(browser, self.quarantine)
        again = gate_replay.sample(list(reversed(browser)), self.quarantine)
        self.assertEqual(sorted(c["id"] for c in first), sorted(c["id"] for c in again))
        groups = {(c["owner"], c["tag"], c["face"]) for c in browser}
        self.assertEqual({(c["owner"], c["tag"], c["face"]) for c in first}, groups)
        self.assertEqual(len(first), len(groups))
        # a quarantined case is a sample only for a group that has nothing else
        for c in first:
            if c["id"] in self.quarantine:
                others = [o for o in browser if (o["owner"], o["tag"], o["face"]) == (c["owner"], c["tag"], c["face"]) and o["id"] not in self.quarantine]
                self.assertEqual(others, [], c["id"])

    def test_every_phase_has_cases_and_a_workers_count(self):
        for mode in gate_replay.MODES:
            for name, workers, selected, _levels in gate_replay.phases(mode, self.cases, self.quarantine, suite):
                self.assertTrue(selected, "%s %s is empty" % (mode, name))
                self.assertGreaterEqual(workers, 1)

    def test_the_floors_in_the_gate_are_the_case_counts_the_replay_replays(self):
        # The floors are the MEASURED counts, no margin: a case added or retired moves them in the PR that does it.
        with open(os.path.join(REPO_ROOT, "bin", "gate")) as fh:
            gate = fh.read()

        def floor(name):
            import re
            return int(re.search(r"^%s=(\d+)$" % name, gate, re.M).group(1))

        def distinct(mode):
            return len({cid for p in gate_replay.phases(mode, self.cases, self.quarantine, suite) for cid in self.ids(p)})

        self.assertEqual(floor("REPLAY_FLOOR"), distinct("full"))
        self.assertEqual(floor("REPLAY_FLOOR"), len(self.cases), "the floor is the whole loaded set while nothing is excluded")
        self.assertEqual(floor("FAST_REPLAY_FLOOR"), distinct("fast"))


if __name__ == "__main__":
    unittest.main()
