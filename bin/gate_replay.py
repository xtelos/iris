#!/usr/bin/env python3
"""The gate's contract-replay step: replay the committed goldens against the Rust front, scheduled by weight.

`bin/gate` runs this once per gate (after it has built the conformance front and copied it out of the build tree). It is the
cases of `conformance/` replayed through `conformance.harness.suite.run_suite` in-process, in lanes, so the work that does
not need a browser, the work that needs one and the work whose answers move with the box's load do not all share one
worker count:

    free     no browser needed                          FREE_WORKERS (8)    one pool, heaviest first
    light    a browser, nothing timing-sensitive        LIGHT_WORKERS (8)
    heavy    a browser and a real-time answer           HEAVY_WORKERS (4)   settle windows, films, takes, tabs, viewports,
                                                                           a learn budget, every quarantined case
    serial   the cases whose own `lane` is serial       1                   alone, last

The browser lanes are capped because the Python-era replay starved itself at six workers on this 8-CPU box (cpu pressure 80
percent, one `different` case per gate, none of them a defect). Against the Rust front the box is nearly idle: the first full
gate measured load 1.6 with 4 light workers and 0.5 with 2 heavy ones (a replay case mostly waits: a pause, a settle window), so
the lanes run wider than the 4 and 2 the first run used. The comparison is the harness's, unchanged: a lane changes WHEN a case
runs, never how it is judged. A quarantined case (conformance/QUARANTINE.md) runs, is printed, and is counted nowhere.

    gate_replay.py --tree DIR --bin BIN --mode full|fast|nightly --floor N [--counts FILE] [--report FILE]

`--mode full` replays every case of the set once, and the `sec-` rows whose golden carries `$TMP` a second time under a deep
TMPDIR (the path-length question). `--mode nightly` replays every `sec-` row under a shallow and a deep TMPDIR as well.
`--mode fast` is SAMPLED: every case that needs no browser, plus one browser case per (owner, tag, face), and it says so in
the counts it writes (`sampled=1`). A sampled replay is never a merge pass; bin/gate stamps it `fast-sampled`.

Exit 0: every phase equal, every case that was selected ran, the distinct cases replayed reach `--floor` (a full replay) and
the binary stamped `rust` on its answers and never `python`. 1: anything else, named on stderr. 2: a refusal (no binary, no
browser or no ffmpeg for a case that needs one: those are named failures here, never a skip: the old replay module skipped
the rows it could not run, which is a green over fewer cases).

Every case the harness loads is replayed, except a case named in `conformance/contract/replay-excluded.json` (absent today, so
none): an entry is `{"<case id>": {"reason": "...", "proven_by": "<the named gate step that judges this case for case>"}}`, an
entry for an id the harness does not load or one with no reason or no step is a refusal (exit 2), and the stamp's `of=` is ALWAYS
the whole loaded set, with `excluded=N` beside it when N is above 0 (a stamp that hid an exclusion in its denominator once let 101
contract cases run in no tier). A full or nightly replay must account for every loaded case: replayed plus excluded is the set.

`--counts FILE` gets one `key=value` line per figure for bin/gate to read back (it judges the floor again on its own side).
"""
import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time

PROCESS_START = time.monotonic()

#: The one place a case may be kept out of the replay, by exact id, each with a written reason and the named gate step that judges it
#: case for case. There is no prefix rule: the five families the old replay module skipped (`fr-`, `reg-`, `tls-`, `clk-`, `dr-`, 101
#: cases) all replay equal against the Rust front (measured 2026-12-17: 59 + 14 + 14 + 13 + 1), and "the Rust tests answer them" was
#: false for the 45 help-text goldens, which no Rust test reads (`front_binary.rs` compares the binary with its own embedded help).
EXCLUDED_FILE = os.path.join("conformance", "contract", "replay-excluded.json")

FREE_WORKERS = 8
LIGHT_WORKERS = 8
HEAVY_WORKERS = 4

#: A browser case whose answer moves with the box's load: it reads a settle window, a film, a take, a popup, a learn budget or a tab or
#: viewport state. Over-wide is safe (the heavy lane is only slower); under-wide is what the quarantine list was written for.
HEAVY_ID = re.compile(r"^bt-(tab|vp|ls)")
HEAVY_TEXT = re.compile(r'--settle|--film|iris_record|"record"|ramp|popup|--ready-timeout|\blearn\b|timeline')

MODES = ("full", "fast", "nightly")


class Refused(Exception):
    """A named refusal: the replay cannot be made here (exit 2), never a partial replay."""


def _case_text(case):
    return json.dumps(case.get("argv") if case.get("argv") is not None else case.get("script"), sort_keys=True)


def is_heavy(case, quarantine):
    return case["id"] in quarantine or bool(HEAVY_ID.match(case["id"])) or bool(HEAVY_TEXT.search(_case_text(case)))


def load_excluded(cases, tree="."):
    """`{id: entry}` from `EXCLUDED_FILE` under `tree` (empty when the file is absent). A refusal (`Refused`) for a file that is not an
    object, an id no loaded case has (a stale exclusion), and an entry with no written reason or no named proving step."""
    path = os.path.join(tree, EXCLUDED_FILE)
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Refused("replay-excluded-unreadable: %s: %s" % (EXCLUDED_FILE, exc))
    if not isinstance(data, dict):
        raise Refused("replay-excluded-malformed: %s is not an object keyed by case id" % EXCLUDED_FILE)
    known = {c["id"] for c in cases}
    for cid, entry in sorted(data.items()):
        if cid not in known:
            raise Refused("replay-excluded-stale: %s names %r, which the harness does not load" % (EXCLUDED_FILE, cid))
        if not (isinstance(entry, dict) and all(isinstance(entry.get(k), str) and entry[k].strip() for k in ("reason", "proven_by"))):
            raise Refused("replay-excluded-unexplained: %s keeps %r out with no written `reason` and no named `proven_by` step" % (EXCLUDED_FILE, cid))
    return data


def replayed(cases, excluded=()):
    return [c for c in cases if c["id"] not in excluded]


def lanes(cases, quarantine):
    """`{lane: [case, ...]}` for the cases given, each lane heaviest first (the ceiling `timeout_s` is the weight: it is a ceiling
    and not a cost, but it orders a queue well enough that the long cases start first and do not hold the tail of the lane)."""
    out = {"free": [], "light": [], "heavy": [], "serial": []}
    for c in cases:
        if c["lane"] == "serial":
            out["serial"].append(c)
        elif "browser" not in c["needs"]:
            out["free"].append(c)
        elif is_heavy(c, quarantine):
            out["heavy"].append(c)
        else:
            out["light"].append(c)
    for lane in out.values():
        lane.sort(key=lambda c: (-c["timeout_s"], c["id"]))
    return out


def sample(browser_cases, quarantine):
    """One browser case per (owner, tag, face): the cheapest (lowest ceiling, then id) one that is not quarantined, or the cheapest at all
    when every case of the group is. Deterministic, so two fast gates on one commit replay the same cases."""
    groups = {}
    for c in browser_cases:
        groups.setdefault((c["owner"], c["tag"], c["face"]), []).append(c)
    picked = []
    for key in sorted(groups):
        pool = sorted(groups[key], key=lambda c: (c["id"] in quarantine, c["timeout_s"], c["id"]))
        picked.append(pool[0])
    return picked


def carries_tmp(case, suite):
    """Does the golden of `case` name the private root (`$TMP`)? Those are the rows whose answer prints a path, so the path's length can matter."""
    try:
        with open(suite.golden_path(case), encoding="utf-8") as fh:
            return "$TMP" in fh.read()
    except OSError:
        return False


def phases(mode, cases, quarantine, suite, excluded=()):
    """The ordered list of `(name, workers, cases, tmpdir_levels)` the mode replays. `tmpdir_levels` is None for the box's own TMPDIR."""
    everything = replayed(cases, excluded)
    by = lanes(everything, quarantine)
    out = []
    if mode == "fast":
        by_browser = [c for c in by["light"] + by["heavy"]]
        picked = sample(by_browser, quarantine)
        light = [c for c in picked if c in by["light"]]
        heavy = [c for c in picked if c in by["heavy"]]
        out.append(("free", FREE_WORKERS, by["free"], None))
        out.append(("light-sample", LIGHT_WORKERS, light, None))
        out.append(("heavy-sample", HEAVY_WORKERS, heavy, None))
        return [p for p in out if p[2]]
    out.append(("free", FREE_WORKERS, by["free"], None))
    out.append(("light", LIGHT_WORKERS, by["light"], None))
    out.append(("heavy", HEAVY_WORKERS, by["heavy"], None))
    out.append(("serial", 1, by["serial"], None))
    sec = [c for c in everything if c["id"].startswith("sec-")]
    if mode == "nightly":
        out.append(("sec-shallow-tmpdir", LIGHT_WORKERS, sec, 1))
        out.append(("sec-deep-tmpdir", LIGHT_WORKERS, sec, 8))
    else:
        out.append(("sec-deep-tmpdir", LIGHT_WORKERS, [c for c in sec if carries_tmp(c, suite)], 8))
    return [p for p in out if p[2]]


def _deep(levels):
    base = tempfile.mkdtemp(prefix="deep-tmp-")
    path = os.path.join(base, *["level%d" % i for i in range(levels)])
    os.makedirs(path)
    return base, path


def run_phase(name, workers, selected, tmp_levels, cases, quarantine, binary, suite, execute, schema):
    """One lane through `suite.run_suite`. Returns `(summary, problems)`; `problems` is empty only when the phase is equal throughout."""
    base = None
    old_env, old_tmp = os.environ.get("TMPDIR"), tempfile.tempdir
    try:
        if tmp_levels:
            base, path = _deep(tmp_levels)
            os.environ["TMPDIR"] = path
            tempfile.tempdir = None
        summary = suite.run_suite("replay", cases, selected, binary=binary, workers=workers, expect_cases=len(selected), quarantine=quarantine)
    finally:
        if tmp_levels:
            if old_env is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = old_env
            tempfile.tempdir = old_tmp
            if base:
                shutil.rmtree(base, True)
    problems = []
    held = summary["quarantined"]["count"]
    if not summary["ok"]:
        problems.append("the phase is not ok")
    if summary["counts"] != ({"equal": len(selected) - held} if len(selected) > held else {}):
        problems.append("counts %r are not all equal over %d counted cases" % (summary["counts"], len(selected) - held))
    if summary["ran"] != summary["selected"]:
        problems.append("%d selected, %d ran" % (summary["selected"], summary["ran"]))
    if len(selected) > held:
        if summary["stamps"].get("rust", 0) <= 0:
            problems.append("no case was stamped `rust`: the binary is not the Rust front, or front mode was off")
        if summary["stamps"].get("python", 0):
            problems.append("%d invocation(s) stamped `python`: a case was handed to a Python" % summary["stamps"]["python"])
    return summary, problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True, help="the archived tree whose conformance/ is replayed")
    ap.add_argument("--bin", required=True, help="the conformance build of the front, copied out of its build tree")
    ap.add_argument("--mode", choices=MODES, required=True)
    ap.add_argument("--floor", type=int, required=True, help="distinct cases a full or nightly replay must replay at least")
    ap.add_argument("--counts", help="write key=value lines here for bin/gate")
    ap.add_argument("--report", help="write every phase's summary as JSON here")
    args = ap.parse_args(argv)
    tree = os.path.abspath(args.tree)
    os.chdir(tree)
    sys.path.insert(0, tree)
    sys.dont_write_bytecode = True
    from conformance.harness import execute, filmprobe, schema, suite
    execute.install_exit_cleanup()
    binary = os.path.abspath(args.bin)
    os.environ["IRIS_BIN"] = binary
    try:
        problem = execute.binary_problem(binary)
        if problem:
            raise Refused(problem)
        entries = schema.load_allowed()
        cases = schema.load_cases(entries=entries)
        quarantine = schema.load_quarantine(cases)
        excluded = load_excluded(cases, tree)
    except schema.CaseRefused as exc:
        sys.stderr.write("REFUSED %s\n" % exc)
        return 2
    except Refused as exc:
        sys.stderr.write("REFUSED %s\n" % exc)
        return 2
    for cid, entry in sorted(excluded.items()):
        sys.stderr.write("gate-replay: EXCLUDED %s: %s (judged case for case by: %s)\n" % (cid, entry["reason"], entry["proven_by"]))
    plan = phases(args.mode, cases, quarantine, suite, excluded)
    distinct = {}
    for _name, _w, selected, _t in plan:
        for c in selected:
            distinct[c["id"]] = c
    if any("browser" in c["needs"] for c in distinct.values()) and execute.real_chrome() is None:
        sys.stderr.write("REFUSED replay-no-browser: %d replayed case(s) need a real chrome-headless-shell and this box has none (a case that needs a browser is never skipped)\n"
                         % sum(1 for c in distinct.values() if "browser" in c["needs"]))
        return 2
    if any("ffmpeg" in c["needs"] for c in distinct.values()) and not filmprobe.ffmpeg_path():
        sys.stderr.write("REFUSED replay-no-ffmpeg: %d replayed case(s) decode a film with ffmpeg and there is none on PATH (never dropped)\n"
                         % sum(1 for c in distinct.values() if "ffmpeg" in c["needs"]))
        return 2
    execute.set_front(True)
    total = {"runs": 0, "equal": 0, "quarantined": 0, "different": 0, "failed": 0, "rust": 0, "python": 0}
    reports = []
    failures = []
    t0 = time.monotonic()
    for name, workers, selected, tmp_levels in plan:
        start = time.monotonic()
        summary, problems = run_phase(name, workers, selected, tmp_levels, cases, quarantine, binary, suite, execute, schema)
        for r in summary["quarantined"]["cases"]:
            sys.stderr.write("QUARANTINED %s read %s%s\n" % (r["id"], r["status"], "".join(
                "\n    %s: %s" % (f["code"], f["detail"]) for f in r["reasons"]) + "".join(
                "\n    differs at %s: golden %s | actual %s" % (d["path"], d["golden"], d["actual"]) for d in r["diffs"][:6])))
        counts = summary["counts"]
        total["runs"] += len(selected)
        total["equal"] += counts.get("equal", 0)
        total["quarantined"] += summary["quarantined"]["count"]
        total["different"] += counts.get("different", 0)
        total["failed"] += counts.get("failed", 0)
        total["rust"] += summary["stamps"].get("rust", 0)
        total["python"] += summary["stamps"].get("python", 0)
        line = "gate-replay: %-20s workers=%d selected=%d equal=%d quarantined=%d different=%d failed=%d wall=%.1fs%s" % (
            name, workers, len(selected), counts.get("equal", 0), summary["quarantined"]["count"], counts.get("different", 0),
            counts.get("failed", 0), time.monotonic() - start, "" if not problems else " -> FAIL")
        print(line, flush=True)
        if problems:
            failures.append((name, problems))
            sys.stdout.write(suite.render(summary) + "\n")
            for p in problems:
                sys.stderr.write("gate-replay: %s: %s\n" % (name, p))
        reports.append({"phase": name, "workers": workers, "summary": {k: v for k, v in summary.items() if k != "reports"}})
    sampled = 1 if args.mode == "fast" else 0
    population = len(cases)
    wall = time.monotonic() - t0
    below = args.mode != "fast" and len(distinct) < args.floor
    # A full or nightly replay accounts for every loaded case: what it replayed plus what the exclusion file names is the whole set.
    unaccounted = args.mode != "fast" and len(distinct) + len(excluded) != population
    ok = not failures and not below and not unaccounted and total["runs"] > 0
    if below:
        sys.stderr.write("gate-replay: %d distinct case(s) replayed, below the floor %d\n" % (len(distinct), args.floor))
    if unaccounted:
        sys.stderr.write("gate-replay: %d replayed + %d excluded is not the %d cases the harness loads\n" % (len(distinct), len(excluded), population))
    if args.counts:
        with open(args.counts, "w", encoding="utf-8") as fh:
            fh.write("mode=%s\nsampled=%d\ncases=%d\npopulation=%d\nexcluded=%d\nruns=%d\nequal=%d\nquarantined=%d\ndifferent=%d\nfailed=%d\nrust=%d\npython=%d\nwall=%d\nok=%d\n" % (
                args.mode, sampled, len(distinct), population, len(excluded), total["runs"], total["equal"], total["quarantined"], total["different"],
                total["failed"], total["rust"], total["python"], round(wall), 1 if ok else 0))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump({"mode": args.mode, "phases": reports, "total": total, "distinct": len(distinct)}, fh, indent=1, sort_keys=True)
    print("gate-replay: %s cases=%d of %d%s runs=%d equal=%d quarantined=%d different=%d failed=%d wall=%.0fs process=%.0fs -> %s" % (
        args.mode, len(distinct), population, " excluded=%d" % len(excluded) if excluded else "", total["runs"], total["equal"], total["quarantined"], total["different"], total["failed"], wall,
        time.monotonic() - PROCESS_START, "OK" if ok else "FAIL"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
