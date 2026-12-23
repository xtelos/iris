"""P8-17: run the registry, containment and clock cases of P8-09 and P8-13 against the Rust reaper's test binary.

    python3 -m conformance.tools.state_doors_replay --bin <path to the iris-state `iris-state-doors` binary> [--id a,b] [--list]

The test binary (`rust/crates/iris-state/src/bin/iris-state-doors.rs`) answers the argv of four doors (`sessions`, `session close`,
`down --sessions`, `down REPO`) and the three browser doors an armed `IRIS_TEST_CLOCK` refuses. It is NOT the CLI: its stdout
is a small answer (`state`, `reason`, `note`, `count`, `sessions_closed`), so the case suite's full comparison (which is the
frozen Python's whole CLI answer) cannot be made. What each case proves about a containment or registry rule is judged here, in
full, against the golden the frozen Python recorded:

  * every file the case reads back (the registry after the door, each canary file, the files that must be absent, the tree),
  * every stranger process (alive, running, answering, identity intact),
  * the exit code, wherever the golden records one,
  * and each key of the binary's answer that the golden's answer also carries (`state`, `reason`, `note`, `count`,
    `sessions_closed`), exactly.

The case's own setup builds the private root, the canary directory outside it, the live stranger process (a copy of `cat` named
like the browser, spawned by the harness and never anything else) and the forged registry. Nothing here touches the box's own
state or signals a process the harness did not start.

Exit 0 only when every selected case is equal. A case that did not run is a failure, never a skip.
"""
import argparse
import json
import os
import sys

from conformance.harness import compare, execute, schema, suite

#: The keys of the binary's answer judged against the golden's, when the golden's answer has the key too.
ANSWER_KEYS = ("state", "reason", "note", "count", "sessions_closed")

#: Cases of other owners this replay covers: the registry-version and clock-seam rows P8-13 owns, which the SESSION-MAP gives
#: to this row's Rust binary ("a Rust binary meets them when it reads the clock variable and the registry version as the
#: Python does"). The doctor row needs the whole `doctor` answer and is not replayed here.
EXTRA_PREFIXES = ("reg-", "clk-")
NOT_REPLAYED = ("reg-version-two-doctor",)

#: The containment cases this replay leaves out, by exact name, each with its owner and the reason (a test in
#: `rust/crates/iris-state/tests/forged_records.rs` asserts this table). EMPTY since P8-34 ported the C-10 behaviours the case shows: the
#: Python lists a session record past its deadline whose process does not name the recorded `--user-data-dir`, claims it (`reaping: true`,
#: and the claim's write stamps the registry version), refuses the signal and keeps it, and the doors binary now does the same. A name added
#: here is an exclusion with an owner and a reason, never a silent skip.
EXCLUDED = {}


def select(cases):
    """The case ids this replay runs: every containment (`tag: security-containment`), registry-version and clock-seam case
    whose door the binary answers, except any case named in `EXCLUDED` (none today)."""
    out = []
    for c in cases:
        cid = c["id"]
        if cid in EXCLUDED:
            continue
        if cid.startswith("sec-contain-") or (cid.startswith(EXTRA_PREFIXES) and cid not in NOT_REPLAYED):
            out.append(c)
    return out


def judge(case, binary, entries):
    """`(ok, problems)` for one case."""
    golden = suite.read_golden(case)
    if golden is None:
        return False, ["no golden"]
    if golden.get("case_sha256") != suite.case_sha256(case):
        return False, ["stale golden: the case changed since the golden was recorded"]
    run = execute.run_case(case, binary)
    if run["failure"]:
        return False, ["the run failed: %s: %s" % (run["failure"]["code"], run["failure"]["detail"])]
    actual = compare.normalise(run["observed"], run["replace"], ())
    want = compare.normalise(golden["observed"], (), entries)
    problems = []
    for part in ("files", "processes"):
        if actual.get(part) != want.get(part):
            problems.append("%s differ:\n    golden %s\n    rust   %s" % (
                part, json.dumps(want.get(part), sort_keys=True)[:900], json.dumps(actual.get(part), sort_keys=True)[:900]))
    # the exit code, wherever the golden records one: a refusal that exits 0 is a refusal turned into a pass
    if "exit" in want and actual.get("exit") != want["exit"]:
        problems.append("exit differs: golden %r, rust %r" % (want["exit"], actual.get("exit")))
    got, ref = actual.get("stdout"), want.get("stdout")
    if isinstance(got, dict) and isinstance(ref, dict):
        for key in ANSWER_KEYS:
            if key in got and key in ref and got[key] != ref[key]:
                problems.append("answer %r differs: golden %r, rust %r" % (key, ref[key], got[key]))
    else:
        problems.append("stdout is not an answer object: %r" % (got,))
    stderr = run["observed"].get("stderr") or ""
    if "SIGNAL REQUESTED" in stderr:
        problems.append("the Rust reaper decided to signal: %s" % stderr.strip()[:300])
    # The strangers must be there to prove anything: a containment case with no stranger would pass on an empty process list.
    if case.get("stranger") and not actual.get("processes"):
        problems.append("the case declares a stranger and the run reports none")
    return not problems, problems


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m conformance.tools.state_doors_replay", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, help="the iris-state-doors test binary")
    ap.add_argument("--id", help="comma-separated case ids (default: every selected case)")
    ap.add_argument("--list", action="store_true", help="print the selected case ids and exit")
    ap.add_argument("--excluded", action="store_true",
                    help="print `id owner reason` for each containment case this replay leaves out, and exit")
    args = ap.parse_args(argv)
    execute.install_exit_cleanup()
    entries = schema.load_allowed()
    if args.excluded:
        # a name in the table that names no loaded case is an error, never a silent exclusion
        loaded = {c["id"]: c for c in schema.load_cases(entries=entries)}
        for cid, (owner, reason) in sorted(EXCLUDED.items()):
            if cid not in loaded or loaded[cid]["owner"] != owner:
                print("excluded case %s is not a loaded case of %s" % (cid, owner))
                return 2
            print("%s %s %s" % (cid, owner, reason))
        return 0
    cases = select(schema.load_cases(entries=entries))
    if args.id:
        wanted = set(args.id.split(","))
        cases = [c for c in cases if c["id"] in wanted]
        if {c["id"] for c in cases} != wanted:
            print("unknown or unselected case id(s): %s" % ", ".join(sorted(wanted - {c["id"] for c in cases})))
            return 2
    if args.list:
        for c in cases:
            print(c["id"])
        return 0
    binary = os.path.abspath(args.bin)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print("the test binary %s is not an executable file" % binary)
        return 2
    results = []
    for case in cases:
        ok, problems = judge(case, binary, entries)
        results.append({"id": case["id"], "ok": ok, "problems": problems})
        print("%s %s" % ("equal    " if ok else "DIFFERENT", case["id"]))
        for p in problems:
            print("    " + p)
    bad = [r for r in results if not r["ok"]]
    print("state_doors_replay: %d case(s), %d equal, %d different" % (len(results), len(results) - len(bad), len(bad)))
    return 0 if results and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
