"""P8-07: `python3 -m conformance.harness <command>`. See conformance/README.md.

    check                 load every case and the allowed-differences file; exit 1 on a refusal
    record  [select]      run each case twice against $IRIS_BIN (default bin/iris while the frozen tree is here), write goldens
    record --oracle rust --reviewed-by TEXT [--replace-frozen] [select]   a NEW case's golden from the Rust front ($IRIS_BIN, a conformance build), after the Python is gone
    replay  [select]      run each case against $IRIS_BIN and compare with its golden
    census  [--write [--retire ID --reason TEXT]]   compare (or write) conformance/census.json

select: --owner P8-22[,P8-21]  --id a,b  --no-browser  --workers N  --expect-cases N
replay: --expect-native all|P8-22,P8-21   --native-verbs profiles,sessions
        --front   --route-table SPEC   --expect-python          (P8-20: $IRIS_BIN is the Rust front binary; see conformance/README.md)
        (--front is implied when the tree holds no bin/iris: there is nothing else $IRIS_BIN can be)

A case listed in conformance/QUARANTINE.md runs on replay and is printed in its own block, but is never counted as equal.
"""
import argparse
import json
import sys

from conformance.harness import execute
from conformance.harness import schema
from conformance.harness import suite


def _split(v):
    return set(x for x in v.split(",") if x) if v else None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m conformance.harness", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("check", "record", "replay", "census"))
    ap.add_argument("--owner")
    ap.add_argument("--id")
    ap.add_argument("--no-browser", action="store_true", help="select only cases that need no real browser")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--expect-cases", type=int)
    ap.add_argument("--expect-native")
    ap.add_argument("--native-verbs")
    ap.add_argument("--front", action="store_true", help="$IRIS_BIN is the Rust front binary: name its Python, copy it into an install seam")
    ap.add_argument("--route-table", help="the row-scoped routing table handed to a conformance build of the front, e.g. '*=usage' (implies --front)")
    ap.add_argument("--expect-python", action="store_true",
                    help="every case not expected native must be stamped python once (the transparency run of the front's router)")
    ap.add_argument("--oracle", choices=("frozen", "rust"), default="frozen",
                    help="record: where a NEW golden comes from. `frozen` is bin/iris (while this tree holds it); `rust` is the Rust front, read by hand (needs --reviewed-by)")
    ap.add_argument("--reviewed-by", default="", help="record --oracle rust: who read the answer and what they checked it against (goes into the golden's header)")
    ap.add_argument("--replace-frozen", action="store_true",
                    help="record --oracle rust: record a case whose golden the frozen Python recorded (a parity golden becomes a regression pin; needs --reviewed-by)")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--retire", default="", help="census --write: ids of cases to retire (needs --reason)")
    ap.add_argument("--reason", default="")
    ap.add_argument("--report", help="write the summary as JSON to this path")
    args = ap.parse_args(argv)
    execute.install_exit_cleanup()      # P8-12: an interrupted run still removes its private roots
    try:
        entries = schema.load_allowed()
        cases = schema.load_cases(entries=entries)
        quarantine = schema.load_quarantine(cases)
    except schema.CaseRefused as exc:
        print("REFUSED %s" % exc)
        return 1
    if args.command == "check":
        print("ok: %d case(s) load, %d allowed-difference entr%s, %d quarantined" % (
            len(cases), len(entries), "y" if len(entries) == 1 else "ies", len(quarantine)))
        return 0
    if args.command == "census":
        if args.write:
            try:
                suite.write_census(cases, retire={i: args.reason for i in (_split(args.retire) or ())})
            except schema.CaseRefused as exc:
                print("REFUSED %s" % exc)
                return 1
            print("census written: %d case(s)" % len(cases))
            return 0
        probs = suite.census_problems(cases, suite.read_census(), suite.GOLDENS)
        for c, d in probs:
            print("%s: %s" % (c, d))
        print("census: %s" % ("ok" if not probs else "FAIL"))
        return 0 if not probs else 1
    if (args.route_table or args.expect_python) and args.command != "replay":
        print("--route-table and --expect-python are for replay")
        return 2
    if args.command == "record" and args.oracle == "frozen" and args.front:
        print("--front records nothing from the frozen oracle: a golden is recorded from bin/iris (--oracle frozen) or from the Rust front, read by hand (--oracle rust)")
        return 2
    if args.command == "replay" and (args.oracle != "frozen" or args.reviewed_by or args.replace_frozen):
        print("--oracle, --reviewed-by and --replace-frozen are for record")
        return 2
    if args.command == "record" and args.oracle == "rust" and not args.reviewed_by.strip():
        print("REFUSED golden-unreviewed: record --oracle rust needs --reviewed-by TEXT (who read the answer, and what they checked it against)")
        return 2
    binary = execute.bin_path()
    problem = execute.binary_problem(binary)
    if problem:
        print("REFUSED %s" % problem)
        return 2
    # with no frozen tree the binary can only be the Rust front; a Rust record is always one
    execute.set_front(args.front or not execute.frozen_present() or (args.command == "record" and args.oracle == "rust"), args.route_table)
    selected = suite.select(cases, _split(args.owner), _split(args.id), False if args.no_browser else None)
    native = suite.native_predicate(args.expect_native, args.native_verbs)
    summary = suite.run_suite(args.command, cases, selected, binary=binary, workers=args.workers, native=native,
                              expect_cases=args.expect_cases, entries=entries,
                              quarantine=quarantine if args.command == "replay" else None, expect_python=args.expect_python,
                              oracle=suite.ORACLE_RUST if args.oracle == "rust" else suite.ORACLE_FROZEN, reviewed_by=args.reviewed_by,
                              replace_frozen=args.replace_frozen)
    print(suite.render(summary))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=1, sort_keys=True)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
