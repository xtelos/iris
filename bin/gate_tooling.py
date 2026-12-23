#!/usr/bin/env python3
"""The gate's tooling suites: the Python that judges the tree (`bin/tests`, `conformance/tests`), counted and floored like every other leg.

The Rust tests prove the product and the contract replay proves its answers; the Python under `bin/` and `conformance/` is what
makes the gate and the harness trustworthy, and its own tests ran in no tier until this driver. `bin/gate` runs it twice, once per suite,
from the ARCHIVED tree, started once the conformance front is built and finished (and judged) before the first Rust group that measures time and so before the contract replay:

    gate_tooling.py --tree DIR --suite bin|conformance --floor N [--tier full|fast] [--counts FILE] [--durations N] [--list]

    bin           `python3 -m unittest discover -s bin/tests -t .`: the gate's own tests (throwaway gates), the reaper, the vendor check ...
    conformance   `python3 -m unittest discover -s conformance/tests -t .` minus `conformance.tests.test_conformance_replay`: that module
                  replays the committed cases through the contract suite, which is exactly what `bin/gate_replay.py` does (scheduled by
                  weight), so running it here would be the same 2130 cases twice.

`--tier fast` (the fast gate) leaves out the SLOW modules of a suite, by name: `bin.tests.test_gate` (the gate's own tests, 216 s: every one
runs a throwaway gate with a real cargo) and `conformance.tests.test_conformance_harness` (108 s). Measured 2026-12-17 the rest of both
suites is 11 s and 17 s, which a fast gate can afford beside the cheap Rust phases; a new module is in the fast tier until it is named here.

Why a driver and not `python3 -m unittest` run by the gate: the gate must judge a COUNT, not an exit status alone (a suite that
discovered nothing, or skipped most of itself, exits 0). The tests are discovered exactly as the command line above discovers them, the
excluded module is dropped by name (and an exclusion that matches nothing is a refusal, so a renamed module cannot start running twice
or stop being judged unseen), and the figures bin/gate reads back are the ones the runner counted: `ran` is tests run minus tests
skipped, judged against an exact floor (`TOOLING_BIN_FLOOR`, `TOOLING_CONF_FLOOR` in bin/gate; a skip lowers `ran`, so a skip-heavy run is
below its floor).

Every GIT_* variable is removed from the environment first, so the result is the same from a hook, a terminal and a wrapper script.

Exit 0: every test passed and `ran` reaches the floor. 1: a test failed, errored or did not import. 2: a refusal (no such tree or suite,
an exclusion that matched nothing). 3: no test ran. 4: fewer tests ran than the floor.

`--counts FILE` gets one `key=value` line per figure. `--durations N` prints the N slowest modules (what a faster tier would have to fit).
"""
import argparse
import os
import sys
import time
import unittest

PROCESS_START = time.monotonic()

SUITES = {
    "bin": {"start": "bin/tests", "exclude": (), "slow": ("bin.tests.test_gate",)},
    "conformance": {"start": "conformance/tests", "exclude": ("conformance.tests.test_conformance_replay",),
                    "slow": ("conformance.tests.test_conformance_harness",)},
}

EXIT_OK, EXIT_RED, EXIT_REFUSED, EXIT_NO_TESTS, EXIT_BELOW_FLOOR = 0, 1, 2, 3, 4


def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


def module_of(test):
    """The dotted module a test lives in. An import that failed is a `_FailedTest` whose method name IS the module."""
    if type(test).__name__ == "_FailedTest":
        return None
    return type(test).__module__


def select(tests, exclude):
    """`(kept, dropped_modules)`: every test not in an excluded module, and the excluded modules that really matched a test."""
    kept = []
    matched = set()
    for t in tests:
        mod = module_of(t)
        if mod in exclude:
            matched.add(mod)
        else:
            kept.append(t)
    return kept, matched


class TimedResult(unittest.TextTestResult):
    """The text runner's result, plus the seconds each module's tests took (for a decision about a faster tier)."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.seconds = {}
        self._started = 0.0

    def startTest(self, test):
        self._started = time.monotonic()
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        mod = module_of(test) or "<import failure>"
        self.seconds[mod] = self.seconds.get(mod, 0.0) + (time.monotonic() - self._started)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True, help="the archived tree whose tests are run")
    ap.add_argument("--suite", choices=sorted(SUITES), required=True)
    ap.add_argument("--floor", type=int, required=True, help="tests that must RUN (tests run minus tests skipped), at least")
    ap.add_argument("--tier", choices=("full", "fast"), default="full", help="`fast` leaves out the slow modules of the suite")
    ap.add_argument("--list", action="store_true", help="print what would run (discovered, kept) and run nothing")
    ap.add_argument("--counts", help="write key=value lines here for bin/gate")
    ap.add_argument("--durations", type=int, default=0, help="print the N slowest modules")
    args = ap.parse_args(argv)
    # No GIT_* variable of the caller reaches a test. A hook hands its caller's checkout in GIT_DIR (an absolute path), and a test that runs
    # git would then judge THAT checkout and not the archived tree it was started in: green from `git push`, red from a terminal.
    for name in [n for n in os.environ if n.startswith("GIT_")]:
        del os.environ[name]
    spec = SUITES[args.suite]
    tree = os.path.abspath(args.tree)
    start = os.path.join(tree, spec["start"])
    if not os.path.isdir(start):
        sys.stderr.write("REFUSED tooling-no-suite: %s is not a directory, so there is no %s suite to run\n" % (start, args.suite))
        return EXIT_REFUSED
    os.chdir(tree)
    sys.path.insert(0, tree)
    sys.dont_write_bytecode = True
    loaded = unittest.defaultTestLoader.discover(start, pattern="test*.py", top_level_dir=tree)
    everything = list(flatten(loaded))
    kept, matched = select(everything, spec["exclude"])
    unmatched = [m for m in spec["exclude"] if m not in matched]
    if unmatched:
        sys.stderr.write("REFUSED tooling-exclusion-matched-nothing: %s excluded from the %s suite but no test of it was discovered\n" % (
            ", ".join(unmatched), args.suite))
        return EXIT_REFUSED
    if args.tier == "fast":
        kept, _slow = select(kept, spec["slow"])
    if args.list:
        print("discovered=%d\nkept=%d" % (len(everything), len(kept)))
        return EXIT_OK
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=1, resultclass=TimedResult)
    t0 = time.monotonic()
    result = runner.run(unittest.TestSuite(kept))
    wall = time.monotonic() - t0
    skipped = len(result.skipped)
    ran = result.testsRun - skipped
    red = not result.wasSuccessful()
    if red:
        code, word = EXIT_RED, "RED"
    elif ran <= 0:
        code, word = EXIT_NO_TESTS, "NO-TESTS"
    elif ran < args.floor:
        code, word = EXIT_BELOW_FLOOR, "BELOW-FLOOR"
    else:
        code, word = EXIT_OK, "OK"
    if args.counts:
        with open(args.counts, "w", encoding="utf-8") as fh:
            fh.write("suite=%s\ndiscovered=%d\nexcluded=%d\nran=%d\nskipped=%d\nfailures=%d\nerrors=%d\nfloor=%d\nwall=%d\nok=%d\n" % (
                args.suite, len(everything), len(everything) - len(kept), ran, skipped, len(result.failures), len(result.errors), args.floor,
                round(wall), 1 if code == EXIT_OK else 0))
    if args.durations:
        for mod, secs in sorted(result.seconds.items(), key=lambda kv: -kv[1])[:args.durations]:
            print("gate-tooling: %s module %-60s %6.1fs" % (args.suite, mod, secs))
    for test, why in result.skipped:
        sys.stdout.write("gate-tooling: SKIPPED %s: %s\n" % (test.id(), why))
    print("gate-tooling: %s ran=%d of=%d skipped=%d failures=%d errors=%d floor=%d wall=%.0fs process=%.0fs -> %s" % (
        args.suite, ran, len(kept), skipped, len(result.failures), len(result.errors), args.floor, wall,
        time.monotonic() - PROCESS_START, word), flush=True)
    if code == EXIT_BELOW_FLOOR:
        sys.stderr.write("gate-tooling: %s: %d tests ran, below the floor %d (%d skipped)\n" % (args.suite, ran, args.floor, skipped))
    if code == EXIT_NO_TESTS:
        sys.stderr.write("gate-tooling: %s: no test ran\n" % args.suite)
    return code


if __name__ == "__main__":
    sys.exit(main())
