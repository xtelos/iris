#!/usr/bin/env python3
"""The two judgements of the gate's nextest legs that a shell script should not make with sed.

    gate_nextest.py partition DEFAULT.json FREE.json BROWSER.json QUIET.json SMOKE.json
    gate_nextest.py judge LIST.json JUNIT.xml

Both read what cargo-nextest itself wrote: `cargo nextest list --message-format json` for what exists, and the JUnit file of a
run for what ran. Exit 0 and key=value lines on stdout when the answer is yes; exit 1 and one line per problem on stdout when
it is no. Stdlib only.

`partition`: DEFAULT is the list with no group filter, FREE, BROWSER and QUIET the lists of the three groups of
rust/.config/nextest.toml (a profile each) and SMOKE the browser sample. Every test DEFAULT would run (not `#[ignore]`) must
match exactly one of FREE, BROWSER and QUIET; SMOKE must lie inside BROWSER; and no group may match a test DEFAULT does not
know. A filter that silently excludes a test, or a new test that no group names, is the false green this exists to refuse.
Prints `listed=N ignored=I free=a browser=b quiet=c smoke=d`.

`judge`: LIST is one group's list and JUNIT the file its run wrote. The tests that RAN (every `testcase` of the file) must be
exactly the tests the list says the group runs, no more, no fewer, none twice, none failed, errored, skipped, flaky or retried.
Prints `ran=N`. A run that retried anything is refused outright: SPEC standing rule 6, nothing is retried into a pass.
"""
import json
import sys
import xml.etree.ElementTree as ET


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def tests_of(listing):
    """`(runs, ignored)`: the set of `(binary-id, name)` this list says a run would execute, and the set of ignored ones."""
    runs, ignored = set(), set()
    for binary_id, suite in listing.get("rust-suites", {}).items():
        for name, case in suite.get("testcases", {}).items():
            key = (binary_id, name)
            if case.get("ignored"):
                ignored.add(key)
            elif case.get("filter-match", {}).get("status") == "matches":
                runs.add(key)
    return runs, ignored


def partition(default, free, browser, quiet, smoke):
    problems = []
    everything, ignored = tests_of(default)
    groups = {"free": tests_of(free)[0], "browser": tests_of(browser)[0], "quiet": tests_of(quiet)[0]}
    smoke_set = tests_of(smoke)[0]
    seen = {}
    for name, members in groups.items():
        for key in members:
            if key in seen:
                problems.append("in two groups (%s and %s): %s %s" % (seen[key], name, key[0], key[1]))
            seen[key] = name
    for key in sorted(everything - set(seen)):
        problems.append("in no group: %s %s" % key)
    for key in sorted(set(seen) - everything):
        problems.append("a group runs a test the unfiltered list does not (%s): %s %s" % (seen[key], key[0], key[1]))
    for key in sorted(smoke_set - groups["browser"]):
        problems.append("in smoke but not in browser: %s %s" % key)
    if not everything:
        problems.append("the unfiltered list names no test at all")
    for name, members in list(groups.items()) + [("smoke", smoke_set)]:
        if not members:
            problems.append("the %s group is empty" % name)
    return problems, {"listed": len(everything), "ignored": len(ignored), "free": len(groups["free"]), "browser": len(groups["browser"]),
                      "quiet": len(groups["quiet"]), "smoke": len(smoke_set)}


def ran_of(junit_path):
    """`(counted, problems)`: the `(binary-id, name)` of every testcase in the JUnit file, with a problem for anything that is not a clean pass."""
    problems = []
    counted = []
    root = ET.parse(junit_path).getroot()
    for suite in root.iter("testsuite"):
        for case in suite.iter("testcase"):
            key = (suite.get("name"), case.get("name"))
            counted.append(key)
            for child in case:
                tag = child.tag
                if tag in ("failure", "error"):
                    problems.append("%s %s: %s" % (key[0], key[1], tag))
                elif tag == "skipped":
                    problems.append("%s %s: skipped" % key)
                elif tag in ("flakyFailure", "flakyError", "rerunFailure", "rerunError"):
                    problems.append("%s %s: retried (%s), and nothing is retried into a pass" % (key[0], key[1], tag))
    return counted, problems


def judge(listing, junit_path):
    expected, _ignored = tests_of(listing)
    counted, problems = ran_of(junit_path)
    ran = set(counted)
    if len(ran) != len(counted):
        problems.append("%d testcase(s) appear more than once in the JUnit file" % (len(counted) - len(ran)))
    for key in sorted(expected - ran):
        problems.append("listed and did not run: %s %s" % key)
    for key in sorted(ran - expected):
        problems.append("ran and was not listed for this group: %s %s" % key)
    if not expected:
        problems.append("the list names no test to run")
    return problems, len(ran)


def main(argv):
    if len(argv) == 7 and argv[1] == "partition":
        try:
            lists = [_load(p) for p in argv[2:7]]
        except (OSError, ValueError) as exc:
            print("partition: cannot read a list: %s" % exc)
            return 1
        problems, counts = partition(*lists)
        for line in problems:
            print("partition: " + line)
        if problems:
            return 1
        print("listed=%(listed)d\nignored=%(ignored)d\nfree=%(free)d\nbrowser=%(browser)d\nquiet=%(quiet)d\nsmoke=%(smoke)d" % counts)
        return 0
    if len(argv) == 4 and argv[1] == "judge":
        try:
            problems, ran = judge(_load(argv[2]), argv[3])
        except (OSError, ValueError, ET.ParseError) as exc:
            print("judge: cannot read the list or the JUnit file: %s" % exc)
            return 1
        for line in problems[:50]:
            print("judge: " + line)
        if len(problems) > 50:
            print("judge: ... and %d more" % (len(problems) - 50))
        if problems:
            return 1
        print("ran=%d" % ran)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
