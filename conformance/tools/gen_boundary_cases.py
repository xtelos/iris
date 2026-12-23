#!/usr/bin/env python3
"""P8-10: write the boundary cases (`bt-*`) and the ledger that maps every boundary test to a case or a written reason.

    python3 conformance/tools/gen_boundary_cases.py            # (re)write every `bt-` case, the ledger and its summary
    python3 conformance/tools/gen_boundary_cases.py --check    # exit 1 if a file on disk differs from what this writes

Inputs: `conformance/boundary/tests.json` (the list `boundary_tests.py` derives from the source) and the group modules
`bt_*.py` beside this file. A group module builds cases with `cli(...)` / `mcp(...)` (the helpers of `gen_security_cases.py`,
which every P8-09 case uses, so a boundary case is the same shape) and says what each test became with `case(...)`,
`dup(...)` and `drop(...)`. Each rule's PATTERN is an `fnmatch` over `module::Class::method` (the module without `tests.test_`, the
method without its `test_` prefix); the first rule that matches a test wins; a test no rule matches, a rule that matches no test
and a case id a rule names that no file holds are each an error, so the ledger cannot drift from the list or from the cases.

Statuses: `case` (the test became these case ids), `dup` (an existing case, from the seed or P8-09, already holds the same
assertion at the boundary), `partial` (cases hold PART of it: `cases` and an `uncovered` drop with a kind and a written reason; never counted
as covered), `dropped` (a written reason: the kind is one of KINDS), `pending` (not yet converted: counted, listed
by module in the summary, and the one status a finished row would not carry).

It records no golden: `python3 -m conformance.harness record --id <ids>` does, and the goldens are reviewed (`REVIEW-P8-10.md`).
"""
import collections
import fnmatch
import importlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CASES = os.path.join(ROOT, "conformance", "cases")
LIST_PATH = os.path.join(ROOT, "conformance", "boundary", "tests.json")
LEDGER_JSON = os.path.join(ROOT, "conformance", "LEDGER-P8-10.json")
LEDGER_MD = os.path.join(ROOT, "conformance", "LEDGER-P8-10.md")

sys.path.insert(0, HERE)
import gen_security_cases as gsc  # noqa: E402  (its helpers add to its own table; this module only writes `bt-` ids)

#: Why a test is dropped. A reason is always written next to it; the kind is for the summary.
KINDS = {
    "white-box": "asserts on a Python object, a private attribute or a patched seam, with no boundary meaning left once the peek is gone",
    "stand-in": "needs a browser that faults on cue, which P8-11 builds; the case is that row's",
    "timing": "the assertion is a duration or an ordering of real time, held by a range in an owning case or not at all",
    "harness": "tests the conformance tooling itself, which stays a Python test (it has no Rust twin)",
    "unobservable": "what the test reads has no boundary form (a file descriptor, a thread, an in-process call count)",
    "python-ism": "pins a Python spelling (a type name, argparse prose) that the allowed-differences file already names",
    "needs-fixture": "needs a browser fixture whose page a later row owns (named in the reason)",
}
BT = "bt-"

_RULES = []
_USED = set()


def cli(cid, owner, argv, note, tag, **kw):
    assert cid.startswith(BT), cid
    return gsc.cli(cid, owner, argv, note, tag, **kw)


def mcp(cid, owner, script, note, tag, **kw):
    assert cid.startswith(BT), cid
    return gsc.mcp(cid, owner, script, note, tag, **kw)


def case(pattern, *case_ids, note=""):
    _RULES.append({"pattern": pattern, "status": "case", "cases": list(case_ids), "reason": note})


def dup(pattern, *case_ids, note=""):
    _RULES.append({"pattern": pattern, "status": "dup", "cases": list(case_ids), "reason": note})


def drop(pattern, kind, reason):
    assert kind in KINDS, kind
    _RULES.append({"pattern": pattern, "status": "dropped", "kind": kind, "reason": reason})


def partial(pattern, *case_ids, kind, uncovered, note=""):
    """A test the cases hold only IN PART: the part that is held (`cases`) and the part that is not, as a written drop (`kind` from KINDS
    and `uncovered`, what no case reads and why). It is its own status because a `dup` or a `case` row promises that the test's whole
    assertion is held at the boundary, and the count of rows that are must not read as that when it is not (review P8-10 round 1, LOW-8)."""
    assert kind in KINDS, kind
    _RULES.append({"pattern": pattern, "status": "partial", "cases": list(case_ids), "reason": note,
                   "uncovered": {"kind": kind, "reason": uncovered}})


_EXTRA = []


def extra(case_id, reason):
    """A case no listed test asks for: the one the row's Done-when asks for with no in-process proof to convert (a write-free
    snapshot of `iris_ports`), or the sibling a converted test implies (the MCP half of a CLI case)."""
    _EXTRA.append({"case": case_id, "reason": reason})


def pending(pattern, reason):
    _RULES.append({"pattern": pattern, "status": "pending", "reason": reason})


def short(test):
    return "%s::%s::%s" % (test["module"][len("tests.test_"):], test["cls"], test["method"][len("test_"):])


def existing_case_ids():
    out = set()
    for d, _dirs, names in os.walk(CASES):
        for n in names:
            if n.endswith(".json"):
                out.add(n[:-5])
    return out


def load_groups():
    for n in sorted(os.listdir(HERE)):
        if n.startswith("bt_") and n.endswith(".py"):
            importlib.import_module(n[:-3])


def build_ledger(tests):
    rows, errors = [], []
    have = existing_case_ids() | {c for c in gsc._ALL}
    for t in tests:
        name = short(t)
        hit = None
        for i, rule in enumerate(_RULES):
            if fnmatch.fnmatchcase(name, rule["pattern"]):
                hit = (i, rule)
                break
        if hit is None:
            errors.append("no rule for %s" % name)
            continue
        _USED.add(hit[0])
        r = hit[1]
        for cid in r.get("cases", []):
            if cid not in have:
                errors.append("%s names case %s, which no file holds and the table does not write" % (name, cid))
        row = {"id": t["id"], "class": t["class"], "status": r["status"], "def": t["def"]}
        for k in ("cases", "kind", "reason", "uncovered"):
            if r.get(k):
                row[k] = r[k]
        rows.append(row)
    for i, rule in enumerate(_RULES):
        if i not in _USED:
            errors.append("rule matches no test: %s" % rule["pattern"])
    return rows, errors


def summary(tests, rows):
    by_status = collections.Counter(r["status"] for r in rows)
    by_kind = collections.Counter(r.get("kind", "") for r in rows if r["status"] == "dropped")
    pend = collections.Counter(r["id"].rsplit(".", 2)[0] for r in rows if r["status"] == "pending")
    cases_used = {c for r in rows for c in r.get("cases", [])}
    lines = ["# P8-10 ledger: the boundary tests and what each became", "",
             "Generated by `conformance/tools/gen_boundary_cases.py` from `conformance/boundary/tests.json` (the rule is the docstring of",
             "`conformance/tools/boundary_tests.py`). One row per test in `conformance/LEDGER-P8-10.json`; this page is the count.", "",
             "| status | tests |", "|---|---:|"]
    for k in ("case", "dup", "partial", "dropped", "pending"):
        lines.append("| %s | %d |" % (k, by_status.get(k, 0)))
    lines.append("| **total** | **%d** |" % len(rows))
    lines += ["", "`partial` rows are tests a case holds only in part: `cases` is the part held, `uncovered` (a drop kind and a written reason) is the",
              "part no case reads. They are not counted as covered; the rows are listed in `conformance/LEDGER-P8-10.json`."]
    lines += ["", "Distinct case ids the ledger names: %d (a case may answer several tests)." % len(cases_used), "",
              "## Drop kinds", "", "| kind | tests | meaning |", "|---|---:|---|"]
    for k, v in sorted(by_kind.items()):
        lines.append("| %s | %d | %s |" % (k, v, KINDS[k]))
    lines += ["", "## By class of test", "", "| class | tests |", "|---|---:|"]
    for k, v in sorted(collections.Counter(r["class"] for r in rows).items()):
        lines.append("| %s | %d |" % (k, v))
    if pend:
        lines += ["", "## Pending (not converted, by module)", "", "| module | tests |", "|---|---:|"]
        for k, v in sorted(pend.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append("| %s | %d |" % (k, v))
    return "\n".join(lines) + "\n"


def write_all(check=False):
    with open(LIST_PATH, encoding="utf-8") as fh:
        tests = json.load(fh)["tests"]
    load_groups()
    rows, errors = build_ledger(tests)
    if errors:
        for e in errors[:60]:
            print("error:", e)
        print("%d ledger errors" % len(errors))
        return None, errors
    outputs = {}
    for cid, c in sorted(gsc._ALL.items()):
        if not cid.startswith(BT):      # a P8-09 group imported for its helpers registers its own cases: not this table's
            continue
        outputs[os.path.join(CASES, c["owner"], cid + ".json")] = json.dumps(c, indent=1, sort_keys=True) + "\n"
    named = {c for r in rows for c in r.get("cases", [])} | {e["case"] for e in _EXTRA}
    orphans = sorted(c for c in gsc._ALL if c.startswith(BT) and c not in named)
    if orphans:
        for c in orphans:
            print("error: case %s answers no listed test and is not declared extra" % c)
        return None, orphans
    outputs[LEDGER_JSON] = json.dumps({"format": 1, "list": "conformance/boundary/tests.json", "count": len(rows), "rows": rows,
                                       "extra_cases": sorted(_EXTRA, key=lambda e: e["case"])}, indent=1, sort_keys=True) + "\n"
    outputs[LEDGER_MD] = summary(tests, rows)
    changed = []
    for path, text in outputs.items():
        have = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                have = fh.read()
        if have != text:
            changed.append(path)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
    # a `bt-` case file the table no longer lists, or lists under another owner, is deleted with its golden, never left to be
    # replayed or to rot (a case that moves owner leaves its old file and golden behind otherwise: the loader refuses a duplicate id)
    for kind in ("cases", "goldens"):
        for d, _dirs, names in os.walk(os.path.join(ROOT, "conformance", kind)):
            for n in names:
                if n.startswith(BT) and n.endswith(".json") and (
                        n[:-5] not in gsc._ALL or os.path.basename(d) != gsc._ALL[n[:-5]]["owner"]):
                    p = os.path.join(d, n)
                    changed.append(p)
                    if not check:
                        os.unlink(p)
    return changed, []


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    sys.modules.setdefault("gen_security_cases", gsc)
    sys.modules.setdefault("gen_boundary_cases", sys.modules[__name__])   # the group modules import THIS table, not a second copy
    check ="--check" in argv
    changed, errors = write_all(check=check)
    if errors:
        return 1
    print("boundary cases: %d in the table, %d files %s" % (sum(1 for c in gsc._ALL if c.startswith(BT)), len(changed), "differ on disk" if check else "written"))
    if check:
        for p in changed:
            print("differs: %s" % os.path.relpath(p, ROOT))
        return 1 if changed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
