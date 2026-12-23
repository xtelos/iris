#!/usr/bin/env python3
"""P8-12 batch 5: the ledger of the 808 verb-shaped fixture tests (R6 section 1), one row per test, the way P8-10 recorded the boundary tests.

    python3 conformance/tools/verb_ledger.py            # print the counts and the problems
    python3 conformance/tools/verb_ledger.py --write    # rewrite conformance/LEDGER-P8-12-VERBS.json and .md
    python3 conformance/tools/verb_ledger.py --check    # exit 1 if either differs from what the sources give, or on a problem

Inputs, all committed: `conformance/boundary/verb-tests.json` (the 808 ids), `conformance/boundary/verb-captures.json` (what each test asked of `ritual.verify`, recorded by
`verb_capture.py`) and `st5_verbs.py` (which calls became `shoot` cases, which were left out and why). A row's status:

  case       every `ritual.verify` call the test makes is a case, the test is class `b-verb` (no raw browser read) and calls no other verb: the cases hold what it asserts
  partial    some of the test is held: its `ritual.verify` calls are cases (or some of them are) and `uncovered` names what is not (a raw read, another verb, a call left out)
  dropped    the test cannot be a case and the reason says why (`timing`, `needs-fixture`, `needs-normaliser`): same kinds as the P8-10 ledger
  pending    not translated yet; `owner` is the row whose case it becomes and `reason` names the verb or the missing flag

A `case` or `partial` row names its cases. The check refuses a row whose case does not exist or whose golden reads a verdict other than the one the test's own process saw: a
translation that reads another verdict is not a translation.
"""
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.chdir(ROOT)

TESTS = os.path.join(ROOT, "conformance", "boundary", "verb-tests.json")
CAPTURES = os.path.join(ROOT, "conformance", "boundary", "verb-captures.json")
OUT_JSON = os.path.join(ROOT, "conformance", "LEDGER-P8-12-VERBS.json")
OUT_MD = os.path.join(ROOT, "conformance", "LEDGER-P8-12-VERBS.md")

VERB = re.compile(r"ritual\.verify\(|\bverify\(|actions\.(act|check|act_at|act_locator|act_offtree)\(|observe\.observe\(|recorder\.record\(|flow\.(run|save)\(|sweep\.\w+\(|prove\.\w+\(|"
                  r"look\.\w+\(|measure\.measure\(|session\.(open_session|close_session)\(|waits\.\w+\(|learn\.\w+\(|cli\.main\(|run_cli\(|mcp_server\.(handle|_call)\(")
#: verb -> (owning row, the tag the case would carry)
OWNERS = [
    (re.compile(r"act_at"), ("P8-36", "act-at")), (re.compile(r"act_offtree|act_locator|actions\.act\b"), ("P8-36", "act-verbs")),
    (re.compile(r"actions\.check|waits\."), ("P8-37", "check")), (re.compile(r"observe\.|look\.|measure\."), ("P8-35", "observe")),
    (re.compile(r"flow\."), ("P8-39", "flow-run")), (re.compile(r"recorder\.record"), ("P8-44", "record")),
    (re.compile(r"session\."), ("P8-34", "session-open-close")), (re.compile(r"learn\."), ("P8-43", "learn")),
    (re.compile(r"sweep\."), ("P8-42", "sweep")), (re.compile(r"prove\."), ("P8-41", "prove")),
]
HELPER_OWNERS = {  # modules whose verb call sits behind a class helper the extractor does not follow
    "test_mouse_lands": ("P8-36", "act-at"), "test_hover_aim": ("P8-30", "hover"), "test_wait_real": ("P8-37", "wait"), "test_popups": ("P8-37", "tabs"),
    "test_recorder": ("P8-44", "record"), "test_name_modes_real": ("P8-36", "act-locators"), "test_ready_real": ("P8-28", "ready"), "test_frames_unread": ("P8-30", "frames"),
    "test_timeline_marks_take": ("P8-45", "timeline"), "test_stills": ("P8-45", "stills"), "test_downloads_real": ("P8-37", "downloads"), "test_profile_file_hosts": ("P8-34", "session-open-close"),
    "test_a11y_optin": ("P8-29", "checks"), "test_marks_page": ("P8-45", "timeline"), "test_pass_rate_causes": ("P8-28", "settle"), "test_allow_host": ("P8-30", "host-policy"),
}


def _tests():
    with open(TESTS, encoding="utf-8") as fh:
        return json.load(fh)["tests"]


def _sources():
    """id -> the text of the test function, from the static enumeration the P8-10 tool uses."""
    import boundary_tests as bt
    out = {}
    byid = {r["id"]: r for r in bt.enumerate_tests()}
    for t in _tests():
        r = byid.get(t["id"])
        if r is None:
            out[t["id"]] = None
            continue
        _tree, src = bt.tree_of(r["_defpath"])
        out[t["id"]] = bt.seg(src, r["_fn"]) or ""
    return out


def _golden_verdict(case_id, owner):
    path = os.path.join(ROOT, "conformance", "goldens", owner, case_id + ".json")
    try:
        with open(path, encoding="utf-8") as fh:
            stdout = json.load(fh)["observed"]["stdout"]
    except (OSError, KeyError, ValueError):
        return "<no golden>"
    return stdout.get("verdict") if isinstance(stdout, dict) else "<not json>"


def _kind(reason):
    return reason.split(":", 1)[0] if reason else None


def _moved(row, tid, vp, problems):
    """P8-30: a pending row that still belongs to P8-30 (the fallback owner, with `shoot-default` or, by module, `host-policy`) is given to the row that ports what the test drives, by name (C-16), when
    `st6_verb_pending.MOVES` says so. A move for a row the ledger would not leave under the fallback is stale and a problem."""
    if tid not in vp.MOVES:
        return
    if row["owner"] != "P8-30":
        problems.append("%s: st6_verb_pending moves it, but the ledger already owes it to %s (`%s`)" % (tid, row["owner"], row["tag"]))
        return
    owner, tag, why = vp.MOVES[tid]
    row.update(owner=owner, tag=tag, moved_from="P8-30",
               reason="moved forward by name from P8-30 (C-16), which ports `shoot` and not this: the test %s. Its case is a `%s` case of %s. (The ledger's first reason: %s)"
                      % (why, tag, owner, row["reason"]))


def build():
    import st5_verbs as sv
    import st6_verb_pending as vp
    tests = _tests()
    srcs = _sources()
    with open(CAPTURES, encoding="utf-8") as fh:
        caps = json.load(fh)["captures"]
    by_test = collections.defaultdict(list)
    for c in caps:
        by_test[c["test"]].append(c)
    entries = sv.entries()
    entry_by_key = {e["key"]: e for e in entries}
    problems = []
    rows = []
    ids = {t["id"] for t in tests}
    for tid in sorted((set(vp.HAND) | set(vp.MOVES) | set(getattr(vp, "DROPS", {}))) - ids):
        problems.append("%s: st6_verb_pending names a test that is not in the list" % tid)
    for tid in sorted((set(vp.HAND) | set(vp.MOVES)) & set(getattr(vp, "DROPS", {}))):
        problems.append("%s: st6_verb_pending both drops it and credits or moves it" % tid)
    for tid in sorted(set(vp.HAND) & set(vp.MOVES)):
        problems.append("%s: st6_verb_pending both credits it with a case and moves it" % tid)
    for t in tests:
        tid = t["id"]
        text = srcs.get(tid)
        if text is None:
            problems.append("%s: not in the tree" % tid)
            text = ""
        others = sorted({m.group(0).rstrip("(") for m in VERB.finditer(text)} - {"ritual.verify", "verify"})
        mine = by_test.get(tid, [])
        row = {"id": tid, "class": t["class"], "def": t["def"]}
        if tid in getattr(vp, "DROPS", {}):
            # P8-33: a WRITTEN drop (`st6_verb_pending.DROPS`): the test cannot be a case of any row, and the reason says what holds it instead
            kind, why = vp.DROPS[tid]
            row.update(status="dropped", kind=kind, reason=why)
            rows.append(row)
            continue
        done, left = [], []                       # (case id, verdict seen) and (kind, why)
        hand = vp.HAND.get(tid)
        if hand:
            # P8-30: a case written by hand for this test (its page needs a redirect or a second mount the automatic translation cannot serve). It stands for EVERY call of
            # the test, and is credited only when its golden reads a verdict the test's own process read (the loop below checks that, as for any case).
            seen = sorted({c["verdict"] for c in mine})
            if not seen:
                problems.append("%s: a hand case for a test with no recorded call has no verdict to be held to" % tid)
            for cid, owner in hand:
                got = _golden_verdict(cid, owner)
                done.append((cid, got if got in seen else (seen[0] if seen else got), owner))
            mine_calls = []
        else:
            mine_calls = mine
        for c in mine_calls:
            why = sv.skip_reason(c)
            if why is not None:
                left.append((_kind(why), why))
                continue
            e = entry_by_key.get(sv.capture_key(c))
            if e is None:
                left.append(("timing", "timing: the same call read more than one verdict in the recording run, so it is not a case"))
            elif e["excluded"]:
                left.append((_kind(e["excluded"]), e["excluded"]))
            else:
                done.append((e["id"], c["verdict"], e["owner"]))
        faithful = []
        for cid, verdict, owner in done:
            got = _golden_verdict(cid, owner)
            if got == "<no golden>" or got == "<not json>":
                problems.append("%s: case %s has no readable golden" % (tid, cid))
                left.append(("no-golden", "no-golden: case %s has no readable golden" % cid))
            elif got != verdict:
                # THE PAGE ALONE READS ANOTHER VERDICT than the test's process did: the test patches iris or injects a fault the CLI has no spelling for, so the case is a control
                # of the page and not the test's assertion. The case stays in the suite (it is right about the page); this test is not credited with it.
                left.append(("white-box", "white-box: the test's own process reads `%s` for this page (it patches iris or injects a fault), the page alone reads `%s` (case %s), so that case is not the test's assertion"
                             % (verdict, got, cid)))
            else:
                faithful.append((cid, verdict, owner))
        done = faithful
        cases = sorted({d[0] for d in done})
        if not mine:
            owner, tag = None, None
            for rx, ot in OWNERS:
                if any(rx.search(o) for o in others):
                    owner, tag = ot
                    break
            if owner is None:
                owner, tag = HELPER_OWNERS.get(t["module"].split(".")[-1], ("P8-30", "shoot-default"))
            row.update(status="pending", owner=owner, tag=tag,
                       reason=("the test makes no `ritual.verify` call: it drives %s%s, and the capture runner only records `ritual.verify`; its case is a `%s` case of %s"
                               % (", ".join("`%s`" % o for o in others) or "a verb through a class helper the extractor does not follow", "" if t["class"] == "b-verb" else " beside raw browser reads", tag, owner)))
            _moved(row, tid, vp, problems)
        elif done and not left and t["class"] == "b-verb" and not others:
            row.update(status="case", cases=cases)
        elif done:
            what = []
            if left:
                what.append("%d of its %d `ritual.verify` call(s) are not cases (%s)" % (len(left), len(mine), "; ".join(sorted({w for _k, w in left}))[:300]))
            if others:
                what.append("it also drives %s, which no case here reads" % ", ".join("`%s`" % o for o in others))
            if t["class"] != "b-verb":
                what.append("it also makes raw browser reads (`b-verb+raw`), which have no boundary form")
            row.update(status="partial", cases=cases, uncovered={"kind": "raw" if t["class"] != "b-verb" and not left and not others else (left[0][0] if left else "other-verb"),
                                                                  "reason": "; ".join(what)})
        else:
            kinds = sorted({k for k, _w in left})
            if kinds == ["needs-flag"]:
                row.update(status="pending", owner="P8-30", tag="shoot-default", reason="; ".join(sorted({w for _k, w in left}))[:400] + " (a later batch gives `shoot` or `verify` the spelling)")
                _moved(row, tid, vp, problems)
            else:
                row.update(status="dropped", kind=[k for k in kinds if k != "needs-flag"][0], reason="; ".join(sorted({w for _k, w in left}))[:400])
        rows.append(row)
    rows.sort(key=lambda r: r["id"])
    by_id = {r["id"]: r for r in rows}
    for tid in sorted(set(vp.MOVES) & ids):
        if by_id[tid].get("moved_from") != "P8-30":
            problems.append("%s: st6_verb_pending moves it, but the row is %s and not pending under P8-30" % (tid, by_id[tid]["status"]))
    counts = collections.Counter(r["status"] for r in rows)
    doc = {"format": 1, "count": len(rows), "counts": dict(sorted(counts.items())), "cases": sorted({c for r in rows for c in r.get("cases", [])}), "rows": rows}
    return doc, problems


def render(doc):
    rows = doc["rows"]
    c = doc["counts"]
    kinds = collections.Counter(r.get("kind") or (r.get("uncovered") or {}).get("kind") for r in rows if r["status"] in ("dropped", "partial"))
    by_mod = collections.defaultdict(collections.Counter)
    for r in rows:
        by_mod[r["id"].split(".")[1]][r["status"]] += 1
    out = ["# P8-12 ledger: the verb-shaped fixture tests and what each became", "",
           "Generated by `conformance/tools/verb_ledger.py` from `conformance/boundary/verb-tests.json` (the 808 tests of R6 section 1), `conformance/boundary/verb-captures.json` and",
           "`conformance/tools/st5_verbs.py`. One row per test in `conformance/LEDGER-P8-12-VERBS.json`; this page is the count. The statuses are the P8-10 ledger's (see the tool's docstring).", "",
           "| status | tests |", "|---|---:|"]
    for k in ("case", "partial", "dropped", "pending"):
        out.append("| %s | %d |" % (k, c.get(k, 0)))
    out.append("| **total** | **%d** |" % doc["count"])
    out += ["", "`partial` rows are tests a case holds only in part; they are not counted as covered. `pending` rows are NOT translated: they are the work that remains, each with the row that owns it.", "",
            "Distinct cases the ledger names: %d (`st-vt-*`, owner and tag per case in `st5_verbs.py`)." % len(doc["cases"]), "",
            "## Kinds of the rows that are not a case", "", "| kind | tests |", "|---|---:|"]
    for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        out.append("| %s | %d |" % (k, n))
    out += ["", "## Pending, by owning row", "", "| owner | tag | tests |", "|---|---|---:|"]
    pend = collections.Counter((r["owner"], r["tag"]) for r in rows if r["status"] == "pending")
    for (o, tg), n in sorted(pend.items()):
        out.append("| %s | `%s` | %d |" % (o, tg, n))
    out += ["", "## By module", "", "| module | case | partial | dropped | pending |", "|---|---:|---:|---:|---:|"]
    for m, cn in sorted(by_mod.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        out.append("| %s | %d | %d | %d | %d |" % (m, cn["case"], cn["partial"], cn["dropped"], cn["pending"]))
    return "\n".join(out) + "\n"


def owner_problems(doc, rows):
    """The debt held to the map (P8-12 review round 1). `rows` is `coverage_report.map_rows()` (`{row id: {"glyph", "tags", ...}}`).

    (1) Every `pending` row's (owner, tag) is a pair the owner's row LISTS on a `Cases:` line: a test owed to a row that does not list its tag is owed to nobody.
    (2) A porting row whose glyph is `x` owns no `pending` row: a row cannot close with the verb tests it owes untranslated. This is how the 540 pending tests are
        ENFORCED and not only written down; the row that owns them closes on its own Done-when AND on its pending count reaching 0."""
    out = []
    for r in doc["rows"]:
        if r["status"] != "pending":
            continue
        owner, tag = r["owner"], r["tag"]
        if owner not in rows:
            out.append("%s: pending, owned by %s, which is no row of the map" % (r["id"], owner))
        elif tag not in rows[owner]["tags"]:
            out.append("%s: pending as a `%s` case of %s, and %s does not list `%s` on a `Cases:` line" % (r["id"], tag, owner, owner, tag))
    pending = collections.Counter(r["owner"] for r in doc["rows"] if r["status"] == "pending")
    for owner, n in sorted(pending.items()):
        if owner in rows and rows[owner]["glyph"] == "x":
            out.append("%s is closed ([x]) and still owns %d pending verb-shaped test(s): translate them into cases before the row closes" % (owner, n))
    return out


def main(argv):
    doc, problems = build()
    import coverage_report as cr
    problems += owner_problems(doc, cr.map_rows())
    text_json = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    text_md = render(doc)
    if "--write" in argv:
        with open(OUT_JSON, "w", encoding="utf-8") as fh:
            fh.write(text_json)
        with open(OUT_MD, "w", encoding="utf-8") as fh:
            fh.write(text_md)
    elif "--check" in argv:
        for path, text in ((OUT_JSON, text_json), (OUT_MD, text_md)):
            try:
                have = open(path, encoding="utf-8").read()
            except OSError:
                have = None
            if have != text:
                problems.append("%s differs from what the sources give: run `python3 conformance/tools/verb_ledger.py --write`" % os.path.relpath(path, ROOT))
    print("verb ledger: %d tests: %s; %d case(s); %d problem(s)" % (doc["count"], ", ".join("%s %d" % kv for kv in doc["counts"].items()), len(doc["cases"]), len(problems)))
    for p in problems:
        print("  PROBLEM %s" % p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
