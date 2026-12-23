#!/usr/bin/env python3
"""P8-12: the coverage report and the tag report, generated from the goldens, the contract and the case files.

    python3 conformance/tools/coverage_report.py            # print the problems (an unexplained gap, a stale reason, an unowned case)
    python3 conformance/tools/coverage_report.py --write    # write conformance/COVERAGE-P8-12.md and conformance/TAGS-P8-12.md
    python3 conformance/tools/coverage_report.py --check    # exit 1 if either file differs from what this writes, or a problem remains

REACHED means a golden holds the state as the whole of a string, or as the first token of a string or of a line of one (`refused:x: why ...`):
the places a result puts its state, arm or verdict. A state named in the middle of prose (a help text, a reason that cites another arm) is NOT
reached, and the report says how many cases only mention it. The colon states are `conformance/contract/states.json` `classed_states` (189 when
the contract was extracted); the plain words are `plain_non_pass_words` (45). A state with no case has a written reason in `coverage_reasons.py`
or the report fails: no gap is unexplained, and a deferred state is never counted as covered.

THE TAG REPORT: every tag `conformance/OWNERS-P8.json` lists for a row, with the number of cases that carry it, and every case's (owner, tag) held to
a tag its owner row lists. No case is unowned (`owner` is exactly one row id that exists), no case carries a tag its row does not list, and a listed
tag with no case is either named in `coverage_reasons.TAGS_WITHOUT_CASES` with its own reason, or belongs to a row that is still OPEN and later than P8-12
(it gets the blanket `BATCH2` reason in the report). A tag with no case on a row that is closed (glyph `x`) or at or before P8-12 and no reason of its own fails.

THE SEAMS: a case that runs from an install copy with a source edit declares the edit's kind (`constant`, `cdp-rename` or `forced`); only the first two are credited with
reaching a state (`uncredited`), `schema.edit_kind_problem` reads each edit against its declared kind, and the report lists every seam case. THE PAIRS: a planted pair's
case reads the higher arm and its control the LOWER arm; each pair marked CANNOT has a class (`structural`, `unreached`, `exclusive`) the check holds it to (`pair_problems`).
THE FULL ID LISTS (the markdown prints the first ten of each state) are in `conformance/COVERAGE-P8-12.json`.
"""
import ast
import collections
import functools
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
from conformance.harness import schema  # noqa: E402
import coverage_reasons as R  # noqa: E402
import gen_state_cases as G  # noqa: E402

CONTRACT = os.path.join(ROOT, "conformance", "contract")
CASES = os.path.join(ROOT, "conformance", "cases")
GOLDENS = os.path.join(ROOT, "conformance", "goldens")
OWNERS = os.path.join(ROOT, "conformance", "OWNERS-P8.json")
COVERAGE_MD = os.path.join(ROOT, "conformance", "COVERAGE-P8-12.md")
COVERAGE_JSON = os.path.join(ROOT, "conformance", "COVERAGE-P8-12.json")
JUDGE = os.path.join(ROOT, "iris", "ritual_judge.py")
TAGS_MD = os.path.join(ROOT, "conformance", "TAGS-P8-12.md")
SHOWN = 10        # case ids printed per state in the markdown (the count is exact and the FULL list of every state is in COVERAGE-P8-12.json)


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def contract():
    states = _load(os.path.join(CONTRACT, "states.json"))
    arms = _load(os.path.join(CONTRACT, "arms.json"))
    return ([s["state"] for s in states["classed_states"]], [w["word"] for w in states["plain_non_pass_words"]], arms["arm_order"])


def case_files():
    out = {}
    for p in sorted(glob.glob(os.path.join(CASES, "*", "*.json"))):
        d = _load(p)
        out[d["id"]] = {"owner": d["owner"], "tag": d.get("tag"), "path": p, "face": d["face"], "stand_in": bool(d.get("stand_in")),
                        "needs": d.get("needs") or [], "install": d.get("install")}
    return out


def _leaves(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from _leaves(v)
    elif isinstance(o, list):
        for v in o:
            yield from _leaves(v)
    elif isinstance(o, str):
        yield o


_COMPARED = {}


def compared_for_equality(name, tree_of=None):
    """`[(file, line)]` of every `==`, `!=`, `is` or `is not` comparison under `iris/*.py` that holds the constant `name` (as a name or an attribute) in any operand: the REFERENCE VALUE of
    that comparison. Moving it moves the question and the check together, so the failure the state then reports is not one a real run read (`GIF_RESOLVER_RULE` is the string a
    command line is compared to, and the browser really carries the right one). An ordering (`depth > MAX_DEPTH`) is a bound and is not a hit. `tree_of` is a test's fake `{file: source}`."""
    sources = tree_of
    if sources is None:
        if not _COMPARED:
            for path in sorted(glob.glob(os.path.join(ROOT, "iris", "*.py"))):
                with open(path, encoding="utf-8") as fh:
                    _COMPARED[os.path.relpath(path, ROOT)] = fh.read()
        sources = _COMPARED
    hits = []
    for rel, text in sorted(sources.items()):
        for lineno, names in _equality_comparisons(text):
            if name in names:
                hits.append((rel, lineno))
    return hits


@functools.lru_cache(maxsize=None)
def _equality_comparisons(text):
    """`((lineno, names))` for every `==`, `!=`, `is` or `is not` comparison in `text`, in `ast.walk` order: `names` is every name and attribute any of its operands spells. Parsed and
    walked once per distinct text, because `compared_for_equality` is asked about hundreds of constants (one per seam case, per guard) and used to re-parse the whole package each time."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ()
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)) for op in node.ops):
            names = set()
            for sub in [node.left] + node.comparators:
                for n in ast.walk(sub):
                    if isinstance(n, ast.Name):
                        names.add(n.id)
                    elif isinstance(n, ast.Attribute):
                        names.add(n.attr)
            found.append((node.lineno, frozenset(names)))
    return tuple(found)


def constant_name(edit):
    """The UPPER_CASE name a `constant` edit assigns (`USE_TIMEOUT = 300.0` is `USE_TIMEOUT`), or None (a local such as `frames` is judged by `schema.edit_kind_problem`, not here)."""
    for pairs in edit.values():
        for old, _new in pairs:
            m = re.match(r"([A-Za-z_][A-Za-z0-9_]*) = ", old)
            if m and schema._CONST_NAME.match(m.group(1)):
                return m.group(1)
    return None


def reference_value_problem(inst, tree_of=None):
    """Why a `constant` edit is not a bound, or None: its name is the expected value of an equality check (`compared_for_equality`), so the state it reaches is a check that was
    moved to disagree and not a failure the code read. The author's remedy is `forced`."""
    if inst.get("kind") != "constant" or not inst.get("edit"):
        return None
    name = constant_name(inst["edit"])
    hits = compared_for_equality(name, tree_of) if name else []
    if not hits:
        return None
    return "%s is the reference value of an equality check (%s): moving it moves the question and the check together, so this is `forced`, not a bound" % (
        name, ", ".join("%s:%d" % h for h in hits[:3]))


def uncredited(cases):
    """The case ids whose golden is NOT evidence that a state was reached: a case that runs from an install copy with a source edit whose declared kind is `forced`, or
    whose kind is missing, unknown, or not what the edit is (`schema.edit_kind_problem`), or a `constant` whose name is the reference value of an equality check
    (`reference_value_problem`). A bound moved (`constant`) or a command refused (`cdp-rename`) is a real run of the real code reading a real failure; a rewritten condition
    is a forgery of the state it claims (the rule `coverage_reasons.py` applies to `leaked-browser`)."""
    out = set()
    for cid, c in cases.items():
        inst = c.get("install") or {}
        if inst.get("edit"):
            kind = inst.get("kind")
            if kind not in schema.CREDITED_EDIT_KINDS or schema.edit_kind_problem(inst["edit"], kind) or reference_value_problem(inst):
                out.add(cid)
    return out


def reach(words, skip=frozenset()):
    """`({word: ids that reach it}, {word: ids that only mention it}, {word: ids in `skip` that reach it})` over every golden. A case in `skip` (an uncredited seam
    case) never counts as reaching: it is listed apart, so the report can say a state is held only by a forced case."""
    rx = re.compile(r"(?<![A-Za-z0-9:_-])(%s)(?![A-Za-z0-9_-])" % "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)))
    reached = collections.defaultdict(set)
    mentioned = collections.defaultdict(set)
    forced = collections.defaultdict(set)
    for p in sorted(glob.glob(os.path.join(GOLDENS, "*", "*.json"))):
        g = _load(p)
        cid = g["id"]
        for text in _leaves(g["observed"]):
            for m in rx.finditer(text):
                w = m.group(1)
                if text == w or m.start() == 0 or text[m.start() - 1] == "\n":
                    (forced if cid in skip else reached)[w].add(cid)
                else:
                    mentioned[w].add(cid)
    return ({w: sorted(reached[w]) for w in words},
            {w: sorted(mentioned[w] - reached[w] - forced[w]) for w in words},
            {w: sorted(forced[w]) for w in words})


def _group_of(word, groups):
    for states, kind, why in groups:
        if word in states:
            return kind, why
    return None


def _ids(ids):
    shown = ", ".join("`%s`" % i for i in ids[:SHOWN])
    return shown + (" (+%d more: all %d ids are in `COVERAGE-P8-12.json`)" % (len(ids) - SHOWN, len(ids)) if len(ids) > SHOWN else "")


def seam_problems(cases):
    """Every install.edit held to what it declares: a `kind` that is one of `schema.EDIT_KINDS`, the edit read against it (`schema.edit_kind_problem`), and each `old` text
    present exactly once in the REAL source it edits (a seam is a swap of real text, never an invention)."""
    out = []
    for cid, c in sorted(cases.items()):
        inst = c.get("install") or {}
        if not inst.get("edit"):
            continue
        kind = inst.get("kind")
        why = schema.edit_kind_problem(inst["edit"], kind)
        if why:
            out.append("case %s: install.kind %r: %s" % (cid, kind, why))
        why = reference_value_problem(inst)
        if why:
            out.append("case %s: install.kind 'constant': %s" % (cid, why))
        for rel, pairs in inst["edit"].items():
            try:
                with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                out.append("case %s edits %s, which is not a file of the tree" % (cid, rel))
                continue
            for old, _new in pairs:
                if text.count(old) != 1:
                    out.append("case %s: the text it swaps occurs %d times in %s (it must occur once): %r" % (cid, text.count(old), rel, old[:50]))
    return out


def pair_problems(pairs, cases, reached):
    """The 31 pairs held to their cases and to the reason class of each `cannot`."""
    out = []
    def arm_of(cid):
        path = os.path.join(GOLDENS, cases[cid]["owner"], cid + ".json")
        if not os.path.exists(path):
            return "<no golden>"
        return (_load(path)["observed"]["stdout"] or {}).get("arm")
    for p in pairs:
        if p["status"] == "planted":
            for cid in p["cases"] + p["controls"]:
                if cid not in cases:
                    out.append("pair %d names case %s and no file holds it" % (p["index"], cid))
            if p["winner"] != p["higher"]:
                out.append("pair %d: the case is to read the HIGHER arm %s, the table says %s" % (p["index"], p["higher"], p["winner"]))
            if p["control_reads"] != p["lower"]:
                out.append("pair %d: a control must read the pair's LOWER arm %s, never a blindness twin or another arm (the table says %s)" % (p["index"], p["lower"], p["control_reads"]))
            for cid in p["cases"]:
                if cid in cases and arm_of(cid) != p["winner"]:
                    out.append("pair %d: %s reads %s, not %s" % (p["index"], cid, arm_of(cid), p["winner"]))
            for cid in p["controls"]:
                if cid in cases and arm_of(cid) != p["lower"]:
                    out.append("pair %d: control %s reads %s, not the lower arm %s" % (p["index"], cid, arm_of(cid), p["lower"]))
        elif not (p["note"] and p["status"] in ("unplantable", "deferred")):
            out.append("pair %d has neither a case nor a written reason" % p["index"])
        elif p["status"] == "unplantable":
            cls, args = p.get("cls"), p.get("cls_args") or []
            if cls == "structural":
                if not (p["higher"] in ("pass", "unreachable") or p["lower"] in ("pass", "unreachable")):
                    out.append("pair %d is marked structural and neither arm is `pass` or the bare `unreachable`" % p["index"])
            elif cls == "unreached":
                if not args or not set(args) <= {p["higher"], p["lower"]}:
                    out.append("pair %d is marked unreached and names no arm of the pair" % p["index"])
                for arm in args:
                    if reached.get(arm):
                        out.append("pair %d is marked cannot because no case reaches %s, and %d golden(s) do (%s): the reason is contradicted"
                                   % (p["index"], arm, len(reached[arm]), ", ".join(reached[arm][:3])))
            elif cls == "exclusive":
                with open(JUDGE, encoding="utf-8") as fh:
                    lines = fh.read().split("\n")
                for n in args:
                    if not (0 < n <= len(lines) and "ev.settled" in lines[n - 1]):
                        out.append("pair %d cites iris/ritual_judge.py:%d for the settled split, and that line does not hold `ev.settled`" % (p["index"], n))
                if len(args) != 2:
                    out.append("pair %d is marked exclusive and cites %d line(s), not the two of its arms" % (p["index"], len(args)))
            elif cls == "unplanted":
                if not (p.get("note") or "").strip():
                    out.append("pair %d is marked unplanted and gives no reason" % p["index"])
                with open(JUDGE, encoding="utf-8") as fh:
                    lines = fh.read().split("\n")
                if len(args) != 1:
                    out.append("pair %d is marked unplanted and cites %d line(s), not the one second way in" % (p["index"], len(args)))
                for n in args:
                    if not 0 < n <= len(lines):
                        out.append("pair %d cites iris/ritual_judge.py:%d, which is not a line" % (p["index"], n))
                        continue
                    if "ev.settled" in lines[n - 1]:
                        out.append("pair %d cites iris/ritual_judge.py:%d as a way in that does not read `ev.settled`, and that line reads it" % (p["index"], n))
                    if '_arm("%s")' % p["higher"] not in "\n".join(lines[n - 1:n + 12]):
                        out.append("pair %d cites iris/ritual_judge.py:%d, and the 12 lines from it do not return the pair's higher arm %s" % (p["index"], n, p["higher"]))
            else:
                out.append("pair %d is marked cannot-be-planted without a reason class (structural, unreached, exclusive or unplanted)" % p["index"])
            for ev in p.get("evidence") or []:
                for cid in (ev["case"], ev["control"]):
                    if cid not in cases:
                        out.append("pair %d keeps case %s and no file holds it" % (p["index"], cid))
                if ev["case"] in cases and arm_of(ev["case"]) != ev["reads"]:
                    out.append("pair %d: kept case %s reads %s, not %s" % (p["index"], ev["case"], arm_of(ev["case"]), ev["reads"]))
                if ev["control"] in cases and arm_of(ev["control"]) != ev["over"]:
                    out.append("pair %d: the control %s of kept case reads %s, not %s" % (p["index"], ev["control"], arm_of(ev["control"]), ev["over"]))
    return out


def problems():
    """Every reason the reports cannot be trusted as they stand: a list of text. Empty means no unexplained gap, no stale reason, every
    pair row held to its cases, every seam held to its kind, every case owned."""
    out = []
    states, plain, order = contract()
    cases = case_files()
    skip = uncredited(cases)
    reached, _mentioned, _forced = reach(states + plain, skip)
    for words, groups, label in ((states, R.STATE_GROUPS, "state"), (plain, R.PLAIN_GROUPS, "plain word")):
        listed = collections.Counter(w for g in groups for w in g[0])
        for w, n in listed.items():
            if n > 1:
                out.append("%s %s is in two reason groups" % (label, w))
            if w not in words:
                out.append("reason names a %s the contract does not have: %s" % (label, w))
            elif reached[w]:
                out.append("stale reason: %s %s now has cases (%s) and still has a written reason" % (label, w, ", ".join(reached[w][:3])))
        for w in words:
            if not reached[w] and w not in listed:
                out.append("unexplained gap: %s %s has no case and no written reason" % (label, w))
    pairs = G.build_pair_table()
    if [p["higher"] for p in pairs] != order[:-1] or [p["lower"] for p in pairs] != order[1:]:
        out.append("the pair table is not the 31 adjacent pairs of ARM_ORDER in order")
    out += pair_problems(pairs, cases, reached)
    out += seam_problems(cases)
    out += tag_problems(cases)
    return out


# ---- tags ---------------------------------------------------------------------------------------------------------------------------------------
def map_rows():
    """`{row id: {"glyph", "tags": set, "title"}}` from `conformance/OWNERS-P8.json`, the owner rows and their tags (frozen from the port's session map)."""
    return {row: {"glyph": r["glyph"], "tags": set(r["tags"]), "title": r["title"]} for row, r in _load(OWNERS)["rows"].items()}


def tag_problems(cases):
    out = []
    rows = map_rows()
    count = collections.Counter((c["owner"], c["tag"]) for c in cases.values())
    for cid, c in cases.items():
        if c["owner"] not in rows:
            out.append("case %s is owned by %s, which is no row of the map" % (cid, c["owner"]))
        elif c["tag"] is None:
            out.append("case %s has no tag" % cid)
        elif c["tag"] not in rows[c["owner"]]["tags"]:
            out.append("case %s carries tag `%s`, which %s does not list on a `Cases:` line" % (cid, c["tag"], c["owner"]))
        if os.path.basename(os.path.dirname(c["path"])) != c["owner"]:
            out.append("case %s is filed under %s but owned by %s" % (cid, os.path.basename(os.path.dirname(c["path"])), c["owner"]))
    for row, info in sorted(rows.items()):
        for tag in sorted(info["tags"]):
            if count[(row, tag)] == 0 and (row, tag) not in R.TAGS_WITHOUT_CASES:
                # an OPEN row after this one carries the blanket BATCH2 reason (its cases are written with it); a row that is CLOSED (glyph `x`) or at or before
                # the row this check was written in (P8-12) has no such excuse: a listed tag with no case and no reason of its own is a gap
                if info["glyph"] == "x" or _row_key(row) <= _row_key(R.TAG_CHECK_FROM):
                    out.append("%s lists the tag `%s` and no case carries it, and it has no reason in `coverage_reasons.TAGS_WITHOUT_CASES` (a closed row, or a row at or before %s, "
                               "gets no blanket reason)" % (row, tag, R.TAG_CHECK_FROM))
            elif count[(row, tag)] > 0 and (row, tag) in R.TAGS_WITHOUT_CASES:
                out.append("stale reason: %s `%s` now has %d case(s) and still has a written reason" % (row, tag, count[(row, tag)]))
    for (row, tag) in R.TAGS_WITHOUT_CASES:
        if row not in rows or tag not in rows[row]["tags"]:
            out.append("TAGS_WITHOUT_CASES names %s `%s`, which `conformance/OWNERS-P8.json` does not list" % (row, tag))
    return out


def tags_markdown():
    cases = case_files()
    rows = map_rows()
    count = collections.Counter((c["owner"], c["tag"]) for c in cases.values())
    per_owner = collections.Counter(c["owner"] for c in cases.values())
    lines = ["# The case tags (P8-12)", "",
             "Generated by `python3 conformance/tools/coverage_report.py --write` from `conformance/OWNERS-P8.json` (the rows and the tags each lists) and `conformance/cases/`. "
             "`tests/test_conformance_harness.py` regenerates it and fails on drift.", "",
             "Every case has exactly one owner (`owner`) and one tag the owner's row lists. %d cases, %d owning rows, %d (row, tag) pairs carry a case, and "
             "%d listed pairs carry none (each with its reason below)." % (
                 len(cases), len(per_owner), len([1 for v in count.values() if v]), 0), ""]
    # the last number is filled after the table is built
    table = ["| Row | Tag | Cases | Why none |", "|---|---|---:|---|"]
    none = 0
    for row in sorted(rows, key=_row_key):
        for tag in sorted(rows[row]["tags"]):
            n = count[(row, tag)]
            why = ""
            if n == 0:
                none += 1
                kind, text = R.TAGS_WITHOUT_CASES.get((row, tag), R.BATCH2)
                why = "%s: %s" % (kind, text)
            table.append("| %s | `%s` | %d | %s |" % (row, tag, n, why))
    lines[-2] = lines[-2].replace("0 listed pairs", "%d listed pairs" % none)
    lines += table + ["", "## Cases per owning row", "", "| Row | Cases |", "|---|---:|"]
    for row in sorted(per_owner, key=_row_key):
        lines.append("| %s | %d |" % (row, per_owner[row]))
    lines.append("| **all** | **%d** |" % len(cases))
    return "\n".join(lines) + "\n"


def _row_key(row):
    m = re.match(r"P(\d)-(\d+)([a-z]?)", row)
    return (int(m.group(1)), int(m.group(2)), m.group(3))


# ---- the coverage report -------------------------------------------------------------------------------------------------------------------
def _seam_cases(cases):
    return {cid: c for cid, c in cases.items() if (c.get("install") or {}).get("edit")}


def coverage_data():
    """Everything the markdown and the JSON say, computed once: `(states, plain, order, cases, pairs, reached, mentioned, forced, skip)`."""
    states, plain, order = contract()
    cases = case_files()
    skip = uncredited(cases)
    reached, mentioned, forced = reach(states + plain, skip)
    return states, plain, order, cases, G.build_pair_table(), reached, mentioned, forced, skip


def coverage_json():
    """The FULL id list of every state and word (the markdown prints the first `SHOWN`): `reached_by` is the credited cases, `forced_only` the cases of an uncredited
    seam that hold the word (listed apart, never counted), `pairs` the 31 rows with every case id."""
    states, plain, _order, _cases, pairs, reached, _mentioned, forced, _skip = coverage_data()
    doc = {"format": 1, "colon_states": {s: {"reached_by": reached[s], "forced_only": forced[s]} for s in states},
           "plain_words": {w: {"reached_by": reached[w], "forced_only": forced[w]} for w in plain},
           "pairs": [{k: p[k] for k in ("index", "higher", "lower", "status", "cases", "controls", "evidence") if k in p} for p in pairs]}
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def coverage_markdown():
    states, plain, order, cases, pairs, reached, mentioned, forced, skip = coverage_data()
    n_reached = len([s for s in states if reached[s]])
    p_reached = len([w for w in plain if reached[w]])
    by_kind = collections.Counter()
    for s in states:
        if not reached[s]:
            by_kind[_group_of(s, R.STATE_GROUPS)[0]] += 1
    pby_kind = collections.Counter()
    for w in plain:
        if not reached[w]:
            pby_kind[_group_of(w, R.PLAIN_GROUPS)[0]] += 1
    planted = [p for p in pairs if p["status"] == "planted"]
    seam = _seam_cases(cases)
    credited_seam = {cid for cid in seam if cid not in skip}
    seam_only = lambda w: bool(reached[w]) and all(c in credited_seam for c in reached[w])
    seam_states = [s for s in states if seam_only(s)]
    seam_plain = [w for w in plain if seam_only(w)]
    forced_states = [s for s in states if not reached[s] and forced[s]]
    forced_plain = [w for w in plain if not reached[w] and forced[w]]
    kinds = collections.Counter((c["install"].get("kind") or "none") for c in seam.values())
    cannot = [p for p in pairs if p["status"] == "unplantable"]
    out = ["# Coverage of the contract by the suite (P8-12)", "",
           "Generated by `python3 conformance/tools/coverage_report.py --write` from `conformance/goldens/` and `conformance/contract/`; "
           "`tests/test_conformance_harness.py` regenerates it and fails on drift or on a gap with no written reason. "
           "A state is REACHED when a golden holds it as the whole of a string or as the first token of a string or a line "
           "(where a result puts its state, arm or verdict); a state only named inside prose is not reached. The first %d case ids of each state are printed; "
           "`conformance/COVERAGE-P8-12.json` holds every id of every state, word and pair." % SHOWN, "",
           "## Numbers", "",
           "- %d cases (%d CLI, %d MCP, %d stand-in) in %d owning rows." % (
               len(cases), len([c for c in cases.values() if c["face"] == "cli"]), len([c for c in cases.values() if c["face"] == "mcp"]),
               len([c for c in cases.values() if c["stand_in"]]), len(set(c["owner"] for c in cases.values()))),
           "- colon states: **%d of %d reached** by at least one case; %d have no case and a written reason (%s)." % (
               n_reached, len(states), len(states) - n_reached, ", ".join("%d %s" % (n, k) for k, n in sorted(by_kind.items()))),
           "- plain non-pass words: **%d of %d reached**; %d have no case and a written reason (%s)." % (
               p_reached, len(plain), len(plain) - p_reached, ", ".join("%d %s" % (n, k) for k, n in sorted(pby_kind.items()))),
           "- unexplained gaps: **0** (the test fails on one). A `deferred` state is a state the frozen Python reaches and no case drives yet: it is not covered.",
           "- reached ONLY through a SEAM: %d colon states and %d plain words have no case but one that runs from an install copy with a source edit that is a `constant` (a documented bound "
           "given another value) or a `cdp-rename` (a CDP command named something a real Chrome refuses): the real code reads a real failure. The state is the one the Python emits when that "
           "bound or command fails; a Rust binary is refused those cases until the porting row that owns the state names a Rust-side seam. They are marked SEAM in the tables." % (len(seam_states), len(seam_plain)),
           "- FORCED seam cases are NOT credited: %d of the %d seam cases declare `forced` (a rewritten condition, an injected exception or bytes), and a state they alone hold is counted as having "
           "no case (%d colon states and %d plain words, each with a written reason and the forced ids in its row). Seam kinds: %s." % (
               len(skip), len(seam), len(forced_states), len(forced_plain), ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items()))),
           "- adjacent arm pairs: %d of %d planted on one page with a case (%d of them the same defect with and without a settle budget), "
           "%d cannot be planted at the boundary (%s), %d are deferred with what each needs." % (
               len(planted), len(pairs), len([p for p in planted if p["index"] in (17, 20, 22, 24)]), len(cannot),
               ", ".join("%d %s" % (n, k) for k, n in sorted(collections.Counter(p["cls"] for p in cannot).items())),
               len([p for p in pairs if p["status"] == "deferred"])), "",
           "## The 31 adjacent pairs of ARM_ORDER", "",
           "`ARM_ORDER` has 32 entries (`conformance/contract/arms.json`); pair N is entry N over entry N+1, and the higher must win on a page that holds both defects. "
           "`Case` plants both on one page and must read the higher arm. `Control` plants the lower defect alone and must read the pair's LOWER arm (the check refuses a control that reads "
           "a blindness twin or any other arm); its own flags are in its case file. A pair marked CANNOT carries a class the check holds it to: `structural` (an arm is `pass` or the bare "
           "`unreachable`), `unreached` (an arm of it is a state no golden reaches: the check fails when one does) or `exclusive` (the arms are read from opposite sides of `ev.settled` "
           "in the judge: each cited line must hold it) or `unplanted` (no page was found that holds both, because an arm has a second way in that does not depend on `ev.settled`; the reason is written and the one cited judge line must not read `ev.settled` and must return the higher arm). A kept case beside a CANNOT pair shows another pair.", "",
           "| # | Higher | Lower | Status | Case | Control (reads) | Note |", "|---:|---|---|---|---|---|---|"]
    for p in pairs:
        case = ", ".join("`%s`" % c for c in p["cases"]) or "none"
        control = ", ".join("`%s` (%s)" % (c, p["control_reads"]) for c in p["controls"]) or "none"
        status = p["status"].upper() + (" (%s)" % p["cls"] if p.get("cls") else "")
        for ev in p.get("evidence") or []:
            case += "; kept `%s` shows `%s` over `%s` (pair %d)" % (ev["case"], ev["reads"], ev["over"], ev["over_index"])
            control = "`%s` (%s)" % (ev["control"], ev["over"])
        out.append("| %d | `%s` | `%s` | %s | %s | %s | %s |" % (p["index"], p["higher"], p["lower"], status, case, control, p["note"]))
    out += ["", "## Seam cases", "",
            "Every case that runs from an install copy with a source edit (`install.edit`), the kind it declares and whether it is credited with reaching a state. `constant` and `cdp-rename` are "
            "credited; `forced` never is. The edit is read against its kind by `schema.edit_kind_problem` when the case loads and again by this report.", "",
            "| Case | Owner | Kind | Credited | Edits |", "|---|---|---|---|---|"]
    for cid in sorted(seam):
        c = seam[cid]
        out.append("| `%s` | %s | %s | %s | %s |" % (cid, c["owner"], c["install"].get("kind"), "no" if cid in skip else "yes", ", ".join("`%s`" % f for f in sorted(c["install"]["edit"]))))
    out += ["", "## Colon states", "", "| State | Cases | Reached by | Why none |", "|---|---:|---|---|"]
    for s in states:
        if reached[s]:
            out.append("| `%s` | %d | %s%s | |" % (s, len(reached[s]), "SEAM only: " if seam_only(s) else "", _ids(reached[s])))
        else:
            kind, why = _group_of(s, R.STATE_GROUPS)
            note = " (named in prose of %d case(s))" % len(mentioned[s]) if mentioned[s] else ""
            if forced[s]:
                note += " (held only by FORCED seam case(s), not credited: %s)" % ", ".join("`%s`" % c for c in forced[s])
            out.append("| `%s` | 0 | | **%s**: %s%s |" % (s, kind, why, note))
    out += ["", "## Plain non-pass words", "", "| Word | Cases | Reached by | Why none |", "|---|---:|---|---|"]
    for w in plain:
        if reached[w]:
            out.append("| `%s` | %d | %s%s | |" % (w, len(reached[w]), "SEAM only: " if seam_only(w) else "", _ids(reached[w])))
        else:
            kind, why = _group_of(w, R.PLAIN_GROUPS)
            note = " (held only by FORCED seam case(s), not credited: %s)" % ", ".join("`%s`" % c for c in forced[w]) if forced[w] else ""
            out.append("| `%s` | 0 | | **%s**: %s%s |" % (w, kind, why, note))
    return "\n".join(out) + "\n"


def _outputs():
    return ((COVERAGE_MD, coverage_markdown), (COVERAGE_JSON, coverage_json), (TAGS_MD, tags_markdown))


def write_all():
    for path, make in _outputs():
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(make())


def drift():
    out = []
    for path, make in _outputs():
        have = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                have = fh.read()
        if have != make():
            out.append(os.path.relpath(path, ROOT))
    return out


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    probs = problems()
    for p in probs:
        print("PROBLEM: %s" % p)
    if "--write" in argv:
        write_all()
        print("wrote %s (%d problem(s))" % (", ".join(os.path.relpath(p, ROOT) for p, _m in _outputs()), len(probs)))
        return 1 if probs else 0
    if "--check" in argv:
        for d in drift():
            print("DRIFT: %s differs from what this writes" % d)
        return 1 if (probs or drift()) else 0
    return 1 if probs else 0


if __name__ == "__main__":
    sys.exit(main())
