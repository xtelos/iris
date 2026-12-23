"""P8-07: the comparator and the normaliser. This is where C-18 is enforced at compare time.

`compare(case, golden, actual, entries)` walks two observed trees and returns the differences. What it will and
will not do, each pinned by a negative control:

  * Key sets, list lengths and types are ALWAYS compared exactly. A rule can only change how a LEAF value is
    compared, so a `key set` rule on a sweep row (the C-18 review finding) does not exist.
  * A leaf that is Exact (by its name, or because its value is a boolean, a null or a state or verdict word in
    either answer) is compared exactly WHATEVER the case declares. The loader refuses such a declaration; this is
    the second lock, for a case that reached the comparator some other way.
  * A relaxed rule applies only where an ALLOWED-DIFFERENCES entry of that rule covers the path and its `when`
    holds on both answers. Otherwise the leaf is compared exactly.
  * Whatever the rule, a leading `refused:x` / `unverified:x` token of a string must be equal (the reason's
    leading token is Exact).
  * A normaliser may not change an Exact value: it raises instead.

Pure stdlib, Python 3.10.
"""
import json
import math
import re

from conformance.harness import forms
from conformance.harness import schema

MISSING = schema.MISSING


def join(path, key):
    return key if not path else "%s.%s" % (path, key)


# ---------------------------------------------------------------------------
# the normaliser
# ---------------------------------------------------------------------------
def usage_signature(text):
    """argparse's usage and error text reduced to what is contract, or None when it does not look like argparse's.

    C-22 lets argparse's WORDING differ: the wrapping and metavars of the usage block, and the `<prog>: error:`
    framing. It does not let the answer change WHICH parser refused, which flags and verbs that parser offers, or what
    the error says (that text names the refused argument and, where iris wrote it, is iris's own fixed prose, which
    D-4 keeps Exact). So the signature keeps all of those and drops only the boilerplate:

        usage_prog   the program words of the usage line (`iris shoot`)
        flags        every option spelling in the usage block, sorted (so a missing or extra flag differs)
        choices      each `{a,b,c}` group in order, each sorted (so a missing or extra verb differs)
        error_prog   the parser named in `<prog>: error: ...` (or None)
        error        the message after `error: `, EXACT
        rest         every other line, exact
    """
    if not isinstance(text, str):
        return None
    lines = text.split("\n")
    if not lines or not lines[0].startswith("usage:"):
        return None
    i = 1
    while i < len(lines) and lines[i][:1] in (" ", "\t"):
        i += 1
    block = " ".join(ln.strip() for ln in lines[:i])[len("usage:"):].strip()
    rest = lines[i:]
    while rest and not rest[-1].strip():
        rest.pop()
    error = error_prog = None
    others = []
    for ln in rest:
        m = re.match(r"^(\S+(?: \S+)*?): error: (.*)$", ln)
        if m and error is None:
            error_prog, error = m.group(1), m.group(2)
        else:
            others.append(ln)
    return {"usage_prog": re.split(r"\s(?=[\[{<-])", block, maxsplit=1)[0],
            "flags": sorted(set(re.findall(r"(?<![\w-])--?[A-Za-z][\w-]*", block))),
            "choices": [sorted(g.split(",")) for g in re.findall(r"\{([^}]*)\}", block)],
            "error_prog": error_prog, "error": error, "rest": others}


def exact_leaf_in(value, path):
    """The path of the first Exact leaf (by name or by value) inside `value`, or None."""
    if isinstance(value, dict):
        for k, v in value.items():
            hit = exact_leaf_in(v, join(path, k))
            if hit:
                return hit
        return None
    if isinstance(value, list):
        for i, v in enumerate(value):
            hit = exact_leaf_in(v, "%s[%d]" % (path, i))
            if hit:
                return hit
        return None
    return path if schema.is_exact_leaf(path, value) else None


def normalise(tree, replace_pairs=(), entries=()):
    """A copy of `tree` with private paths turned into tokens (`replace_pairs`, the harness's own, applied to the
    run's root only) and the `normaliser` entries applied. Raises `CaseRefused("normaliser-touches-exact")`
    when any rule would CHANGE a value that is Exact, or change the leading `refused:x` token of a text: the
    refusal is loud on purpose, a normaliser that quietly equated two verdicts is the false green C-18 exists to stop."""
    norms = [e for e in entries if e.get("kind") == "normaliser"]
    drops = [e for e in norms if e["op"] == "drop-rows"]
    masks = [e for e in norms if e["op"] == "mask-regex"]
    sigs = [e for e in norms if e["op"] == "argparse-signature"]

    def holds(e, path):
        when = e.get("when")
        if not when:
            return True
        got = schema.lookup(tree, schema.resolve_when_path(when["path"], path))
        return got == when["equals"] and type(got) is type(when["equals"])

    def walk(v, path):
        if isinstance(v, dict):
            return {k: walk(x, join(path, k)) for k, x in v.items()}
        if isinstance(v, list):
            rows = v
            for e in drops:
                if any(schema.path_matches(f, path) for f in e["fields"]) and holds(e, path):
                    keep = []
                    for r in rows:
                        if isinstance(r, dict) and all(r.get(k) == x for k, x in e["where"].items()):
                            # RUN-TIME LOCK: a dropped row may carry no Exact leaf. Otherwise a free selector would drop a
                            # row whose verdict changed (pass -> fail:blank) and the two answers would read equal.
                            bad = exact_leaf_in(r, "%s[%d]" % (path, len(keep)))
                            if bad:
                                raise schema.CaseRefused("normaliser-touches-exact", "drop-rows would remove a row carrying "
                                                         "the Exact value at %s (C-18)" % bad)
                            continue
                        keep.append(r)
                    rows = keep
            return [walk(x, "%s[%d]" % (path, i)) for i, x in enumerate(rows)]
        if isinstance(v, str):
            new = v
            for lit, tok in replace_pairs:
                new = new.replace(lit, tok)
            for e in sigs:
                if any(schema.path_matches(f, path) for f in e["fields"]) and holds(e, path):
                    sig = usage_signature(new)
                    if sig is not None:
                        return sig
            for e in masks:
                if any(schema.path_matches(f, path) for f in e["fields"]) and holds(e, path):
                    new = re.sub(e["pattern"], e["replace"], new)
            if new != v and schema.is_exact_leaf(path, v):
                raise schema.CaseRefused("normaliser-touches-exact",
                                         "a normaliser would change the Exact value at %s (C-18)" % path)
            if new != v and schema.leading_token(new) != schema.leading_token(v):
                raise schema.CaseRefused("normaliser-touches-exact",
                                         "a normaliser would change the leading state token of the text at %s (C-18)" % path)
            return new
        return v
    return walk(tree, "")


# ---------------------------------------------------------------------------
# the comparator
# ---------------------------------------------------------------------------
def _is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def exact_equal(g, a):
    if isinstance(g, bool) or isinstance(a, bool):
        return isinstance(g, bool) and isinstance(a, bool) and g == a
    if _is_num(g) and _is_num(a):
        # `2` and `2.0` are DIFFERENT: D-4 lets float REPR differ (key order, spelling), not the type of a value, and a
        # Rust field typed f64 where Python holds an int breaks a consumer's `range(n)`. Not-pass side on a doubt.
        if type(g) is not type(a):
            return False
        return g == a or (isinstance(g, float) and math.isnan(g) and math.isnan(a))
    return type(g) is type(a) and g == a


def _hex(c):
    m = re.match(r"^#([0-9a-f]{6})$", c) if isinstance(c, str) else None
    return tuple(int(m.group(1)[i:i + 2], 16) for i in (0, 2, 4)) if m else None


class Redactor:
    """Never print a value that carries a case's `forbid`: a credential row's diff must not become the leak.

    The value itself is tested (and its str and JSON), in every escaped form and case-folded, BEFORE any `repr` is
    taken: `repr` escapes a backslash or a newline, which is what defeated the first version (T-07)."""

    def __init__(self, forbid):
        self.forbid = list(forbid)

    def has(self, value):
        return forms.contains(self.forbid, value)

    def short(self, v):
        if self.has(v) or self.has(repr(v)):
            return "<redacted: matches a forbid pattern>"
        text = repr(v)
        return text if len(text) <= 160 else text[:157] + "..."

    def clean(self, text):
        return "<redacted: matches a forbid pattern>" if self.has(text) else text


def compare(case, golden, actual, entries, forbid=None):
    """Differences between the golden's observed tree and the replay's, both already normalised.
    Each is `{path, rule, why, golden, actual}`."""
    diffs, binds = [], {}
    declared = list(case["expect"].items())
    chosen = {}
    red = Redactor(forbid if forbid is not None else case["forbid"])

    def diff(path, rule, why, g=MISSING, a=MISSING):
        diffs.append({"path": red.clean(path), "rule": rule, "why": red.clean(why),
                      "golden": "-" if g is MISSING else red.short(g), "actual": "-" if a is MISSING else red.short(a)})

    def declared_for(path):
        """The key that governs `path`: the first matching key, as ever. One exception, and only between `bind` keys: a document of its own
        binds under its own name. When the first match is a `bind` and another matching `bind` key is the same key with a concrete array
        index where the first has `[*]` (`messages[11].payload**.backend_node_id` beside `messages[*].payload**.backend_node_id`), the more
        specific one governs. Node ids come from a counter per renderer, so two documents of one run (two tabs) hold ids that collide by
        chance: bound under one name they read as a single thing; a case that names its second document's ids apart is held to that
        document alone, and every occurrence inside ONE document is still held to the golden's pattern. No other pair of keys is
        ranked: a range beside a range keeps the first match, which is how every case written before this was judged."""
        if path in chosen:
            return chosen[path]
        hits = [(pattern, rule) for pattern, rule in declared if schema.path_matches(pattern, path)]
        found = hits[0] if hits else (None, None)
        if hits and hits[0][1]["rule"] == "bind":
            binds = [h for h in hits if h[1]["rule"] == "bind"]
            for pattern, rule in binds:
                if not any(schema.index_specialises(other, pattern) for other, _ in binds):
                    found = (pattern, rule)
                    break
        chosen[path] = found
        return found

    def when_holds(entry, path):
        when = entry.get("when")
        if not when:
            return True
        wp = schema.resolve_when_path(when["path"], path)
        return (schema.lookup(golden, wp) == when["equals"] and schema.lookup(actual, wp) == when["equals"]
                and type(schema.lookup(golden, wp)) is type(when["equals"]))

    def class_entry(path):
        """The `list-class` entry that covers the list at `path` (it applies to every case, as a normaliser does), or None."""
        for e in entries:
            if e.get("kind") == "list-class" and any(schema.path_matches(f, path) for f in e["fields"]) and when_holds(e, path):
                return e
        return None

    def _page_time(row, e):
        """The start of a page gap (not one of the `overlap_whys` groups) as a number, else None."""
        if isinstance(row, dict) and row.get("why") not in e["overlap_whys"]:
            t = row.get(e["timing_keys"][0])
            if _is_num(t) and math.isfinite(t):
                return t
        return None

    def classed_list(e, g, a, path):
        """The `list-class` rule for a list of gap rows (D-4, entry `film-gaps-no-frames-class`).

        The rows the entry's `where` does NOT select are compared exactly, in order, field by field (their timing fields
        fall under whatever range the case declares, as everywhere). The rows it DOES select are a timing-derived class:
        how many there are is a range, where they sit is checked, and their timing is a range. Nothing about the other rows
        is ever relaxed, so a missing or extra gap of another kind reads different."""
        where, timing = e["where"], tuple(e["timing_keys"])
        slack, floor_s = e["slack_s"], e["min_row_seconds"]
        parent = path.rsplit(".", 1)[0] if "." in path else ""

        def is_class(r):
            return isinstance(r, dict) and all(r.get(k) == x for k, x in where.items())
        split = {}
        for label, rows in (("golden", g), ("actual", a)):
            others, cls = [], []
            for i, r in enumerate(rows):
                if is_class(r):
                    cls.append((len(others), r, i))
                else:
                    others.append((i, r))
            split[label] = (others, cls)
        (go, gc), (ao, ac) = split["golden"], split["actual"]
        # 1. every row that is not of the class: exactly, count and order and fields
        if len(go) != len(ao):
            diff(path, "exact", "count differs among the gaps that are not %s: golden %d, actual %d"
                 % (where, len(go), len(ao)), [r.get("why") if isinstance(r, dict) else r for _i, r in go],
                 [r.get("why") if isinstance(r, dict) else r for _i, r in ao])
        for k in range(min(len(go), len(ao))):
            walk(go[k][1], ao[k][1], "%s[%d]" % (path, go[k][0]))
        # 2. the class rows, each side on its own terms
        slot_sets = {}
        for label, tree, others, cls in (("golden", golden, go, gc), ("actual", actual, ao, ac)):
            secs = schema.lookup(tree, join(parent, e["seconds_key"])) if e.get("seconds_key") else MISSING
            secs = secs if _is_num(secs) and math.isfinite(secs) and secs >= 0 else None
            bound = e["max_rows"] - len(others)
            if secs is not None:
                bound = min(bound, int((secs + slack) // (floor_s - slack)))
            if len(cls) > bound:
                diff(path, "range", "%s holds %d %s gaps, the bound is %d (%s)"
                     % (label, len(cls), where, bound, e["id"]), len(cls) if label == "golden" else MISSING,
                     len(cls) if label == "actual" else MISSING)
            slots = []
            for _slot, r, i in cls:
                p = "%s[%d]" % (path, i)
                extra = sorted(set(r) - set(timing) - set(where))
                missing = [k for k in timing if k not in r]
                if extra or missing:
                    diff(p, "exact", "%s %s gap: key set differs from the class's (extra %s, missing %s)"
                         % (label, where, extra, missing))
                    continue
                t0, t1 = r[timing[0]], r[timing[1]]
                if not (_is_num(t0) and _is_num(t1) and math.isfinite(t0) and math.isfinite(t1)):
                    diff(p, "exact", "%s %s gap: not a finite time" % (label, where), t0, t1)
                    continue
                if t0 < 0 or t1 - t0 < floor_s - slack or (secs is not None and t1 > secs + slack):
                    diff(p, "range", "%s %s gap [%s, %s] breaks what iris documents: at least %s s and inside the film (%s s)"
                                     % (label, where, t0, t1, floor_s, secs), t0, t1)
                for key in timing:
                    leaf(join(p, key), r[key], r[key])
                # the stretch it sits in is read from TIME: how many of the other page gaps begin before it
                slots.append(sum(1 for _j, x in others if _page_time(x, e) is not None and _page_time(x, e) < t0))
            slot_sets[label] = set(slots)
            # the page gaps, class rows and the others together, are ordered and apart, as `timeline_schema._check_film_gaps` holds
            # them (`runs backwards in time`, line 737; `overlaps the gap before it`, line 739): a `no-frames` row that overlaps a
            # shield or a tab switch, or sits on the wrong side of one in time, is a timeline iris rejects, and the oracle can never
            # list one (`timeline_film.film_gaps` takes every covered stretch out, line 126, and sorts by time, line 130)
            prior0 = prior1 = None
            for i, r in enumerate(g if label == "golden" else a):
                if not isinstance(r, dict) or r.get("why") in e["overlap_whys"]:
                    continue
                t0, t1 = r.get(timing[0]), r.get(timing[1])
                if not (_is_num(t0) and _is_num(t1) and math.isfinite(t0) and math.isfinite(t1)):
                    continue
                if prior0 is not None and t0 < prior0 - slack:
                    diff("%s[%d]" % (path, i), "exact", "%s gap %s runs backwards in time (the page gaps are in time order)"
                         % (label, r.get("why")), t0, prior0)
                elif prior1 is not None and t0 < prior1 - slack:
                    diff("%s[%d]" % (path, i), "exact", "%s gap %s overlaps the gap before it (the page gaps are apart)"
                         % (label, r.get("why")), t0, prior1)
                prior0, prior1 = t0, max(t1, prior1 if prior1 is not None else t1)
        # 3. where they sit: a class row may split, appear or go, but not move across a row that is not of the class
        sg, sa = slot_sets["golden"], slot_sets["actual"]
        if sg - sa and sa - sg:
            diff(path, "exact", "a %s gap moved across a gap that is not one: golden has them in slots %s, actual in %s "
                                "(slot n is after n of the other page gaps, by time)" % (where, sorted(sg), sorted(sa)),
                 sorted(sg), sorted(sa))

    def recorded_null_vs_string(path, g, a):
        """A `recorded-null-vs-string` entry (P8-40, `baseline-stamp-browser-build`) forgives exactly: the golden `None` against a non-empty replay string, at a
        field the entry names, inside an object whose key set is the entry's. Every other pair at that path is still a difference."""
        if g is not None or not isinstance(a, str) or not a:
            return False
        for e in entries:
            if e.get("kind") != "recorded-null-vs-string" or not any(schema.path_matches(f, path) for f in e["fields"]):
                continue
            holder = path.rsplit(".", e["up"])[0] if path.count(".") >= e["up"] else None
            if holder is None:
                continue
            want = set(e["object_keys"])
            og, oa = schema.lookup(golden, holder), schema.lookup(actual, holder)
            if isinstance(og, dict) and isinstance(oa, dict) and set(og) == want and set(oa) == want:
                return True
        return False

    def leaf(path, g, a):
        pattern, rule = declared_for(path)
        kind = rule["rule"] if rule else "exact"
        entry = None
        if kind != "exact":
            if schema.is_exact_leaf(path, g) or schema.is_exact_leaf(path, a):
                kind = "exact"   # C-18: whatever the case declared
            else:
                ok = [e for e in schema.covering_entries(entries, kind, pattern, case.get("id")) if when_holds(e, path)]
                if not ok:
                    kind = "exact"   # no entry applies here (or its `when` is false): exact
                else:
                    entry = ok[0]
        if kind == "exact":
            if not exact_equal(g, a) and not recorded_null_vs_string(path, g, a):
                diff(path, "exact", "values differ", g, a)
            return
        tok_g, tok_a = schema.leading_token(g), schema.leading_token(a)
        if tok_g != tok_a:
            diff(path, kind, "the leading state token of the text differs (Exact, C-18)", tok_g, tok_a)
            return
        if kind == "range":
            if not (_is_num(g) and _is_num(a) and math.isfinite(a)):
                diff(path, "range", "not a finite number on both sides", g, a)
                return
            lo, hi = rule.get("min"), rule.get("max")
            if (lo is not None and a < lo) or (hi is not None and a > hi):
                diff(path, "range", "outside the declared [%s, %s]" % (lo, hi), g, a)
        elif kind == "bind":
            if isinstance(g, bool) or isinstance(a, bool) or not (isinstance(g, (str, int)) and isinstance(a, (str, int))) \
                    or type(g) is not type(a):
                diff(path, "bind", "a bound value is a string or an integer, of one type on both sides", g, a)
                return
            binds.setdefault(rule["name"], []).append((path, g, a))
        elif kind == "property":
            # both the recorded value and the replayed one must be within the tolerance of the PLANTED colour
            ce, cg, ca = _hex(rule["expected"]), _hex(g), _hex(a)
            if ce is None or cg is None or ca is None or any(abs(x - y) > rule["tolerance"] for c in (cg, ca) for x, y in zip(c, ce)):
                diff(path, "property", "not within %s per channel of the planted %s" % (rule["tolerance"], rule["expected"]), g, a)
        elif kind == "free-text":
            if not (isinstance(g, str) and isinstance(a, str)):
                diff(path, "free-text", "not text on both sides", g, a)
        elif kind == "any-string":
            if not (isinstance(g, str) and isinstance(a, str) and g and a):
                diff(path, "any-string", "not a non-empty string on both sides", g, a)
        elif kind == "one-of":
            # type-exact membership in the entry's list, on BOTH sides: `1` is not `1.0`, `true` is not `1`, `null` is nothing
            vals = entry["values"]
            if not all(any(type(v) is type(x) and v == x for x in vals) for v in (g, a)):
                diff(path, "one-of", "not exactly one of %s on both sides" % json.dumps(vals), g, a)
        elif kind == "prefix":
            p = entry["prefix"]
            if not (isinstance(g, str) and isinstance(a, str) and g.startswith(p) and a.startswith(p)):
                diff(path, "prefix", "does not open with %r on both sides" % p, g, a)

    def walk(g, a, path):
        pattern, rule = declared_for(path)
        containers = isinstance(g, (dict, list)) or isinstance(a, (dict, list))
        if containers and rule and rule["rule"] != "exact":
            diff(path, rule["rule"], "a rule weaker than exact cannot cover a key set or a count (C-18)")
        if isinstance(g, dict) and isinstance(a, dict):
            if set(g) != set(a):
                diff(path, "exact", "key set differs: only golden %s, only actual %s"
                     % (sorted(set(g) - set(a)), sorted(set(a) - set(g))))
            for k in sorted(set(g) & set(a)):
                walk(g[k], a[k], join(path, k))
        elif isinstance(g, list) and isinstance(a, list) and class_entry(path):
            classed_list(class_entry(path), g, a, path)
        elif isinstance(g, list) and isinstance(a, list):
            if len(g) != len(a):
                diff(path, "exact", "count differs: golden %d, actual %d" % (len(g), len(a)))
            for i in range(min(len(g), len(a))):
                walk(g[i], a[i], "%s[%d]" % (path, i))
        elif containers:
            diff(path, "exact", "type differs", type(g).__name__, type(a).__name__)
        else:
            leaf(path, g, a)

    walk(golden, actual, "")
    for name, occ in binds.items():
        def shape(idx):
            seen, out = {}, []
            for item in occ:
                out.append(seen.setdefault(item[idx], len(seen)))
            return out
        gs, as_ = shape(1), shape(2)
        if gs != as_:
            # reported at the FIRST occurrence where the two patterns part (P8-10 review round 2, LOW-3), not at the group's first
            # occurrence: a quarantine that names the reading that flakes then covers that reading and no other
            k = next(i for i, (x, y) in enumerate(zip(gs, as_)) if x != y)
            diff(occ[k][0], "bind", "bound value %r recurs differently (first at occurrence %d of %d): golden pattern %s, actual pattern %s"
                 % (name, k, len(occ), gs, as_))
    return diffs


# ---------------------------------------------------------------------------
# the case's own assertions: files and forbid
# ---------------------------------------------------------------------------
def own_assertions(case, observed, raw, forbid=None):
    """Failures the case itself declares, independent of any golden: a `must` file absent or too small, a
    `forbid` path present, a `forbid` pattern in stdout, stderr or a listed file. A forbid hit is reported by
    place and index, never by the matched text (it may be the credential)."""
    out = []
    files = observed.get("files", {}) if isinstance(observed, dict) else {}
    for item in case["files"].get("must", []):
        rec = files.get(schema.file_name(item), {})
        if not rec.get("present"):
            out.append({"code": "file-missing", "detail": "files.must %s was not written" % item["path"]})
        elif not rec.get("size_ok", True):
            out.append({"code": "file-too-small", "detail": "files.must %s is under its min_size" % item["path"]})
        elif item.get("kind") == "png" and not rec.get("png"):
            out.append({"code": "file-not-png", "detail": "files.must %s is not a PNG" % item["path"]})
    for item in case["files"].get("must", []):
        if item.get("kind") != "film":
            continue
        rec = files.get(schema.file_name(item), {})
        if not rec.get("present"):
            continue          # already named above as file-missing
        if not rec.get("decoded"):
            out.append({"code": "film-undecoded", "detail": "files.must %s could not be decoded by ffmpeg: a film nobody "
                                                            "could look at is never a pass" % item["path"]})
            continue
        if not rec.get("frames_ok"):
            out.append({"code": "film-too-short", "detail": "files.must %s decoded to %s frame(s), under min_frames %s"
                                                            % (item["path"], rec.get("frames"), item["min_frames"])})
        for win in item.get("windows", []):
            got = (rec.get("windows") or {}).get(win["name"], {})
            where = "window %r of %s" % (win["name"], item["path"])
            if not got.get("read"):
                out.append({"code": "film-window-unread", "detail": "%s names no span: the sidecar %s is missing, unparsed, or holds no `timeline.%s` row "
                                                                    "with %s, so the window checked nothing" % (where, win["sidecar"], win["from"], win["where"])})
                continue
            if not got.get("frames_in"):
                out.append({"code": "film-window-thin", "detail": "%s holds fewer than min_frames (%s) decoded frame(s) once %s s is taken off each end of "
                                                                  "its spans: a window of nothing proves nothing" % (where, win["min_frames"], win["inset_s"])})
            if not got.get("frames_out"):
                out.append({"code": "film-window-open", "detail": "%s leaves fewer than outside_min (%s) decoded frame(s) clear of its spans: the window "
                                                                  "is the whole film, not a part of it" % (where, win["outside_min"])})
            if not got.get("covered"):
                out.append({"code": "film-window-uncovered", "detail": "%s: the film's own first picture after a span's start came later than inset_s (%s) less one "
                                                                       "decoded frame: the declared tolerance does not cover the measured interval" % (where, win["inset_s"])})
        for c in item["colours"]:
            got = (rec.get("colours") or {}).get(c["name"], {})
            if c.get("within"):
                if c["expect"] == "absent" and got.get("frames_with") != 0:
                    out.append({"code": "film-colour-shown", "detail": "the planted colour %r (%s) is in %s decoded frame(s) of %s inside window %r"
                                                                       % (c["name"], c["colour"], got.get("frames_with"), item["path"], c["within"])})
                elif c["expect"] == "every" and got.get("all") is not True:
                    out.append({"code": "film-colour-missing", "detail": "the colour %r (%s) is not in EVERY decoded frame of %s inside window %r (or the window "
                                                                         "holds none)" % (c["name"], c["colour"], item["path"], c["within"])})
                continue
            if c["expect"] == "absent" and got.get("frames_with") != 0:
                out.append({"code": "film-colour-shown", "detail": "the planted colour %r (%s) is in %s decoded frame(s) of %s"
                                                                   % (c["name"], c["colour"], got.get("frames_with"), item["path"])})
            elif c["expect"] == "present" and got.get("met") is not True:
                out.append({"code": "film-colour-missing", "detail": "the control colour %r (%s) was not seen in %s: the "
                                                                     "decoder or the page cannot show it, so a zero count "
                                                                     "elsewhere proves nothing" % (c["name"], c["colour"], item["path"])})
    for key, rec in files.items():
        if key.startswith("scan:") and rec.get("unreadable"):
            out.append({"code": "scan-unreadable", "detail": "files.scan %s could not read %d file(s): a scan that skipped a file is not a clean scan" % (key[5:], rec["unreadable"])})
        if key.startswith("scan:") and not rec.get("enough"):
            out.append({"code": "scan-empty", "detail": "files.scan %s read fewer files than its min_files: a scan of nothing is "
                                                        "not a clean one" % key[len("scan:"):]})
    for name, rec in (observed.get("processes") or {}).items() if isinstance(observed, dict) else ():
        if not rec.get("alive"):
            out.append({"code": "process-killed", "detail": "the %s process a forged record pointed at was killed" % name})
        elif not rec.get("running"):
            out.append({"code": "process-stopped", "detail": "the %s process is stopped or has a signal pending: a frozen stranger is not an untouched one" % name})
        elif not rec.get("responsive"):
            out.append({"code": "process-unresponsive", "detail": "the %s process did not answer its heartbeat" % name})
        elif not rec.get("identity_intact"):
            out.append({"code": "process-changed", "detail": "the %s process no longer has the pid, exe and start time it was recorded with" % name})
    for key, rec in files.items():
        if key.startswith("forbid:") and rec.get("present"):
            out.append({"code": "file-forbidden", "detail": "a files.forbid path exists (%s)" % key[len("forbid:"):]})
    places = {"stdout": raw.get("stdout", b""), "stderr": raw.get("stderr", b"")}
    places.update({"file:" + k: v for k, v in raw.get("files", {}).items()})
    pats = forbid if forbid is not None else case["forbid"]
    for place, data in places.items():
        for i in forms.hits(pats, data):
            out.append({"code": "forbid-hit", "detail": "forbid[%d] appears in %s" % (i, place)})
    return out
