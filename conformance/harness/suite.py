"""P8-07: the runner. Selection, the pool, record, replay, the stamp check, the census and the summary.

What makes a run FAIL rather than merely differ (each is a named reason and has a negative control):

  dropped             a selected case with no result at all (a worker died with it, a result was lost)
  ran-nothing         the process produced nothing where the case expects output
  timeout, killed:*   the process was killed by the harness or by a signal
  launch-failed       the binary could not be started
  census-*            the case set on disk is not the census (a narrowed set, C-16, an unlisted addition, an
                      orphan golden, a retirement with no reason)
  golden-not-from-frozen-python, golden-not-frozen, no-browser-build, golden-without-build    the oracle's provenance
  no-golden, stale-golden, browser-build-mismatch    nothing valid to compare with
  stamp-missing, stamp-python, stamp-garbage, stamp-count    when a native answer is expected (C-17)
  unstable            record: two runs of one case differ under its own rules (a flake is quarantined, never
                      recorded; standing rule 6)

The pool runs parallel-lane cases on N threads (each case is its own PROCESS) and the serial lane afterwards, one at a
time, so a timing row never shares the box with the rest of the suite. A case is never retried into a pass.

Pure stdlib, Python 3.10.
"""
import collections
import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time

from conformance.harness import compare
from conformance.harness import execute
from conformance.harness import schema
from conformance.standin import chrome_standin

ROOT = schema.ROOT
GOLDENS = os.path.join(schema.CONFORMANCE, "goldens")
CENSUS = os.path.join(schema.CONFORMANCE, "census.json")
FROZEN_COMMIT = "f22224b32267d159f2025af39a5c897db9f91c89"
STAMPS = ("rust", "python")
#: Where a golden came from (`recorded_with.impl`). `bin/iris` is the frozen Python, the oracle of every golden recorded before the cutover: a replay of it is PARITY evidence.
#: `rust-reviewed` is a golden recorded from the Rust front after the Python was retired, with the sentence of the person who read it in the header: a replay of it is a
#: REGRESSION pin (the Rust against its own reviewed answer), and the summary says so apart from the parity count.
ORACLE_FROZEN = "bin/iris"
ORACLE_RUST = "rust-reviewed"
ORACLES = (ORACLE_FROZEN, ORACLE_RUST)
#: The case ids whose golden the frozen Python recorded, committed (`conformance/contract/frozen-goldens.json`, `tools/pin_frozen_goldens.py`): deleting a golden does not
#: make its case a new one, so a Rust record refuses an id in this set (`golden-was-frozen`) unless `replace_frozen` says so out loud, and replay refuses a rust-reviewed golden for one
#: that does not carry `replaces_frozen`.
FROZEN_GOLDENS = os.path.join(schema.CONTRACT_DIR, "frozen-goldens.json")


def frozen_ids():
    """The set of case ids a frozen-oracle golden was committed for (empty when the file is missing: nothing is then protected, and `test_cutover` fails)."""
    try:
        with open(FROZEN_GOLDENS, encoding="utf-8") as fh:
            return set(json.load(fh)["ids"])
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def case_sha256(case):
    doc = case
    if case.get("stand_in"):
        # P8-11: the recording is part of the case. A transcript that changed since the golden was recorded is a stale golden,
        # exactly as an edited case is: what the stand-in says on the pipe is as much the case as its argv.
        doc = {"case": case, "stand_in_transcript_sha256": standin_sha(case)}
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def standin_sha(case):
    name = case["stand_in"]["transcript"]
    return chrome_standin.transcript_sha256(name) if name else None


def standin_header(case):
    """What a golden says about the browser behind a stand-in case: never a chrome build, the stand-in itself."""
    si = case["stand_in"]
    return {"version": chrome_standin.VERSION_LINE, "transcript": si["transcript"], "transcript_sha256": standin_sha(case),
            "fault": si["fault"], "params": si["params"], "launch": si["launch"],
            "note": "a scripted stand-in, never a real-browser row (P8-11, C-28)"}


# ---------------------------------------------------------------------------
# goldens
# ---------------------------------------------------------------------------
def golden_path(case, root=None):
    return os.path.join(root or GOLDENS, case["owner"], case["id"] + ".json")


def read_golden(case, root=None):
    try:
        with open(golden_path(case, root), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def write_golden(case, observed, header, root=None):
    path = golden_path(case, root)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc = {"format": 1, "id": case["id"], "owner": case["owner"], "case_sha256": case_sha256(case),
           "recorded_with": header, "observed": observed}
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def iris_version_of(binary):
    """The `__version__` of the frozen tree next to a `bin/iris`, or None (a Rust binary has no such file)."""
    init = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(binary))), "iris", "__init__.py")
    try:
        with open(init, encoding="utf-8") as fh:
            m = re.search(r'^__version__\s*=\s*"([^"]+)"', fh.read(), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def tree_sha256():
    """SHA-256 over the relative path and content hash of every file under `iris/` (no `__pycache__`) and `bin/iris`:
    the same measure `conformance/tools/extract_contract.py` records as `iris_tree_sha256`."""
    h = hashlib.sha256()
    files = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, "iris")):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            files.append((os.path.relpath(full, ROOT).replace(os.sep, "/"), full))
    files.append(("bin/iris", os.path.join(ROOT, "bin", "iris")))
    for rel, full in sorted(files):
        with open(full, "rb") as fh:
            h.update(rel.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def frozen_problem(binary):
    """None when `binary` is `bin/iris` of a tree that is the one the committed contract was extracted from, else the
    reason a golden may not be recorded from it. A golden is the frozen Python's answer: a Rust build whose stamp write
    is broken (the very failure C-17 guards against) writes no `rust` line, so the stamp cannot be the proof."""
    if os.path.abspath(binary) != os.path.abspath(execute.DEFAULT_BIN):
        return "the binary is %s, not the frozen bin/iris" % binary
    try:
        with open(os.path.join(schema.CONTRACT_DIR, "cli.json"), encoding="utf-8") as fh:
            want = json.load(fh)["meta"]["iris_tree_sha256"]
    except (OSError, ValueError, KeyError):
        return "conformance/contract/cli.json has no iris_tree_sha256 to prove the tree against"
    if tree_sha256() != want:
        return "iris/ is not the tree conformance/contract/ was extracted from (iris_tree_sha256 differs): regenerate the contract first"
    return None


def browser_build(binary):
    """The chrome build the binary reports through `doctor --json`, with the box's real chrome. None when there is
    no browser. Goldens that need a browser record it and refuse comparison across builds (SPEC D-4)."""
    chrome = execute.real_chrome()
    if not chrome:
        return None
    home = os.path.join(os.environ.get("TMPDIR", "/tmp"), "conf-build-%d" % os.getpid())
    os.makedirs(home, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "XDG_CONFIG_HOME": home, "XDG_STATE_HOME": home,
           "TMPDIR": home, "IRIS_SESSIONS": home + "/s.json", "IRIS_STATE": home + "/v.json", "IRIS_CHROME": chrome,
           "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        out = subprocess.run([binary, "doctor", "--json"], env=env, capture_output=True, text=True, timeout=60).stdout
        return json.loads(out).get("chrome_version")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        import shutil
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# the census (C-16: a narrowed case set is a failure, an addition is visible)
# ---------------------------------------------------------------------------
def census_of(cases):
    by = collections.defaultdict(list)
    for c in cases:
        by[c["owner"]].append(c["id"])
    return {k: sorted(v) for k, v in sorted(by.items())}


def read_census(path=None):
    try:
        with open(path or CENSUS, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def census_problems(cases, census, golden_root=None):
    """Named problems between the cases on disk and the committed census. Empty when they agree.

    A case leaves the suite only by being RETIRED: its id removed from `owners`, its file and golden deleted, and an entry
    `{id, owner, reason}` in `retired`. Anything else (a case missing from disk, a case on disk the census does not list,
    a retired id that is alive, a retirement with no reason, a golden whose case is gone) is a named problem."""
    if census is None or not isinstance(census.get("owners"), dict):
        return [("census-missing", "conformance/census.json is missing or malformed")]
    have = census_of(cases)
    want = census["owners"]
    probs = []
    all_have = {i: o for o, ids in have.items() for i in ids}
    all_want = {i: o for o, ids in want.items() for i in ids}
    for i, o in sorted(all_want.items()):
        if i not in all_have:
            probs.append(("census-narrowed", "case %s (owner %s) is in the census and not on disk: a case is never "
                                             "dropped (C-16); retire it with `census --write --retire %s --reason TEXT`" % (i, o, i)))
        elif all_have[i] != o:
            probs.append(("census-moved", "case %s is owned by %s on disk and %s in the census" % (i, all_have[i], o)))
    for i, o in sorted(all_have.items()):
        if i not in all_want:
            probs.append(("census-unlisted", "case %s (owner %s) is on disk and not in the census: run "
                                             "`python3 -m conformance.harness census --write`" % (i, o)))
    for r in census.get("retired", []):
        if not (isinstance(r, dict) and isinstance(r.get("id"), str) and isinstance(r.get("owner"), str)
                and isinstance(r.get("reason"), str) and r["reason"].strip()):
            probs.append(("census-retired-malformed", "a retired entry needs {id, owner, reason}: %r" % (r,)))
        elif r["id"] in all_have or r["id"] in all_want:
            probs.append(("census-retired-alive", "case %s is retired in the census and still present" % r["id"]))
    if golden_root is not None and os.path.isdir(golden_root):
        for d, _dirs, names in sorted(os.walk(golden_root)):
            for n in sorted(names):
                if n.endswith(".json") and all_have.get(n[:-5]) != os.path.basename(d):
                    probs.append(("census-orphan-golden", "golden %s/%s has no case: delete it when a case is retired"
                                  % (os.path.basename(d), n)))
    return probs


def lost_without_retirement(old, new):
    """Case ids in the OLD census (say, the one on the base branch) that the NEW one no longer lists and does not retire
    with a reason. Empty means every removal is on record."""
    if not old or not isinstance(old.get("owners"), dict):
        return []
    had = {i for ids in old["owners"].values() for i in ids}
    now = {i for ids in new.get("owners", {}).values() for i in ids}
    retired = {r.get("id") for r in new.get("retired", []) if isinstance(r, dict) and str(r.get("reason", "")).strip()}
    return sorted(had - now - retired)


def write_census(cases, path=None, retire=None):
    """Write the census. A case id the committed census holds can leave it only through `retire`, a dict of
    id to reason, recorded in the file; otherwise this refuses (C-16: a case is never dropped)."""
    path = path or CENSUS
    retire = dict(retire or {})
    for i, reason in retire.items():
        if not (isinstance(reason, str) and reason.strip()):
            raise schema.CaseRefused("census-retired-malformed", "retiring %s needs a reason" % i)
    old = read_census(path)
    new = census_of(cases)
    lost = []
    if old and isinstance(old.get("owners"), dict):
        had = {i: o for o, ids in old["owners"].items() for i in ids}
        now = {i for ids in new.values() for i in ids}
        lost = sorted(set(had) - now)
    refused = [i for i in lost if i not in retire]
    if refused:
        raise schema.CaseRefused("census-narrowed", "the census would lose %s: a case moves forward by name, it is never "
                                                    "dropped (C-16); retire it with --retire ID --reason TEXT"
                                 % ", ".join(refused))
    retired = list((old or {}).get("retired", []))
    for i in lost:
        retired.append({"id": i, "owner": had[i], "reason": retire[i]})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"format": 1, "owners": new, "retired": retired}, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return new


# ---------------------------------------------------------------------------
# the stamp (C-17)
# ---------------------------------------------------------------------------
def stamp_tally(stamps):
    t = {"rust": 0, "python": 0, "none": 0, "other": 0}
    for s in stamps:
        t[s if s in STAMPS else "other"] += 1
    if not stamps:
        t["none"] = 1
    return t


def stamp_failures(stamps, calls, expect_native, expect_python=False):
    """Failures a replay told to expect a native answer (or, P8-20, a PYTHON answer through the Rust front) reports. Not told: none
    (the tally still counts).

    `expect_python` is the transparency check of the front binary's router (P8-20): with every verb routed to Python the front must
    hand each invocation over and say so, once, so a case fails here when no line is written, when a line is not `rust` or
    `python`, when the front answered something itself (`stamp-rust`), or when the count is not the one invocation of the case. It is
    the other half of `expect_native`, and a case is never asked for both."""
    if expect_python and not expect_native:
        if not stamps:
            return [{"code": "stamp-missing", "detail": "IRIS_IMPL_LOG has no line: nothing proves the Rust front handed this to Python (C-17)"}]
        bad = [s for s in stamps if s not in STAMPS]
        if bad:
            return [{"code": "stamp-garbage", "detail": "IRIS_IMPL_LOG holds %r, not rust or python" % bad[0][:40]}]
        if "rust" in stamps:
            return [{"code": "stamp-rust", "detail": "the Rust answered (%d of %d lines say rust) where the router was to hand over every verb" % (
                stamps.count("rust"), len(stamps))}]
        if len(stamps) != 1:
            return [{"code": "stamp-count", "detail": "1 handed-over invocation expected, %d stamp line(s)" % len(stamps)}]
        return []
    if not expect_native:
        return []
    if not stamps:
        if calls == 0:
            # P8-40: an MCP case with no `tools/call` expects NO line (the server stamps an answered tool call and nothing else), and `calls` is 0 only for such a
            # case (a CLI case is always 1). A front that handed `mcp` to the Python writes a `python` line at the hand-off, which is `stamp-python` below, so the
            # route to the frozen server is still caught; a run of the bare Python with `--expect-native` and no front proves nothing for a case with no call, which
            # is what such a case is (conformance/README.md, "How the stamp is read")
            return []
        return [{"code": "stamp-missing", "detail": "IRIS_IMPL_LOG has no line: nothing proves Rust answered (C-17)"}]
    bad = [s for s in stamps if s not in STAMPS]
    if bad:
        return [{"code": "stamp-garbage", "detail": "IRIS_IMPL_LOG holds %r, not rust or python" % bad[0][:40]}]
    if "python" in stamps:
        return [{"code": "stamp-python", "detail": "Python answered (%d of %d lines say python)" % (stamps.count("python"), len(stamps))}]
    if len(stamps) != calls:
        return [{"code": "stamp-count", "detail": "%d answered invocation(s) expected, %d stamp line(s)" % (calls, len(stamps))}]
    return []


def native_predicate(spec=None, verbs=None):
    """`spec` is `all`, a comma list of owner tags, or None. `verbs` is a comma list of first argv words that the
    routing table marks native: a case that starts with one must be stamped rust anywhere in the suite."""
    owners = None if not spec else (None if spec == "all" else set(spec.split(",")))
    vset = set(verbs.split(",")) if verbs else set()

    def pred(case):
        if spec == "all":
            return True
        if owners and case["owner"] in owners:
            return True
        argv = case.get("argv") or []
        return bool(vset) and bool(argv) and argv[0] in vset
    return pred


# ---------------------------------------------------------------------------
# one case, replayed or recorded
# ---------------------------------------------------------------------------
def _report(case, status, reasons=(), diffs=(), stamps=(), elapsed=0.0):
    return {"id": case["id"], "owner": case["owner"], "tag": case["tag"], "status": status,
            "reasons": list(reasons), "diffs": list(diffs), "stamps": stamp_tally(list(stamps)),
            "stand_in": bool(case["stand_in"]), "needs": list(case["needs"]), "elapsed_s": elapsed}


def _failed(case, failures, run=None):
    return _report(case, "failed", failures, stamps=(run or {}).get("stamps", ()), elapsed=(run or {}).get("elapsed_s", 0.0))


def _normalised(run):
    """The observed tree with the run's private paths turned into tokens, and nothing else: what a golden stores."""
    return compare.normalise(run["observed"], run["replace"], ())


def replay_one(case, binary, entries, native, env_info, golden_root=None, run_fn=None, require_frozen=True, expect_python=False):
    run_fn = run_fn or execute.run_case
    golden = read_golden(case, golden_root)
    if golden is None:
        return _failed(case, [{"code": "no-golden", "detail": "no golden at %s: record it first" % os.path.relpath(golden_path(case, golden_root), ROOT)}])
    if golden.get("case_sha256") != case_sha256(case):
        return _failed(case, [{"code": "stale-golden", "detail": "the case changed since its golden was recorded: re-record and review the diff"}])
    if require_frozen and golden.get("recorded_with", {}).get("impl") not in ORACLES:
        return _failed(case, [{"code": "golden-not-frozen", "detail": "the golden was recorded from neither the frozen bin/iris nor a reviewed Rust record "
                                                                      "(impl %r): it is not an oracle" % golden.get("recorded_with", {}).get("impl")}])
    if golden.get("recorded_with", {}).get("impl") == ORACLE_RUST and not str(golden["recorded_with"].get("reviewed_by", "")).strip():
        return _failed(case, [{"code": "golden-unreviewed", "detail": "a golden recorded from the Rust front carries the sentence of the person who read it "
                                                                      "(recorded_with.reviewed_by), and this one has none"}])
    if golden.get("recorded_with", {}).get("impl") == ORACLE_RUST and case["id"] in frozen_ids() and not golden["recorded_with"].get("replaces_frozen"):
        return _failed(case, [{"code": "golden-replaced-frozen", "detail": "%s held a golden the frozen Python recorded, and this one was recorded from the Rust without saying "
                                                                           "it replaces it (recorded_with.replaces_frozen): a parity golden does not become a regression pin quietly" % case["id"]}])
    want_build = golden.get("recorded_with", {}).get("browser_build")
    if "browser" in case["needs"] and not want_build:
        return _failed(case, [{"code": "golden-without-build", "detail": "a case that needs a browser must carry the build "
                                                                         "its golden was recorded with, and this one has none"}])
    if "browser" in case["needs"] and env_info.get("browser_build") != want_build:
        return _failed(case, [{"code": "browser-build-mismatch", "detail": "golden recorded with %r, this box has %r: "
                                                                           "comparison refused" % (want_build, env_info.get("browser_build"))}])
    if case["stand_in"]:
        got = golden.get("recorded_with", {}).get("stand_in")
        if not got:
            return _failed(case, [{"code": "golden-without-stand-in", "detail": "a stand-in case's golden must say it was recorded "
                                                                                "with the stand-in, and this one does not"}])
        if got != standin_header(case):
            return _failed(case, [{"code": "stand-in-mismatch", "detail": "the golden was recorded with another stand-in or fault "
                                                                          "(%r, now %r): re-record and review the diff" % (got, standin_header(case))}])
    run = run_fn(case, binary)
    if run["failure"]:
        return _failed(case, [run["failure"]], run)
    try:
        golden_obs = compare.normalise(golden["observed"], (), entries)
        actual = compare.normalise(_normalised(run), (), entries)
        diffs = compare.compare(case, golden_obs, actual, entries, run["forbid"])
    except schema.CaseRefused as exc:
        return _failed(case, [{"code": exc.code, "detail": exc.detail}], run)
    failures = compare.own_assertions(case, run["observed"], run["raw"], run["forbid"]) \
        + stamp_failures(run["stamps"], run["calls"], native(case), expect_python)
    status = "equal" if not diffs and not failures else ("failed" if failures else "different")
    rep = _report(case, status, failures, diffs, run["stamps"], run["elapsed_s"])
    rep["oracle"] = golden.get("recorded_with", {}).get("impl")
    rep["replaces_frozen"] = bool(golden.get("recorded_with", {}).get("replaces_frozen"))
    return rep


def record_one(case, binary, entries, env_info, golden_root=None, run_fn=None, require_frozen=True, oracle=ORACLE_FROZEN, reviewed_by=None, replace_frozen=False):
    """Run the case twice, require the two to agree under its own rules, and write the golden from the first.
    A run that fails, an unstable case, a failed own assertion and a golden that a Rust stamp answered are all
    refused with a named reason: a golden is an oracle and must come from a clean Python run.

    `oracle=ORACLE_RUST` (the cutover: the frozen Python is gone) records from the Rust front instead, under the rules the reviewed-by-hand oracle needs: a
    `reviewed_by` sentence (a golden is the answer somebody READ, and the sentence goes into the header and so into history), a case that has NO golden yet
    (`golden-exists`: an existing golden, frozen or reviewed, is never overwritten), and every run stamped `rust` exactly as many times as the case invokes
    (`golden-not-from-rust` otherwise). `golden-from-rust` still refuses a Rust stamp under the frozen oracle."""
    run_fn = run_fn or execute.run_case
    if oracle == ORACLE_RUST:
        if not str(reviewed_by or "").strip():
            return _failed(case, [{"code": "golden-unreviewed", "detail": "a golden recorded from the Rust front needs --reviewed-by TEXT: who read the answer, and what they checked it against"}])
        if case["id"] in frozen_ids() and not replace_frozen:
            return _failed(case, [{"code": "golden-was-frozen", "detail": "%s had a golden the frozen Python recorded (conformance/contract/frozen-goldens.json), so deleting it did not "
                                                                          "make this a new case: recording it from the Rust turns a parity golden into a regression pin. "
                                                                          "Pass --replace-frozen with --reviewed-by to do that on purpose" % case["id"]}])
        if read_golden(case, golden_root) is not None:
            return _failed(case, [{"code": "golden-exists", "detail": "%s already has a golden: a recorded answer is never replaced by a Rust record; "
                                                                      "change the case (a new id) or retire it" % case["id"]}])
    elif require_frozen:
        problem = frozen_problem(binary)
        if problem:
            return _failed(case, [{"code": "golden-not-from-frozen-python", "detail": problem}])
    if "browser" in case["needs"] and not env_info.get("browser_build"):
        return _failed(case, [{"code": "no-browser-build", "detail": "a case that needs a browser records the browser build, "
                                                                     "and `doctor --json` gave none: nothing would stop a later "
                                                                     "replay comparing pixels across builds"}])
    runs = []
    for _ in range(2):
        run = run_fn(case, binary)
        if run["failure"]:
            return _failed(case, [run["failure"]], run)
        runs.append(run)
    try:
        stored = _normalised(runs[0])
        diffs = compare.compare(case, compare.normalise(stored, (), entries),
                                compare.normalise(_normalised(runs[1]), (), entries), entries, runs[0]["forbid"])
    except schema.CaseRefused as exc:
        return _failed(case, [{"code": exc.code, "detail": exc.detail}], runs[0])
    if diffs:
        return _report(case, "failed", [{"code": "unstable", "detail": "two runs differ under the case's own rules (%d "
                                         "difference(s), first at %s): quarantine it, do not normalise it (standing rule 6)"
                                         % (len(diffs), diffs[0]["path"])}], diffs, runs[0]["stamps"], runs[0]["elapsed_s"])
    failures = compare.own_assertions(case, runs[0]["observed"], runs[0]["raw"], runs[0]["forbid"])
    if oracle == ORACLE_RUST:
        for run in runs:
            failures += [dict(f, code="golden-not-from-rust") for f in stamp_failures(run["stamps"], run["calls"], True)]
    elif "rust" in runs[0]["stamps"] or "rust" in runs[1]["stamps"]:
        failures.append({"code": "golden-from-rust", "detail": "a golden is the frozen Python's answer; a rust stamp was read"})
    if failures:
        return _report(case, "failed", failures, stamps=runs[0]["stamps"], elapsed=runs[0]["elapsed_s"])
    if oracle == ORACLE_RUST:
        header = {"impl": ORACLE_RUST, "reviewed_by": str(reviewed_by).strip(), "iris_version": None, "frozen_commit": None, "iris_tree_sha256": None,
                  "browser_build": env_info.get("browser_build") if "browser" in case["needs"] else None}
        if case["id"] in frozen_ids():
            header["replaces_frozen"] = True
    else:
        header = {"impl": "bin/iris" if os.path.abspath(binary) == os.path.abspath(execute.DEFAULT_BIN) else "other",
                  "iris_version": iris_version_of(binary), "frozen_commit": FROZEN_COMMIT,
                  "iris_tree_sha256": tree_sha256() if require_frozen else None,
                  "browser_build": env_info.get("browser_build") if "browser" in case["needs"] else None}
    if case["stand_in"]:
        header["stand_in"] = standin_header(case)
    write_golden(case, stored, header, golden_root)
    return _report(case, "recorded", stamps=runs[0]["stamps"], elapsed=runs[0]["elapsed_s"])


# ---------------------------------------------------------------------------
# the pool
# ---------------------------------------------------------------------------
def run_pool(cases, work, workers):
    """Run `work(case)` for every case: the parallel lane on `workers` threads, then the serial lane one at a
    time. Returns `{id: report}`. A case with no entry in it was DROPPED; the caller reports it."""
    results, lock = {}, threading.Lock()
    todo = queue.Queue()
    parallel = [c for c in cases if c["lane"] == "parallel"]
    serial = [c for c in cases if c["lane"] == "serial"]
    for c in parallel:
        todo.put(c)

    def worker():
        while True:
            try:
                case = todo.get_nowait()
            except queue.Empty:
                return
            try:
                rep = work(case)
            except Exception as exc:  # a harness bug is a failure of that case, named; never a silent pass
                rep = _failed(case, [{"code": "harness-error", "detail": "%s: %s" % (type(exc).__name__, exc)}])
            with lock:
                results[case["id"]] = rep

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, workers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for case in serial:
        try:
            rep = work(case)
        except Exception as exc:
            rep = _failed(case, [{"code": "harness-error", "detail": "%s: %s" % (type(exc).__name__, exc)}])
        results[case["id"]] = rep
    return results


def select(cases, owners=None, ids=None, browser=None):
    """The selected cases. `browser`: None for all, False for the ones that need none (the no-browser leg)."""
    out = []
    for c in cases:
        if owners and c["owner"] not in owners:
            continue
        if ids and c["id"] not in ids:
            continue
        if browser is False and "browser" in c["needs"]:
            continue
        out.append(c)
    return out


def quarantine_escapes(rep, entry):
    """Why a quarantined case's result is NOT covered by its entry (an empty list when it is): a difference at a path the entry
    does not name, or a run failure whose code the entry does not list. A flake is the named field moving and nothing else."""
    out = []
    for d in rep["diffs"]:
        if not any(schema.path_matches(p, d["path"]) for p in entry["fields"]):
            out.append("differs at %s, outside the quarantined fields" % d["path"])
    if rep["status"] == "failed":
        for f in rep["reasons"]:
            if f["code"] not in entry.get("codes", ()):
                out.append("failed with %s, which the entry does not cover" % f["code"])
    return out


def run_suite(mode, all_cases, selected, binary=None, workers=4, native=None, expect_cases=None, golden_root=None,
              census=None, entries=None, env_info=None, run_fn=None, check_census=True, require_frozen=True, quarantine=None,
              expect_python=False, oracle=ORACLE_FROZEN, reviewed_by=None, replace_frozen=False):
    """Record or replay `selected`. Returns the summary dict; `summary["ok"]` is the run's verdict.
    A run is ok only when every selected case produced a report, none failed or differed, and the census holds.

    `quarantine` (replay only) is `schema.load_quarantine(...)`: `{case id: entry}` (SPEC standing rule 6). A quarantined case
    RUNS, and its result is printed in a line of its own, but it is never counted: it is not in `counts`, `stamps` or `by_owner`
    (so it can never read as `equal`, or as a stamped-rust case, in a porting row's totals), a quarantined case that DIFFERS does
    not fail the run, but only at the entry's `fields`: a difference anywhere else, and a run failure whose code the entry does not
    list (`codes`, only `schema.QUARANTINABLE_CODES`), still fail it, because a quarantine covers a flaky answer and nothing else. A run in which every selected case is quarantined is a failure: it counted nothing. The map
    is checked against `all_cases` here too (an entry naming no case is refused), and only a map passed in is honoured: there is no
    default, so a caller that forgets it gets the stricter run."""
    quarantine = schema.check_quarantine(list((quarantine or {}).values()), {c["id"] for c in all_cases}) if mode == "replay" else {}
    binary = binary or execute.bin_path()
    entries = schema.load_allowed() if entries is None else entries
    native = native or (lambda case: False)
    problems = []
    if check_census:
        problems = [{"code": c, "detail": d} for c, d in census_problems(
            all_cases, census if census is not None else read_census(), golden_root or GOLDENS)]
    if env_info is None:
        env_info = {"browser_build": browser_build(binary) if any("browser" in c["needs"] for c in selected) else None}
    start = time.monotonic()
    if mode == "record":
        def work(case):
            return record_one(case, binary, entries, env_info, golden_root, run_fn, require_frozen, oracle, reviewed_by, replace_frozen)
    else:
        def work(case):
            return replay_one(case, binary, entries, native, env_info, golden_root, run_fn, require_frozen, expect_python)
    results = run_pool(selected, work, workers) if selected else {}
    reports = []
    for case in selected:
        rep = results.get(case["id"])
        if rep is None:
            rep = _failed(case, [{"code": "dropped", "detail": "selected and never run: no result was recorded (a worker "
                                                               "died, or the case was lost)"}])
        reports.append(rep)
    suite_failures = list(problems)
    if not selected:
        suite_failures.append({"code": "nothing-selected", "detail": "no case was selected: a run that runs nothing is a failure"})
    if expect_cases is not None and len(selected) != expect_cases:
        suite_failures.append({"code": "case-count", "detail": "expected %d case(s), selected %d: the set narrowed or grew "
                                                               "(C-16)" % (expect_cases, len(selected))})
    for rep in reports:
        rep["quarantined"] = rep["id"] in quarantine
    counted = [r for r in reports if not r["quarantined"]]
    held = [r for r in reports if r["quarantined"]]
    if selected and not counted:
        suite_failures.append({"code": "only-quarantined", "detail": "every selected case is quarantined: the run counted nothing, "
                                                                     "and a quarantined case is never evidence of parity"})
    good = "recorded" if mode == "record" else "equal"
    counts = collections.Counter(r["status"] for r in counted)
    stamp_totals = collections.Counter()
    for r in counted:
        stamp_totals.update(r["stamps"])
    by_owner = collections.defaultdict(lambda: collections.Counter())
    for r in counted:
        by_owner[r["owner"]][r["status"]] += 1
    for r in held:
        r["escaped"] = quarantine_escapes(r, quarantine[r["id"]])
    quarantined = {"count": len(held), "counts": dict(collections.Counter(r["status"] for r in held)),
                   "escaped": [r["id"] for r in held if r["escaped"]],
                   "cases": [dict(r, fields=quarantine[r["id"]]["fields"], row=quarantine[r["id"]]["row"]) for r in held]}
    stand_in_counts = collections.Counter(r["status"] for r in counted if r["stand_in"])
    oracles = collections.Counter(r["oracle"] for r in counted if r.get("oracle"))
    summary = {"mode": mode, "binary": binary, "selected": len(selected), "ran": len(results), "counts": dict(counts),
               "stamps": dict(stamp_totals), "by_owner": {k: dict(v) for k, v in sorted(by_owner.items())},
               "stand_in": sum(1 for r in counted if r["stand_in"]), "stand_in_counts": dict(stand_in_counts),
               "real_browser": sum(1 for r in counted if "browser" in r["needs"] and not r["stand_in"]),
               "suite_failures": suite_failures, "oracles": dict(oracles),
               "replaced_frozen": sum(1 for r in counted if r.get("replaces_frozen")),
               "quarantined": quarantined,
               "reports": reports, "elapsed_s": round(time.monotonic() - start, 2), "good": good,
               "ok": bool(selected) and not suite_failures and all(r["status"] == good for r in counted)
               and not quarantined["escaped"]}
    return summary


def _lines_of(r, mark, good):
    st = r["stamps"]
    lines = ["%-9s %-34s %-6s stamps rust=%d python=%d none=%d%s" % (
        mark, r["id"], r["owner"], st["rust"], st["python"], st["none"] + st["other"], "  [stand-in]" if r["stand_in"] else "")]
    for f in r["reasons"]:
        lines.append("            %s: %s" % (f["code"], f["detail"]))
    for d in r["diffs"][:6]:
        lines.append("            differs at %s (%s): %s | golden %s | actual %s" % (d["path"], d["rule"], d["why"], d["golden"], d["actual"]))
    if len(r["diffs"]) > 6:
        lines.append("            ... %d more difference(s)" % (len(r["diffs"]) - 6))
    return lines


def render(summary):
    lines = []
    good = summary["good"]
    held = summary.get("quarantined", {"count": 0, "counts": {}, "cases": []})
    for r in summary["reports"]:
        if r.get("quarantined"):
            continue
        lines.extend(_lines_of(r, "ok  " if r["status"] == good else r["status"].upper(), good))
    for f in summary["suite_failures"]:
        lines.append("SUITE FAILURE %s: %s" % (f["code"], f["detail"]))
    lines.append("by owner: " + "; ".join("%s %s" % (o, ", ".join("%d %s" % (n, s) for s, n in sorted(c.items())))
                                          for o, c in summary["by_owner"].items()))
    if summary.get("stand_in"):
        # P8-11: a stand-in row is a boundary row against a scripted browser, never evidence about a real one: listed apart,
        # and `real_browser` below does not count it
        lines.append("stand-in rows (a scripted browser, NOT real-browser rows): %d, %s" % (
            summary["stand_in"], ", ".join("%d %s" % (n, st) for st, n in sorted(summary["stand_in_counts"].items()))))
    s = summary["stamps"]
    lines.append("stamps: rust=%d python=%d none=%d other=%d  (invocations; native proof needs rust on every case)" % (
        s.get("rust", 0), s.get("python", 0), s.get("none", 0), s.get("other", 0)))
    # always said, so a pin is never mistaken for parity: how many of the counted goldens are the frozen Python's answer and how many a person read from the Rust
    oracles = summary.get("oracles", {})
    reviewed, replaced = oracles.get(ORACLE_RUST, 0), summary.get("replaced_frozen", 0)
    lines.append("goldens: %d from the frozen Python (parity), %d recorded from the Rust front and read by hand (a regression pin, NOT parity)%s" % (
        oracles.get(ORACLE_FROZEN, 0), reviewed,
        ", %d of those REPLACING a frozen golden (parity given up on purpose)" % replaced if replaced else ""))
    # the quarantined cases have a block and a line of their own (standing rule 6): printed whatever they read, counted nowhere above
    for r in held["cases"]:
        lines.extend(_lines_of(r, "QUAR-" + r["status"].upper(), good))
        lines.append("            quarantined (%s, fields %s)" % (r["row"], ", ".join(r["fields"])))
        for why in r["escaped"]:
            lines.append("            NOT COVERED BY THE QUARANTINE, so this fails the run: %s" % why)
    if held["count"]:
        lines.append("quarantined: %d case(s) NOT counted above: %s" % (
            held["count"], ", ".join("%d %s" % (n, st) for st, n in sorted(held["counts"].items()))))
    lines.append("%s: selected=%d ran=%d %s=%d different=%d failed=%d quarantined=%d real_browser=%d stand_in=%d wall=%.1fs -> %s" % (
        summary["mode"], summary["selected"], summary["ran"], good, summary["counts"].get(good, 0),
        summary["counts"].get("different", 0), summary["counts"].get("failed", 0), held["count"],
        summary.get("real_browser", 0), summary["stand_in"], summary["elapsed_s"], "OK" if summary["ok"] else "FAIL"))
    return "\n".join(lines)
