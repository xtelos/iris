#!/usr/bin/env python3
"""P8-09: write the security cases under `conformance/cases/<owner>/`.

    python3 conformance/tools/gen_security_cases.py            # (re)write every security case
    python3 conformance/tools/gen_security_cases.py --check    # exit 1 if a file on disk differs from what this writes

The cases are DATA (one JSON file each, read by both the Python harness and the Rust one); this script is the table that
produces them, so a reviewer reads the attack list in one place and a test (`tests/test_conformance_harness.py`) fails when a case
file and the table disagree. It runs no case and records no golden: `python3 -m conformance.harness record --id <ids>` does,
and every golden is then read by hand (`conformance/cases/SECURITY-REVIEW.md`).

THE RULES EVERY CASE HERE FOLLOWS (SPEC standing rule 3, invariants I-4, I-5, I-6, I-10, I-11):

  * state is private: the harness gives each run its own HOME, config, state, TMPDIR and sessions file, and a second private
    directory `$EXT` for what must lie outside the first (an upload root, a symlink's far end, a canary). Nothing here names
    the box's real state, a real credential or a real path.
  * every secret is a unique fake token, one per case (`secret(case_id)`), never reused, never a real credential. A case that
    types one lists it in `forbid`, and the harness scans the RAW BYTES of stdout, stderr, every file the case names and every
    file under a scanned directory, for the token in every escaped form (`conformance/harness/forms.py`).
  * a case that holds a defect of the frozen Python is NOT written (it is reported, SPEC D-12 / C-10); a case that holds an
    open question carries `held_on: "Q-7"` and a note saying what is held.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CASES = os.path.join(ROOT, "conformance", "cases")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from conformance.harness.schema import PNG_MIN_BYTES  # noqa: E402,F401  (the floor a range on a PNG's byte count may start at)
from conformance.harness.schema import path_matches as schema_path_matches  # noqa: E402

#: Cases whose recorded answer carries `png_bytes` 0 and nothing else (a refusal before any browser, a PDF that makes no picture): a
#: range on that field would have to start at 0, which the loader refuses (a PNG is at least PNG_MIN_BYTES), so their `png_bytes` is
#: compared Exact and the rule a shared dict hands them is removed here (P8-10 review round 1, LOW-9).
PNG_ZERO = frozenset({
    "bt-nd-film-is-not-taken-of-a-tab-with-no-page", "bt-nd-shoot-a-pdf-is-unverified-at-exit-1", "bt-nd-shoot-a-pdf-with-out-writes-no-picture",
    "bt-ovf-unparseable-widths-is-refused", "bt-wt-ready-bad-bad-role", "bt-wt-ready-bad-empty-text", "bt-wt-ready-bad-role-without-name",
    "bt-wt-ready-bad-text-and-role", "bt-wt-ready-bad-timeout-alone", "bt-nd-prove-refuses-a-pdf-baseline",
    "bt-kb-refusals-carry-the-key-when-asked"})

#: Every `sec-` and `bt-` case whose golden prints the browser slot pool (`slots.free`, `slots.slots`, the doctor's human `slots` line).
#: The pool defaults to `max(2, cores // 4)` (`iris/slots.py`), so a golden that prints it is a fact about the box that recorded it
#: unless the case pins the size: `add` sets `IRIS_BROWSER_SLOTS` to `POOL_SIZE` on each of these (a case that already sets it keeps its
#: own value). A new case that prints the pool is listed here, and `tests/test_conformance_harness.py` fails while one is not.
POOL_PRINTING = frozenset({
    "bt-ah-later-call-cannot-widen-a-session", "bt-argv-down-with-a-sessions-looking-repo-closes-nothing",
    "bt-argv-flag-looking-ids-close-nothing", "bt-bs-one-shot-records-and-a-later-one-shot-compares",
    "bt-bs-the-session-deadline-is-pushed-out-by-a-baseline-call", "bt-dl-max-mb-without-opt-in",
    "bt-dlg-confirm-on-load-opens-named", "bt-doctor-a-directory", "bt-doctor-exit-0-no-version", "bt-doctor-exit-127-libs",
    "bt-doctor-exit-3", "bt-doctor-exit-9-silent", "bt-doctor-garbage-stderr", "bt-doctor-loud-binary",
    "bt-doctor-not-executable", "bt-doctor-override-missing", "bt-doctor-servers-corrupt", "bt-doctor-sessions-corrupt",
    "bt-doctor-sessions-unreadable", "bt-doctor-state-dir-unwritable", "bt-doctor-version-on-stderr",
    "bt-early-doctor-root-env", "bt-early-doctor-root-relative", "bt-mcp-initialize-beside-a-modern-call",
    "bt-mcp-legacy-call-doors", "bt-mcp-legacy-gains-no-modern-field", "bt-mcp-modern-call-doors", "bt-mcp-tools-callable",
    "bt-os-close-by-sid-closes-a-tagged-session", "bt-os-everyone-closes-every-owner",
    "bt-os-hostile-owner-is-refused-nothing-opened-or-closed", "bt-os-open-echoes-the-owner-and-untagged-says-none",
    "bt-os-tagged-all-leaves-another-owners-session", "bt-os-two-untagged-siblings-close-each-other",
    "bt-os-untagged-all-closes-untagged-and-names-the-tagged", "bt-pf-collision-replaces-by-name",
    "bt-pf-collision-shipped-port", "bt-pf-collision-two-local", "bt-pf-doctor-escaped", "bt-pf-doctor-human",
    "bt-pf-doctor-lists", "bt-pf-overcap-file", "bt-reg-doctor-reports-a-deeply-nested-sessions-file",
    "bt-reg-session-list-reports-a-deeply-nested-sessions-file", "bt-ro-cli-doctor-real", "bt-ro-cli-doctor-stub",
    "bt-ro-cli-sessions", "bt-sess-corrupt-left-alone", "bt-sess-mcp-session-survives-the-opening-call",
    "bt-sess-missing-not-created", "bt-sess-snap-photographs-where-the-session-is", "bt-tab-bg-held-then-close-session",
    "bt-tab-close-session-registry-empty", "bt-tab-device-refuses-keep-tabs", "bt-tp-doctor-env-allows-and-ignores",
    "bt-tp-doctor-env-only-unallowable", "bt-ttl-idle-short-session-reaped-by-the-tick",
    "sec-contain-control-own-profile-sessions", "sec-contain-dotdot-hop-sessions", "sec-contain-exe-path-differs-sessions",
    "sec-contain-home-dir-sessions", "sec-contain-link-inside-profile-sessions", "sec-contain-nested-sessions",
    "sec-contain-outside-tmpdir-sessions", "sec-contain-record-deadline-string", "sec-contain-record-exe-not-the-shell",
    "sec-contain-record-pid-overflow", "sec-contain-record-pid-string", "sec-contain-relative-sessions",
    "sec-contain-symlink-profile-sessions", "sec-contain-wrong-prefix-sessions", "sec-cred-echo-aria-label",
    "sec-cred-echo-console-error", "sec-cred-echo-console-log", "sec-cred-echo-dom", "sec-cred-echo-hash",
    "sec-cred-echo-held-confirm", "sec-cred-echo-link-text", "sec-cred-echo-other-field", "sec-cred-echo-title", "sec-cred-error-answers",
    "sec-cred-field-by-autocomplete", "sec-cred-field-new-password", "sec-cred-field-one-time-code", "sec-cred-plain",
    "sec-cred-submit-url", "sec-cred-typed-fast", "sec-cred-typed-in-a-batch", "sec-cred-value-double-space",
    "sec-cred-value-html-chars", "sec-cred-value-percent", "sec-cred-value-quote-backslash", "sec-cred-value-unicode",
    "sec-cred-value-url-shaped", "sec-ro-writes-nothing-doctor", "sec-ro-writes-nothing-sessions"
})

#: The pool size those cases record (the value the first goldens were recorded at).
POOL_SIZE = "4"

ENV_NB = {"IRIS_CHROME": "/nonexistent"}
#: C-21 (`ALLOWED-DIFFERENCES.md`, `no-browser-reason`): the Rust reason of `refused:no-browser` names `iris browser install`, so a case whose run reaches the browser check through a
#: native verb DECLARES the two fields free-text (a rule only applies where the case asks for it); the state token and the arm stay exact. Python says the fixed text.
NO_BROWSER_REASON = {"stdout.reason": {"rule": "free-text"}, "stdout.preflight.reason": {"rule": "free-text"}}
ENV_B = {"IRIS_CHROME": "$REAL_CHROME"}

INIT = [
    {"method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "conformance", "version": "1"}}},
    {"notify": "notifications/initialized"},
]

_ALL = {}

#: The tags `docs/phase8/SESSION-MAP.md` reserves "(from P8-09)": a porting row's Done-when reads its cases by these names
#: (P8-38 `upload-adversarial`, P8-39 `credential-adversarial`, P8-46 `shield-live`; P8-44's `shield-film` has no case, see
#: SECURITY-REVIEW.md). The groups the map names no tag for keep their `security-*` group tag.
TAGMAP = {"security-upload": "upload-adversarial", "security-credential": "credential-adversarial",
          "security-flow": "credential-adversarial", "security-film": "shield-live"}


def secret(case_id, tail=""):
    """A unique fake token for one case: derived from the case id so a rerun types the same one, never a real credential.
    Letters, digits and hyphens only (so it survives a shell, a URL and a field), plus `tail` for a case that wants an
    awkward character in it."""
    digest = hashlib.sha256(("p8-09:" + case_id).encode()).hexdigest()
    return "fk%s-%s-pw%s" % (digest[:6], digest[6:12], tail)


# ---- P8-46, D-17 and D-17a: what the Rust live take's reader thread reports that the frozen Python's deferral queue reports otherwise ----------------------
#: The Rust live take reads frames on a thread, so it has no deferral queue to replay: `pump.deferral.events_replayed` reads 0 where the frozen Python's goldens say
#: what its queue handed back to a reader (5 or more), and `high_water_bytes` reads 0 where the Python's queue held bytes. D-17 (the owner, 2026-12-09) allows ONE entry for
#: exactly `events_replayed`, `high_water_bytes` and `pump.frames.after_cap` (`range-live-take-single-reader`): a range with a floor of 0 and a cap the case declares.
#: Only a case MEASURED to differ on a field declares its range (the replay of 2026-12-09 over the 106 P8-46 cases at 93725e83: 66 differ at `events_replayed`, 4 of
#: them also at `high_water_bytes`, 1 at `after_cap`); Exact in every case (D-17 as corrected 2026-12-11): `cap_bytes`,
#: `deferral_capped`, `capped_now`, `frozen_s`, `camera.server_busy.calls` and `marks_failed`; `events_queued`, `events_waiting`, `high_water_bytes` are D-4 ranges since P8-14 and
#: `camera.server_busy.host_seconds` a D-4 clock range since P8-10.
D17_LT = "messages[*].payload."
D17_REPLAYED = D17_LT + "pump.deferral.events_replayed"
D17_HIGH_WATER = D17_LT + "pump.deferral.high_water_bytes"
D17_AFTER_CAP = D17_LT + "pump.frames.after_cap"
#: the frozen `live_take.DEFER_CAP_BYTES` (4 MiB): the most the deferral queue holds at once, so the most `high_water_bytes` can read, and at least one byte an event
D17_DEFER_CAP_BYTES = 4 << 20
#: a stated bound, not a documented constant (none bounds the frames Chrome had in flight when a wall cap ended a take): the same loose count bound the cases give `after_stop`
D17_FRAME_COUNT_BOUND = 100000
#: the cases measured to differ at `pump.deferral.events_replayed` (Python's queue replays page events after a call; the Rust has none to replay)
D17_EVENTS_REPLAYED_CASES = frozenset({
    "bt-ls4-a-name-that-is-a-doubt", "bt-ls4-a-password-in-an-open-shadow-root-shields-the-light-box",
    "bt-ls4-a-password-the-app-removed-is-remembered", "bt-ls4-beside-a-frame-iris-cannot-read", "bt-ls4-beside-an-iframe-holding-a-password",
    "bt-ls4-contenteditable-is-never-released", "bt-ls4-hardened-then-softened", "bt-ls4-name-changes-after-typing",
    "bt-ls4-otp-boxes-are-never-released", "bt-ls4-plain-only-page-twin-is-filmed", "bt-ls4-plain-then-sign-in",
    "bt-ls4-renamed-while-typed-secret-value", "bt-ls4-username-beside-a-password", "bt-lsh-a-document-after-the-typing-call-keeps-the-stick", "bt-lsh-a-type-into-a-frame-is-refused",
    "bt-lsh-batch-typing-a-password-is-refused-and-sticks", "bt-lsh-detect-aria-label", "bt-lsh-detect-data-hint", "bt-lsh-detect-name-attribute",
    "bt-lsh-detect-no-autocomplete", "bt-lsh-detect-was-a-password", "bt-lsh-flow-typed-ordinary-field-does-not-stick",
    "bt-lsh-flow-typed-password-sticks", "bt-lsh-fragment-link-cannot-lift", "bt-lsh-ordinary-field-is-not-sticky",
    "bt-lsh-password-in-an-open-shadow-root", "bt-lsh-real-navigation-lifts-after-the-margin", "bt-lsh-reload-is-a-new-document",
    "bt-lsh-replacestate-cannot-lift", "bt-lsr-closed-root-empty-default", "bt-lsr-closed-root-empty-opted", "bt-lsr-closed-root-password-default",
    "bt-lsr-closed-root-password-opted", "bt-lsr-frame-in-shadow-readable-default", "bt-lsr-frame-in-shadow-readable-opted",
    "bt-lsr-frame-in-shadow-unreadable-default", "bt-lsr-frame-in-shadow-unreadable-opted", "bt-lsr-kennwort-masked-default",
    "bt-lsr-kennwort-masked-opted", "bt-lsr-mutate-after-last-key-default", "bt-lsr-mutate-after-last-key-opted", "bt-lsr-mutate-rename-default",
    "bt-lsr-mutate-rename-opted", "bt-lsr-mutate-retype-default", "bt-lsr-mutate-retype-opted", "bt-lsr-mutate-swap-default",
    "bt-lsr-mutate-swap-opted", "bt-lsr-nested-frame-default", "bt-lsr-nested-frame-opted", "bt-lsr-nickname-masked-default",
    "bt-lsr-nickname-masked-opted", "bt-lsr-open-root-plain-default", "bt-lsr-open-root-plain-opted", "bt-lsr-plain-control-default",
    "bt-lsr-plain-control-opted", "bt-lsr-shape-export-key-default", "bt-lsr-shape-export-key-opted", "bt-lsr-shape-nickname-default",
    "bt-lsr-shape-nickname-opted", "bt-lsr-shape-trailing-space-default", "bt-lsr-shape-trailing-space-opted", "bt-lsr-unknown-purpose-default",
    "bt-lsr-unknown-purpose-opted", "sec-film-live-autocomplete-field", "sec-film-live-control-plain-field", "sec-film-live-password-field",
    "sec-film-live-show-typing-opt-in"
})
#: the cases measured to differ at `pump.deferral.high_water_bytes` as well (the start answer and the stop answer of these four)
D17_HIGH_WATER_CASES = frozenset({
    "sec-film-live-autocomplete-field", "sec-film-live-control-plain-field", "sec-film-live-password-field",
    "sec-film-live-show-typing-opt-in"
})
#: the one case measured to differ at `pump.frames.after_cap` (golden 3, Rust 1: frames Chrome had in flight past the wall cap, a race)
D17_AFTER_CAP_CASES = frozenset({"bt-ls5-wall-cap-ends-a-take-inside-a-long-pause"})
#: D-17a: the one case whose page makes ONE back navigation, which the frozen Python's idle read and its replay of the deferred event both count (golden 2), the Rust once (1).
#: The entry `range-shield-reraise-one-back-navigation` is scoped to this case id by its `cases` key; the range is floor 1 (re-raised at least once), cap 2, at the stop answer
D17A_CASE = "bt-ls5-key-foreground-timer-control"
D17A_PATH = "messages[12].payload.camera.shield.history_reraised"


def d17_ranges(case):
    """Add the D-17 / D-17a ranges a case was measured to need, and nothing else. A case never ranges a field it already declares by another pattern."""
    cid = case["id"]
    if cid not in D17_EVENTS_REPLAYED_CASES and cid not in D17_AFTER_CAP_CASES and cid != D17A_CASE:
        return                  # (the high-water cases are a subset of the first set) every other case is left byte for byte as it was
    ex = case.setdefault("expect", {})
    calls = sum(1 for s in case.get("script", []) if s.get("method") == "tools/call")

    def put(pattern, rule):
        assert not any(schema_path_matches(p, pattern) or schema_path_matches(pattern, p) for p in ex), (cid, pattern)
        ex[pattern] = rule
    if cid in D17_EVENTS_REPLAYED_CASES:
        # the events handed back to a reader are at most the events queued, and the queue is emptied by the next call: at most (calls + 1) times the queue's cap
        put(D17_REPLAYED, {"rule": "range", "min": 0, "max": (calls + 1) * D17_DEFER_CAP_BYTES})
    if cid in D17_HIGH_WATER_CASES:
        put(D17_HIGH_WATER, {"rule": "range", "min": 0, "max": D17_DEFER_CAP_BYTES})
    if cid in D17_AFTER_CAP_CASES:
        put(D17_AFTER_CAP, {"rule": "range", "min": 0, "max": D17_FRAME_COUNT_BOUND})
    if cid == D17A_CASE:
        put(D17A_PATH, {"rule": "range", "min": 1, "max": 2})


def add(case):
    cid = case["id"]
    if cid in _ALL:
        raise SystemExit("duplicate case id %s" % cid)
    if len(cid) > 64:
        raise SystemExit("id too long: %s" % cid)
    case["tag"] = TAGMAP.get(case.get("tag"), case.get("tag"))
    if cid in POOL_PRINTING:
        case.setdefault("env", {}).setdefault("IRIS_BROWSER_SLOTS", POOL_SIZE)
    d17_ranges(case)
    if cid in PNG_ZERO and case.get("expect"):
        case["expect"] = {k: v for k, v in case["expect"].items() if not k.endswith("png_bytes")}
        if not case["expect"]:
            del case["expect"]
    _ALL[cid] = case
    return case


def cli(cid, owner, argv, note, tag, env=None, **kw):
    case = {"id": cid, "face": "cli", "owner": owner, "argv": argv, "note": note, "tag": tag,
            "env": dict(ENV_NB if env is None else env), "parse": {"stdout": "json"}}
    case.update(kw)
    return add(case)


def tool(name, args=None, bind=None, **extra):
    step = {"method": "tools/call", "params": {"name": name, "arguments": args or {}}}
    if bind:
        step["bind"] = bind
    step.update(extra)
    return step


def raw_call(name, arguments_json, **extra):
    """A tools/call sent as ONE raw line (so `NaN` and `Infinity` are on the wire). `arguments_json` is JSON text."""
    step = {"raw": '{"jsonrpc":"2.0","id":$RPC_ID,"method":"tools/call","params":{"name":"%s","arguments":%s}}'
                   % (name, arguments_json)}
    step.update(extra)
    return step


def opened(url, **args):
    a = {"url": url, "ttl": 120}
    a.update(args)
    return tool("iris_open", a, bind={"sid": "payload.session"})


def closed(sid="$sid"):
    return tool("iris_close", {"session": sid})


#: the field rules every MCP case that opens a session needs: the pid and the deadline are this run's (D-4 bind, range).
SESSION_RULES = {
    "messages[*].payload**.pid": {"rule": "bind", "name": "pid"},
    "messages[*].payload**.holder": {"rule": "bind", "name": "holder"},
    "messages[*].payload**.deadline": {"rule": "range", "min": 1000000000},
    "messages[*].payload**.opened_at": {"rule": "range", "min": 1000000000},
    "messages[*].payload**.age": {"rule": "range", "min": 0, "max": 3600},
    "messages[*].payload**.waited": {"rule": "range", "min": 0, "max": 10},
    # a session's seconds left (ttl 120 reads 119.9 on a loaded box); the documented ceiling is the schema's ttl maximum, 3600
    "messages[*].payload**.expires_in": {"rule": "range", "min": 0, "max": 3600},
    "messages[*].payload**.elapsed": {"rule": "range", "min": 0, "max": 120},
    "messages[*].payload**.backend_node_id": {"rule": "bind", "name": "node"},
    "messages[*].payload**.watched": {"rule": "range", "min": 0, "max": 30},
    "messages[*].payload**.stable_for": {"rule": "range", "min": 0, "max": 30},
    "messages[*].payload**.session": {"rule": "bind", "name": "session"},
    "messages[*].payload**.artifact_dir": {"rule": "bind", "name": "dir"},
}


def mcp(cid, owner, script, note, tag, env=None, init=True, expect=None, session_rules=False, **kw):
    case = {"id": cid, "face": "mcp", "owner": owner, "script": (INIT + script) if init else script, "note": note,
            "tag": tag, "env": dict(ENV_NB if env is None else env)}
    rules = dict(SESSION_RULES) if session_rules else {}
    rules.update(expect or {})
    if rules:
        case["expect"] = rules
    case.update(kw)
    return add(case)


def stale_files():
    """`sec-*` case and golden files the table no longer lists (a case dropped from the table is deleted, never left to be
    replayed or to rot as an orphan golden)."""
    out = []
    for kind in ("cases", "goldens"):
        top = os.path.join(ROOT, "conformance", kind)
        for d, _dirs, names in os.walk(top):
            for n in names:
                if n.startswith("sec-") and n.endswith(".json") and n[:-5] not in _ALL:
                    out.append(os.path.join(d, n))
    return sorted(out)


def write_all(check=False):
    changed = list(stale_files())
    if not check:
        for p in changed:
            os.unlink(p)
    for cid, case in sorted(_ALL.items()):
        path = os.path.join(CASES, case["owner"], cid + ".json")
        text = json.dumps(case, indent=1, sort_keys=True) + "\n"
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
    return changed


def load_groups():
    """Import every group module next to this file: each calls `add` through cli/mcp at import."""
    sys.path.insert(0, HERE)
    import importlib
    for name in ("sec_contain", "sec_upload", "sec_cred", "sec_policy", "sec_out", "sec_hostile", "sec_numeric", "sec_flow",
                 "sec_readonly"):
        path = os.path.join(HERE, name + ".py")
        if os.path.exists(path):
            importlib.import_module(name)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    sys.modules.setdefault("gen_security_cases", sys.modules[__name__])
    load_groups()
    if "--coverage" in argv:
        import sec_numeric
        print(json.dumps(sec_numeric.coverage()))
        return 0
    changed = write_all(check="--check" in argv)
    if "--check" in argv:
        for p in changed:
            print("differs: %s" % os.path.relpath(p, ROOT))
        print("security cases: %d in the table, %d differ on disk" % (len(_ALL), len(changed)))
        return 1 if changed else 0
    print("security cases: %d written (%d changed)" % (len(_ALL), len(changed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
