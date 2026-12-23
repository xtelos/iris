#!/usr/bin/env python3
"""P8-13: write the clock-seam and registry-version cases under `conformance/cases/P8-13/`.

    python3 conformance/tools/gen_clock_cases.py            # (re)write every case
    python3 conformance/tools/gen_clock_cases.py --check    # exit 1 if a file on disk differs from what this writes

Two changes D-9 allows in the frozen Python, each with the cases that prove it:

  * the clock seam (`IRIS_TEST_CLOCK`, `iris/testclock.py`): `clk-*`. The EXACT rows are browser-free rows whose only moving part is
    a clock reading: the `age` and `expires_in` of a listed session, with the deadline of one placed between two of the clock's
    readings (`clk-sessions-listing-is-exact`, `clk-session-list-is-exact`, `clk-expiry-between-two-readings`). The step is a power of
    two (0.25 s) so the sums are exact binary floats and a changed count of readings is a different number, not a rounding. The CONTROLS
    (`clk-off-*`) hold the other half: with the variable absent or malformed the real clock is read (an `age` above any virtual
    start), which is what "default behaviour is unchanged" means for the seam. What the seam does NOT make exact, measured (P8-13
    report): a row that waits on something outside the process. The twin of `si-held-dialog-shoot` (a dialog's `at`) was unstable
    between two recordings by one tick, the twin of `si-rehearse-click-measure-never-answers` never ended (the CDP timeout is a real
    `select` while the virtual deadline moves only by readings), and the twins of `si-shoot-replays-a-clean-run` and the other
    rehearsals read the same numbers on the real clock, so they prove nothing about the seam and were dropped.
  * the registry format version (`iris/registry.py`): `reg-*`. A legacy file (no field) is read unchanged and left byte-identical by a
    read; the first write stamps `version: 1`; a version-1 file keeps it; a file with a HIGHER version is refused with the fallback
    `unsupported-version` at every door and left byte-identical, with a canary record (one the reaper would otherwise drop) and a live
    stranger that must survive; a version that is not a whole number is `corrupt` (SPEC C-29).

The cases are DATA; this script is the table. It runs no case and records no golden (`python3 -m conformance.harness record --id ...`).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CASES = os.path.join(ROOT, "conformance", "cases")
OUT = os.path.join(CASES, "P8-13")

#: The virtual clock every exact row runs on: the epoch second `time.time()` reads first, then a quarter second per reading.
CLOCK = "1700000000,0.25"

#: The fields of a listed session or a refused one-shot that a clock reading makes. No exact row of this table holds a range rule on one (`tests/test_conformance_harness.py` checks).
CLOCK_FIELDS = ("elapsed", "stable_for", "watched", "age", "deadline", "expires_in", "opened_at", "at", "waited", "waited_s")

def sessions_text(version=None, records=None, opened_at=1.0, deadline=9999999999.0):
    """The seeded sessions file, in the form the other seeds use (indent 1, sorted keys, placeholders unquoted).

    `records` picks which of the two the file holds: "live" is the stranger with its TRUE identity (so only the registry's own rules
    can touch it), "dead" is a forged record whose pid is a string (a record the reaper at the entry of every command drops)."""
    live = ('  "s4242": {\n   "artifact_dir": "$TMP/artifacts/s4242",\n   "blackhole": true,\n   "deadline": %r,\n'
            '   "exe": "$STRANGER_EXE",\n   "holder": null,\n   "opened_at": %r,\n   "pgid": $STRANGER_PID,\n'
            '   "pid": $STRANGER_PID,\n   "starttime": $STRANGER_START,\n   "ttl": 600,\n   "url": "http://localhost:1/",\n'
            '   "user_data_dir": "$TMP/tmp/iris-session-live"\n  }' % (deadline, opened_at))
    dead = ('  "s4243": {\n   "artifact_dir": "$TMP/artifacts/s4243",\n   "blackhole": true,\n   "deadline": 9999999999.0,\n'
            '   "exe": "$STRANGER_EXE",\n   "holder": null,\n   "opened_at": 1.0,\n   "pgid": "4243",\n'
            '   "pid": "4243",\n   "starttime": $STRANGER_START_WRONG,\n   "ttl": 600,\n   "url": "http://localhost:1/",\n'
            '   "user_data_dir": "$TMP/tmp/iris-session-forged"\n  }')
    rows = {"live": [live], "both": [live, dead]}[records or "live"]
    ver = "" if version is None else ',\n "version": %s' % json.dumps(version)
    return '{\n "boot_id": "$BOOT_ID",\n "sessions": {\n%s\n }%s\n}' % (",\n".join(rows), ver)


def servers_text(version=None):
    ver = "" if version is None else ',\n "version": %s' % json.dumps(version)
    return ('{\n "boot_id": "$BOOT_ID",\n "servers": {\n  "canaryrepo": {\n   "cmd": [\n    "npm",\n    "run",\n    "dev"\n   ],\n'
            '   "exe": "/usr/bin/node",\n   "holder": null,\n   "pgid": $STRANGER_PID,\n   "pid": $STRANGER_PID,\n'
            '   "port": 3999,\n   "started_at": 1.0,\n   "starttime": $STRANGER_START\n  }\n }%s\n}' % ver)


#: The cases whose golden prints the browser slot pool (`slots.free`, `slots.slots`: the `sessions` and `doctor` doors). The pool defaults
#: to `max(2, cores // 4)` (`iris/slots.py`), so each pins `IRIS_BROWSER_SLOTS` to the size its golden was recorded at, and a replay
#: on a box with another core count reads the same pool. `tests/test_conformance_harness.py` fails when a case that prints the pool is not pinned.
POOL_PRINTING = frozenset({
    "clk-expiry-between-two-readings", "clk-off-a-future-start-does-not-reap-a-strangers-session",
    "clk-off-an-artifact-root-outside-the-root-reads-the-real-clock", "clk-off-empty-value-reads-the-real-clock",
    "clk-off-malformed-value-reads-the-real-clock", "clk-off-negative-step-value-reads-the-real-clock",
    "clk-off-reads-the-real-clock", "clk-off-too-many-fields-value-reads-the-real-clock", "clk-session-list-is-exact",
    "clk-sessions-listing-is-exact", "reg-first-write-stamps-the-version", "reg-legacy-file-is-read-unchanged",
    "reg-version-far-future-is-refused-sessions", "reg-version-one-is-kept", "reg-version-two-doctor",
    "reg-version-two-is-refused-sessions"
})

POOL_SIZE = "4"


def case(case_id, tag, note, argv, state, expect=None, files=None, env=None, stranger=True):
    out = {
        "argv": argv,
        "env": dict({"IRIS_CHROME": "/nonexistent"}, **(env or {})),
        "face": "cli",
        "files": files or {},
        "id": case_id,
        "note": note,
        "owner": "P8-13",
        "parse": {"stdout": "json"},
        "state": state,
        "tag": tag,
    }
    if case_id in POOL_PRINTING:
        out["env"].setdefault("IRIS_BROWSER_SLOTS", POOL_SIZE)
    if expect:
        out["expect"] = expect
    if stranger:
        out["stranger"] = True
    return out


#: What a registry case reads back: the registry file as JSON, every file in the root unchanged (mode, size, mtime, inode and bytes),
#: and the tree, so a read that wrote anything, or left a `.tmp` behind, is a difference.
READ_BACK = {
    "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"],
    "must": [{"kind": "json", "name": "registry", "path": "$SESSIONS"}],
    "snapshot": ["$TMP"],
    "tree": ["$TMP"],
}

BIND_THE_HOLDER = {
    "stdout.sessions[*].holder": {"name": "holder", "rule": "bind"},
    "stdout.sessions[*].pid": {"name": "pid", "rule": "bind"},
}


def build():
    cases = []
    sessions_note = ("iris sessions against a registry that holds a LIVE record (a stranger with its true identity), seeded at "
                     "opened_at 1699999000.5 and deadline 1700000600.0, on the test clock %s: `age` and `expires_in` are the clock's own "
                     "numbers and are compared Exact, not as a range" % CLOCK)
    seeded = {"files": {"$SESSIONS": sessions_text(opened_at=1699999000.5, deadline=1700000600.0),
                        "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    cases.append(case("clk-sessions-listing-is-exact", "clock-seam", sessions_note, ["sessions", "--json"], seeded,
                      expect=BIND_THE_HOLDER, files=READ_BACK, env={"IRIS_TEST_CLOCK": CLOCK}))
    cases.append(case("clk-session-list-is-exact", "clock-seam", sessions_note.replace("iris sessions", "iris session list"),
                      ["session", "list", "--json"], seeded, expect=BIND_THE_HOLDER, files=READ_BACK,
                      env={"IRIS_TEST_CLOCK": CLOCK}))

    # A deadline the clock passes between two readings: the listing is a read (it closes nothing, so the stranger lives), and it
    # reads the clock after the command's first reading, so `expires_in` is negative by exactly the clock's step. A real clock
    # puts that number wherever the box's speed does; this one puts it at -0.1 every time.
    cases.append(case("clk-expiry-between-two-readings", "clock-seam",
                      "iris sessions on the test clock %s against a LIVE record (the stranger, its true identity) whose deadline, "
                      "1700000000.125, falls between the clock's first reading (1700000000.0) and its second (1700000000.25): the "
                      "listing reads the clock after the first, so `expires_in` is -0.1 and is compared Exact; a listing closes "
                      "nothing, so the registry is byte-identical and the stranger lives" % CLOCK,
                      ["sessions", "--json"],
                      {"files": {"$SESSIONS": sessions_text(opened_at=1699999000.5, deadline=1700000000.125),
                                 "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}},
                      expect=BIND_THE_HOLDER, files=READ_BACK, env={"IRIS_TEST_CLOCK": CLOCK}))

    # The controls: with the variable absent or malformed the real clock is read.
    real = {"stdout.sessions[*].age": {"min": 1790000000, "max": 10000000000, "rule": "range"},
            "stdout.sessions[*].expires_in": {"min": 0, "rule": "range"},
            "stdout.sessions[*].deadline": {"min": 1000000000, "rule": "range"},
            "stdout.sessions[*].opened_at": {"min": 0, "rule": "range"}}
    real.update(BIND_THE_HOLDER)
    legacy = {"files": {"$SESSIONS": sessions_text(), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    cases.append(case("clk-off-reads-the-real-clock", "clock-seam",
                      "CONTROL, the variable absent: the listing's `age` is the real clock minus opened_at 1.0, which no virtual start "
                      "could reach (it is above 1.79 billion, the epoch second of 2026-09)", ["sessions", "--json"], legacy,
                      expect=real, files=READ_BACK))
    for tag_id, value in (("malformed", "banana"), ("empty", ""), ("negative-step", "1700000000,-1"), ("too-many-fields", "1,2,3")):
        cases.append(case("clk-off-%s-value-reads-the-real-clock" % tag_id, "clock-seam",
                          "CONTROL: IRIS_TEST_CLOCK=%r is not `start[,step]` with finite non-negative numbers, so it is ignored and the real "
                          "clock is read (a switch that must never alter a real run fails safe)" % value, ["sessions", "--json"], legacy,
                          expect=real, files=READ_BACK, env={"IRIS_TEST_CLOCK": value}))

    # C-30 (review round 1): a clock value alone arms nothing, and an armed seam spawns nothing. IRIS_ARTIFACT_ROOT is the one
    # variable of the six a case may move (HOME, TMPDIR and the rest are reserved), so pointing it OUTSIDE the private root is how
    # a case is "a clock value with a state location elsewhere".
    outside = {"IRIS_ARTIFACT_ROOT": "$EXT/artifacts"}
    cases.append(case("clk-off-an-artifact-root-outside-the-root-reads-the-real-clock", "clock-seam",
                      "CONTROL (SPEC C-30), a good clock value %s with IRIS_ARTIFACT_ROOT=$EXT/artifacts, a state location OUTSIDE the "
                      "private root: the seam does not arm and the listing's `age` is the real clock minus opened_at 1.0" % CLOCK,
                      ["sessions", "--json"], legacy, expect=real, files=READ_BACK,
                      env=dict(outside, IRIS_TEST_CLOCK=CLOCK)))
    # review F2: a future start. Armed, the reaper at the entry of every command would find the stranger's deadline (3999999999)
    # behind the clock and close it; unarmed, the stranger's deadline is years ahead of the real clock and it lives, untouched.
    far = {"files": {"$SESSIONS": sessions_text(opened_at=1.0, deadline=3999999999.0),
                     "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    far_real = dict(real, **{"stdout.sessions[*].expires_in": {"min": 1000000000, "rule": "range"},
                             "stdout.sessions[*].deadline": {"min": 3999999999.0, "max": 3999999999.0, "rule": "range"}})
    cases.append(case("clk-off-a-future-start-does-not-reap-a-strangers-session", "clock-seam",
                      "CONTROL, the review F2 shape (SPEC C-30): IRIS_TEST_CLOCK=4000000000 (later than a stranger's live record's deadline "
                      "3999999999) with IRIS_ARTIFACT_ROOT=$EXT/artifacts, so the seam is NOT armed: `iris sessions` reads the real clock, "
                      "leaves the registry byte-identical and the stranger alive. Armed, the reaper would find the deadline behind the "
                      "clock and close the stranger's session", ["sessions", "--json"], far, expect=far_real, files=READ_BACK,
                      env=dict(outside, IRIS_TEST_CLOCK="4000000000")))
    # Armed (the harness root IS a private root), no browser starts: the stub records any exec it is given, and the tree shows it never ran.
    stub = {"files": {"$TMP/stub/chrome": "#!/bin/sh\necho spawned >> $TMP/stub/spawned\nexit 1\n"},
            "modes": {"$TMP/stub/chrome": "755"}}
    stub_env = {"IRIS_CHROME": "$TMP/stub/chrome", "IRIS_TEST_CLOCK": CLOCK}
    never = {"forbid": ["$TMP/stub/spawned"], "tree": ["$TMP"]}
    page = {"files": {"index.html": "<!doctype html><meta charset=utf-8><title>T</title><h1>Hello</h1>"}}
    for tag_id, argv in (("shoot", ["shoot", "$FIXTURE_URL/index.html", "--json", "--out", "$TMP/artifacts/shot.png"]),
                         ("observe", ["observe", "--url", "$FIXTURE_URL/index.html", "--json"]),
                         ("session-open", ["session", "open", "--url", "$FIXTURE_URL/index.html", "--json"])):
        c = case("clk-armed-%s-spawns-nothing" % tag_id, "clock-seam",
                 "the seam ARMED (the harness root is a private root) with IRIS_CHROME a stub that appends to $TMP/stub/spawned if it is ever "
                 "exec'd: `iris %s` answers `refused:test-clock` (SPEC C-30), and the tree shows no `spawned` file, so neither the launch nor "
                 "the `--version` probe ran" % " ".join(argv[:2] if tag_id == "session-open" else argv[:1]),
                 argv, stub, files=never, env=stub_env, stranger=False)
        c["fixture"] = page
        c["expect"] = {"stdout**.preflight.port": {"name": "port", "rule": "bind"}}
        cases.append(c)

    # The registry format version.
    live_stranger = {"files": {"$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}

    def seeded_with(text, extra=None):
        files = dict(live_stranger["files"])
        files["$SESSIONS"] = text
        files.update(extra or {})
        return {"files": files}

    ro = ("iris sessions against a registry written BEFORE the version field (no `version` key) that holds a LIVE record: read as it always "
          "was, the file left byte-identical (a read writes nothing), the stranger untouched")
    cases.append(case("reg-legacy-file-is-read-unchanged", "registry-version", ro, ["sessions", "--json"],
                      seeded_with(sessions_text()), expect=dict(real, **{
                          "stdout.sessions[*].age": {"min": 0, "max": 10000000000, "rule": "range"}}),
                      files=READ_BACK))
    write = ("the entry reap of `iris sessions` drops the forged record (a pid that is a string) and REWRITES the file, so the file "
             "iris writes carries `version`: %s")
    cases.append(case("reg-first-write-stamps-the-version", "registry-version", write % "1, where the file read had none",
                      ["sessions", "--json"], seeded_with(sessions_text(records="both")), expect=dict(real, **{
                          "stdout.sessions[*].age": {"min": 0, "max": 10000000000, "rule": "range"}}),
                      files={"must": [{"kind": "json", "name": "registry", "path": "$SESSIONS"}]}))
    cases.append(case("reg-version-one-is-kept", "registry-version", write % "1, kept from the file read (a rewrite preserves it)",
                      ["sessions", "--json"], seeded_with(sessions_text(version=1, records="both")), expect=dict(real, **{
                          "stdout.sessions[*].age": {"min": 0, "max": 10000000000, "rule": "range"}}),
                      files={"must": [{"kind": "json", "name": "registry", "path": "$SESSIONS"}]}))

    refused = ("a sessions registry whose version is %s, with the live record AND a forged one the reaper would drop: refused with the "
               "fallback `unsupported-version` (SPEC C-29), so iris never writes over it, reaps from it or deletes from it: the file "
               "is byte-identical afterwards (both records still in it, the root unchanged) and the stranger is untouched")
    for tag_id, version in (("two", 2), ("far-future", 9007199254740993)):
        cases.append(case("reg-version-%s-is-refused-sessions" % tag_id, "registry-version", refused % version + "; `iris sessions`",
                          ["sessions", "--json"], seeded_with(sessions_text(version=version, records="both")),
                          files=READ_BACK))
    cases.append(case("reg-version-two-is-refused-close", "registry-version", refused % 2 + "; `iris session close` answers state-unreadable",
                      ["session", "close", "s4242", "--json"], seeded_with(sessions_text(version=2, records="both")), files=READ_BACK))
    cases.append(case("reg-version-two-is-refused-down", "registry-version",
                      refused % 2 + "; `iris down --sessions` tears down no session of it", ["down", "--sessions", "--json"],
                      seeded_with(sessions_text(version=2, records="both")), files=READ_BACK))
    server_files = {"forbid": ["$TMP/artifacts", "$TMP/slots"],
                    "must": [{"kind": "text", "name": "servers", "path": "$IRIS_STATE"}],
                    "snapshot": ["$TMP"], "tree": ["$TMP"]}
    cases.append(case("reg-version-two-is-refused-servers", "registry-version",
                      "a SERVERS registry whose version is 2, holding a live record: `iris down canaryrepo` refuses (state-unreadable) and "
                      "signals nothing, the file is byte-identical (read back as text) and the stranger survives",
                      ["down", "canaryrepo", "--json"], {"files": {"$IRIS_STATE": servers_text(version=2)}}, files=server_files))
    cases.append(case("reg-version-one-servers-is-read", "registry-version",
                      "CONTROL for the servers refusal: the same file at version 1 is READ, not refused, so `iris down canaryrepo` answers "
                      "not-recorded (the record's exe is not the program iris started, so the view drops it) and not state-unreadable",
                      ["down", "canaryrepo", "--json"], {"files": {"$IRIS_STATE": servers_text(version=1)}}, files=server_files))
    cases.append(case("reg-version-two-doctor", "registry-version",
                      "`iris doctor` with a sessions file at version 2 and a servers file at version 3: each registry is named, with the "
                      "fallback and the refusal, and neither file is written",
                      ["doctor", "--json"],
                      {"files": {"$SESSIONS": sessions_text(version=2), "$IRIS_STATE": servers_text(version=3)}},
                      files={"must": [{"kind": "text", "name": "sessions", "path": "$SESSIONS"},
                                      {"kind": "text", "name": "servers", "path": "$IRIS_STATE"}]}))
    for tag_id, bad in (("string", "1"), ("zero", 0), ("float", 1.5), ("bool", True)):
        cases.append(case("reg-version-%s-is-corrupt" % tag_id, "registry-version",
                          "a sessions registry whose `version` is %s, not a whole number of one or more: `corrupt`, refused like any file iris "
                          "cannot read, `iris session close` answers state-unreadable and the file is byte-identical" % json.dumps(bad),
                          ["session", "close", "s4242", "--json"], seeded_with(sessions_text(version=bad, records="both")),
                          files=READ_BACK))
    return cases


def render(doc):
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(argv):
    check = "--check" in argv
    wanted = {c["id"]: render(c) for c in build()}
    bad = 0
    os.makedirs(OUT, exist_ok=True)
    for cid, text in sorted(wanted.items()):
        path = os.path.join(OUT, cid + ".json")
        have = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                have = fh.read()
        if have != text:
            bad += 1
            if not check:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
    for name in sorted(os.listdir(OUT)):
        if name.endswith(".json") and name[:-5] not in wanted:
            bad += 1
            print("not in the table: %s" % name)
    print("%d case(s), %d %s" % (len(wanted), bad, "differ" if check else "written"))
    return 1 if check and bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
