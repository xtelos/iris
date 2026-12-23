"""P8-10 group 1: the write-free snapshot cases, the CLI face (the MCP face is P8-09's `sec-ro-writes-nothing-*`).

SPEC I-10: a tool that claims `readOnlyHint` has MEASURED that it writes nothing. `tests/test_mcp_readers.py` and
`tests/test_state_write_free.py` prove it in-process (a Python snapshot of HOME, TMPDIR, the XDG dirs and IRIS_SESSIONS); each
becomes a case that runs the binary against a private root, lists the WHOLE root afterwards (`files.tree`, every directory
under HOME, `$CFG`, `$STATE`, `$TMP/tmp` included) and SNAPSHOTS it before and after (`files.snapshot`: the mode, size, mtime, inode and bytes
of every file, the mode and mtime of every directory, so an in-place rewrite of a seeded file is a difference even though no name moved: review
P8-10 round 1, MED-5), with the sessions file, the servers file, the slot directory and the artifact root held absent (`forbid`) and the seeded
flow and stub read back as text.

The five tools and their ten cases (the MCP half is `sec-ro-writes-nothing-<slug>` from P8-09):

    tool                CLI case                     MCP case
    iris_doctor         bt-ro-cli-doctor-*           sec-ro-writes-nothing-doctor
    iris_ports          bt-ro-cli-ports              sec-ro-writes-nothing-ports
    iris_flow_validate  bt-ro-cli-flow-validate      sec-ro-writes-nothing-flow-validate
    iris_profiles       bt-ro-cli-profiles           sec-ro-writes-nothing-profiles
    iris_sessions       bt-ro-cli-sessions           sec-ro-writes-nothing-sessions

`doctor` has two cases because the claim rests on a PROBE: it execs the browser's `--version`. `bt-ro-cli-doctor-real` runs the
box's real browser (needs it, so it runs in the full leg); `bt-ro-cli-doctor-stub` points `IRIS_CHROME` at a script that prints a
version, so the exec happens in the no-browser leg too, and the answer's `chrome_version` is the proof the probe ran (a doctor
that never exec'd would read `absent` or null).
"""
from gen_boundary_cases import case, cli, dup, extra
import sec_contain

FLOW = '{"format": 3, "header": {}, "steps": [{"kind": "pause", "seconds": 0.1}]}'
FORBID = ["$SESSIONS", "$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"]
TREE = ["$TMP"]
#: the root is listed (names) AND snapshotted (mode, size, mtime, inode and bytes of every file; mode and mtime of every directory)
WF = {"tree": TREE, "snapshot": TREE, "forbid": FORBID}
ENV_NB = {"IRIS_CHROME": "/nonexistent"}
STUB = "#!/bin/sh\necho 'Chromium 120.0.0.0 stub'\n"


def _build():
    cli("bt-ro-cli-doctor-real", "P8-21", ["doctor", "--json"],
        "iris doctor run with the real browser, so the `--version` exec happens: the whole root listed afterwards holds nothing the "
        "call made, and no sessions file, servers file, slot directory or artifact root exists",
        "doctor", env={"IRIS_CHROME": "$REAL_CHROME"}, needs=["browser"], files=WF)
    cli("bt-ro-cli-doctor-stub", "P8-21", ["doctor", "--json"],
        "iris doctor against a stub `chrome-headless-shell` script that prints a version: the probe is exec'd (the answer reads "
        "the stub's version), and the whole root afterwards holds only the seeded script",
        "doctor", env={"IRIS_CHROME": "$TMP/stub/chrome-headless-shell"},
        state={"files": {"$TMP/stub/chrome-headless-shell": STUB}, "modes": {"$TMP/stub/chrome-headless-shell": "755"}},
        files=dict(WF, must=[{"path": "$TMP/stub/chrome-headless-shell", "kind": "text", "name": "stub"}]))
    cli("bt-ro-cli-ports", "P8-22", ["ports", "1", "--json"],
        "iris ports against a private root writes nothing: the root listed afterwards is as seeded", "ports", env=ENV_NB,
        files=WF)
    cli("bt-ro-cli-flow-validate", "P8-22", ["flow", "validate", "ro.json", "--json"],
        "iris flow validate writes nothing: the flow is read, the root listed afterwards is as seeded", "flow-validate", env=ENV_NB,
        state={"files": {"$CFG/iris/flows/ro.json": FLOW}},
        files=dict(WF, must=[{"path": "$CFG/iris/flows/ro.json", "kind": "text", "name": "flow"}]))
    cli("bt-ro-cli-profiles", "P8-22", ["profiles", "--json"],
        "iris profiles writes nothing: the root listed afterwards is as seeded", "profiles", env=ENV_NB,
        files=WF)
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    cli("bt-ro-cli-sessions", "P8-22", ["sessions", "--json"],
        "iris sessions against a registry that holds a LIVE record (a stranger with its true identity), so a touch, a lease, a "
        "reap or a rewrite is reachable: the whole root listed afterwards holds nothing new, the registry file is read back and "
        "is what was seeded, and the stranger is untouched", "sessions", env=ENV_NB, stranger=True,
        state={"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}},
        files={"tree": TREE, "snapshot": TREE, "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"],
               "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]},
        expect={"stdout.sessions[*].pid": {"rule": "bind", "name": "pid"},
                "stdout.sessions[*].age": {"rule": "range", "min": 0, "max": 10000000000},
                "stdout.sessions[*].opened_at": {"rule": "range", "min": 0},
                "stdout.sessions[*].deadline": {"rule": "range", "min": 1000000000},
                "stdout.sessions[*].expires_in": {"rule": "range", "min": 0},
                "stdout.sessions[*].holder": {"rule": "bind", "name": "holder"}})


_build()

extra("bt-ro-cli-ports", "the CLI half of the write-free snapshot of `iris_ports`: no in-process proof of it existed to convert "
      "(`tests/test_mcp_readers.py` proves the other three readers), and the row's Done-when asks for one on both faces")
