"""P8-09 group 9: the `readOnlyHint` set, in both directions (SPEC I-10).

"A tool that CHANGES anything claims NOTHING": five tools claim `readOnlyHint` (doctor, ports, flow_validate, profiles, sessions),
and the other 23, which spawn a browser, write a file or hold a session, claim none. `tools/list` is recorded whole, so an
annotation added to a writer or taken from a reader is a difference in an Exact field. The claim itself is MEASURED, not read:
each of the five is called against a private root, and the WHOLE root (`$TMP`, the top of it and `slots/` included, every
directory under it) is listed afterwards, with the sessions file, the servers file and the artifact root held absent.

  * `iris_doctor` runs with the box's REAL browser, so the `--version` it execs actually happens (CLAUDE.md widened its claim
    on exactly that measurement); under `IRIS_CHROME=/nonexistent` the exec never occurs and the row would measure nothing.
  * `iris_sessions` runs against a registry that holds a LIVE record (a stranger process with its true identity), so a touch,
    a lease or a rewrite is reachable; the registry file is read back and must be what was seeded.
"""
from gen_security_cases import ENV_B, ENV_NB, mcp, tool
import sec_contain

FLOW = '{"format": 3, "header": {}, "steps": [{"kind": "pause", "seconds": 0.1}]}'
FORBID = ["$SESSIONS", "$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"]
TREE = ["$TMP"]
SNAP = ["$TMP"]       # the root as a before and an after of mode, size, mtime, inode and bytes (P8-10 review round 1, MED-5)


def _build():
    mcp("sec-ro-tools-list-annotations", "P8-40", [{"method": "tools/list"}],
        "every tool's annotations and schema, whole: the five read-only claims and the 23 tools that claim none, in both directions",
        "security-readonly", env=ENV_NB)
    calls = (("doctor", "iris_doctor", {}, "iris_doctor, run with the real browser so the `--version` exec happens"),
             ("ports", "iris_ports", {"port": 1}, "iris_ports"),
             ("flow-validate", "iris_flow_validate", {"path": "ro.json"}, "iris_flow_validate"),
             ("profiles", "iris_profiles", {}, "iris_profiles"))
    for slug, name, args, what in calls:
        browser = slug == "doctor"
        mcp("sec-ro-writes-nothing-%s" % slug, "P8-40", [tool(name, args)],
            "%s claims `readOnlyHint` and is called against a private root: the whole root listed afterwards holds nothing the "
            "call made, and no sessions file, servers file, slot directory or artifact root exists" % what,
            "security-readonly", env=ENV_B if browser else ENV_NB, needs=["browser"] if browser else [],
            state={"files": {"$CFG/iris/flows/ro.json": FLOW}} if slug == "flow-validate" else {},
            files=dict({"tree": TREE, "snapshot": SNAP, "forbid": FORBID},
                       **({"must": [{"path": "$CFG/iris/flows/ro.json", "kind": "text", "name": "flow"}]} if slug == "flow-validate" else {})))
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    mcp("sec-ro-writes-nothing-sessions", "P8-40", [tool("iris_sessions", {}), tool("iris_sessions", {"mine": True})],
        "iris_sessions claims `readOnlyHint` and is called twice against a registry that holds a LIVE record (a stranger with its "
        "true identity): the whole root listed afterwards holds nothing new, the registry file is read back and is byte-for-byte "
        "what was seeded as JSON, and the stranger is untouched", "security-readonly", env=ENV_NB, stranger=True,
        state={"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}},
        files={"tree": TREE, "snapshot": SNAP, "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"],
               "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]},
        expect={"messages[*].payload**.pid": {"rule": "bind", "name": "pid"},
                "messages[*].payload**.age": {"rule": "range", "min": 0, "max": 10000000000},
                "messages[*].payload**.opened_at": {"rule": "range", "min": 0},
                "messages[*].payload**.deadline": {"rule": "range", "min": 1000000000},
                "messages[*].payload**.expires_in": {"rule": "range", "min": 0},
                "messages[*].payload**.holder": {"rule": "bind", "name": "holder"}})


_build()
