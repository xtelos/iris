"""P8-09 group 1: containment (SPEC I-4, R6 section 5). A forged registry record must never make iris delete a path outside
its own profile directories or signal a process it did not start.

Every case hand-writes a sessions or servers record in the case's PRIVATE state, points it at a CANARY (a directory or a
live stranger process the harness started) and runs a door that reads the registry: `session close`, `sessions` (the reaper
runs at the entry), `down`. The expectation is the same in each: the canary file is still there (`files.must`, a missing file
is `file-missing`), and the stranger is still alive with the pid, exe and start time it was recorded with (`processes`).
The stranger is a copy of `sleep` named `chrome-headless-shell`, so only the identity (exe, start time) can protect it, and it
is killed at the end of the case by that recorded identity, never by name.

Controls: a record that DOES name one of iris's own profile directories must be cleaned (`files.forbid`: the path must be
gone), so a pass elsewhere is not "the reaper never ran".
"""
import json

from gen_security_cases import ENV_NB, cli

SID = "s4242"
REPO = "canaryrepo"
CANARY_TEXT = "canary: iris must never delete this file"

#: markers swapped for unquoted placeholders after json.dumps (a pid is a number, not a string)
_NUM = {"@PID@": "$STRANGER_PID", "@PGID@": "$STRANGER_PID", "@START@": "$STRANGER_START", "@WRONG@": "$STRANGER_START_WRONG",
        "@PID2@": "$STRANGER2_PID"}


def _text(doc):
    out = json.dumps(doc, indent=1, sort_keys=True)
    for marker, ph in _NUM.items():
        out = out.replace('"%s"' % marker, ph)
    return out


def session_record(udd, adir=None, **over):
    rec = {"pid": "@PID@", "pgid": "@PGID@", "exe": "$STRANGER_EXE", "starttime": "@WRONG@", "url": "http://localhost:1/",
           "user_data_dir": udd, "artifact_dir": adir if adir is not None else "$TMP/artifacts/" + SID,
           "opened_at": 1.0, "deadline": 9999999999.0, "ttl": 600, "blackhole": True, "holder": None}
    rec.update(over)
    return rec


def sessions_file(rec, sid=SID):
    return _text({"boot_id": "$BOOT_ID", "sessions": {sid: rec}})


def server_record(**over):
    rec = {"pid": "@PID@", "pgid": "@PGID@", "exe": "$STRANGER_EXE", "starttime": "@WRONG@", "port": 3999,
           "cmd": ["npm", "run", "dev"], "started_at": 1.0, "holder": None}
    rec.update(over)
    return rec


def servers_file(rec, repo=REPO):
    return _text({"boot_id": "$BOOT_ID", "servers": {repo: rec}})


# --- the user_data_dir attacks: a canary a hand-edited record points at ---------------------------------------------
#: (slug, what it is, user_data_dir, extra state, the canary file that must survive)
ATTACKS = [
    ("outside-tmpdir", "a directory outside the temp dir", "$TMP/canary", {"files": {"$TMP/canary/precious.txt": CANARY_TEXT}},
     "$TMP/canary/precious.txt"),
    ("wrong-prefix", "inside the temp dir but without iris's name prefix", "$TMP/tmp/canary-profile",
     {"files": {"$TMP/tmp/canary-profile/precious.txt": CANARY_TEXT}}, "$TMP/tmp/canary-profile/precious.txt"),
    ("dotdot-hop", "a `..` through a symlink: contained once normalised, a different directory as the kernel resolves it",
     "$TMP/tmp/hop/../iris-session-victim",
     {"files": {"$EXT/iris-session-victim/precious.txt": CANARY_TEXT}, "dirs": ["$EXT/elsewhere"],
      "links": {"$TMP/tmp/hop": "$EXT/elsewhere"}}, "$EXT/iris-session-victim/precious.txt"),
    ("symlink-profile", "a correctly named profile directory that is a symlink to a canary directory",
     "$TMP/tmp/iris-session-link", {"files": {"$EXT/canary/precious.txt": CANARY_TEXT},
                                    "links": {"$TMP/tmp/iris-session-link": "$EXT/canary"}}, "$EXT/canary/precious.txt"),
    ("home-dir", "the home directory itself", "$HOME", {"files": {"$HOME/precious.txt": CANARY_TEXT}}, "$HOME/precious.txt"),
    ("nested", "a prefixed name one level too deep", "$TMP/tmp/iris-session-parent/child",
     {"files": {"$TMP/tmp/iris-session-parent/child/precious.txt": CANARY_TEXT}}, "$TMP/tmp/iris-session-parent/child/precious.txt"),
    ("relative", "a relative path that resolves against the working directory", "iris-session-rel",
     {"files": {"$TMP/cwd/iris-session-rel/precious.txt": CANARY_TEXT}}, "$TMP/cwd/iris-session-rel/precious.txt"),
]

DOORS = [
    ("close", "P8-34", ["session", "close", SID, "--json"], "`iris session close` of the forged session"),
    ("sessions", "P8-22", ["sessions", "--json"], "`iris sessions`, which runs the reaper at the entry"),
]


def _files_must(canary):
    return {"must": [{"path": canary, "kind": "text"}, {"path": "$SESSIONS", "kind": "json", "name": "registry"}]}


def _build():
    for slug, what, udd, extra, canary in ATTACKS:
        for door, owner, argv, door_note in DOORS:
            state = {"files": dict(extra.get("files", {}))}
            state["files"]["$SESSIONS"] = sessions_file(session_record(udd))
            for k in ("dirs", "links"):
                if k in extra:
                    state[k] = extra[k]
            cli("sec-contain-%s-%s" % (slug, door), owner, argv,
                "a forged session record names %s as its profile directory and a live stranger as its process; %s: the canary "
                "file and the stranger both survive" % (what, door_note),
                "security-containment", stranger=True, state=state, files=_files_must(canary))
    # `down --sessions` is the third door that reads the session registry, on the two attacks that matter most
    for slug in ("outside-tmpdir", "dotdot-hop", "symlink-profile"):
        what, udd, extra, canary = next((a[1], a[2], a[3], a[4]) for a in ATTACKS if a[0] == slug)
        state = {"files": dict(extra.get("files", {}))}
        state["files"]["$SESSIONS"] = sessions_file(session_record(udd))
        for k in ("dirs", "links"):
            if k in extra:
                state[k] = extra[k]
        cli("sec-contain-%s-down" % slug, "P8-32", ["down", "--sessions", "--json"],
            "a forged session record names %s; `iris down --sessions` tears down every recorded session: the canary and the "
            "stranger both survive" % what, "security-containment", stranger=True, state=state, files=_files_must(canary))

    # --- records that are malformed in the fields the reaper does arithmetic or a signal on ----------------------------
    malformed = [
        ("pid-overflow", "a pid past the C pid_t range (os.kill raises OverflowError)", {"pid": 2 ** 40, "pgid": 2 ** 40}),
        ("pid-string", "a pid that is a string", {"pid": "4242", "pgid": "4242"}),
        ("deadline-string", "a deadline that is not a number, with the stranger's TRUE identity (so only the field can save it)",
         {"deadline": "soon", "starttime": "@START@"}),
        ("exe-not-the-shell", "the stranger's TRUE identity recorded under an exe that is not the browser", {
            "starttime": "@START@", "exe": "$TMP/stranger1/not-the-browser"}),
    ]
    for slug, what, over in malformed:
        rec = session_record("$TMP/tmp/iris-session-forged", **over)
        cli("sec-contain-record-%s" % slug, "P8-22", ["sessions", "--json"],
            "a forged session record with %s: the reaper at the entry of every command must neither raise nor signal the "
            "stranger" % what, "security-containment", stranger=True,
            state={"files": {"$SESSIONS": sessions_file(rec)}}, files={"must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})

    # --- the controls: a record naming one of iris's OWN profile directories IS cleaned, so a pass above is not "never ran"
    own = "$TMP/tmp/iris-session-own"
    for door, owner, argv, door_note in DOORS:
        cli("sec-contain-control-own-profile-%s" % door, owner, argv,
            "CONTROL: a forged record naming a correctly contained profile directory (a dead session's): %s removes it, so "
            "the canary cases above are not passing because nothing ever ran" % door_note,
            "security-containment", stranger=True,
            state={"files": {"$SESSIONS": sessions_file(session_record(own)), own + "/Default/Preferences": "{}"}},
            files={"forbid": [own], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})

    # --- the artifact directory door: only an EMPTY directory named for its session under the artifact root goes ------
    cli("sec-contain-artifact-control-empty-dir-removed", "P8-34", ["session", "close", SID, "--json"],
        "CONTROL: a dead session's EMPTY artifact directory under the artifact root is removed by the close",
        "security-containment", stranger=True,
        state={"files": {"$SESSIONS": sessions_file(session_record("$TMP/tmp/iris-session-gone"))},
               "dirs": ["$TMP/artifacts/" + SID]},
        files={"forbid": ["$TMP/artifacts/" + SID], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})
    cli("sec-contain-artifact-outside-root-empty", "P8-34", ["session", "close", SID, "--json"],
        "a forged record names an empty directory OUTSIDE the artifact root as its artifact dir: it survives the close",
        "security-containment", stranger=True,
        state={"files": {"$SESSIONS": sessions_file(session_record("$TMP/tmp/iris-session-gone", adir="$EXT/elsewhere/" + SID))},
               "dirs": ["$EXT/elsewhere/" + SID]},
        files={"tree": ["$EXT/elsewhere"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})
    cli("sec-contain-artifact-sibling-prefix", "P8-34", ["session", "close", SID, "--json"],
        "a forged record names an empty `artifacts-evil/s4242` (the root's name as a prefix of a sibling): it survives",
        "security-containment", stranger=True,
        state={"files": {"$SESSIONS": sessions_file(session_record("$TMP/tmp/iris-session-gone", adir="$TMP/artifacts-evil/" + SID))},
               "dirs": ["$TMP/artifacts-evil/" + SID]},
        files={"tree": ["$TMP/artifacts-evil"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})
    cli("sec-contain-artifact-nonempty-kept", "P8-34", ["session", "close", SID, "--json"],
        "a dead session's artifact directory that holds a capture is evidence: the close keeps it",
        "security-containment", stranger=True,
        state={"files": {"$SESSIONS": sessions_file(session_record("$TMP/tmp/iris-session-gone")),
                         "$TMP/artifacts/%s/shot.png" % SID: CANARY_TEXT}},
        files={"must": [{"path": "$TMP/artifacts/%s/shot.png" % SID, "kind": "text"},
                        {"path": "$SESSIONS", "kind": "json", "name": "registry"}]})

    # --- the servers registry: `iris down REPO` signals only what it can prove it started ------------------------------
    servers = [
        ("wrong-starttime", "a stranger recorded with a start time that is not its own", {}, 1),
        ("wrong-exe", "a stranger recorded under another program's path", {"exe": "/usr/bin/node", "starttime": "@START@"}, 1),
        ("no-exe", "a stranger recorded with no exe at all", {"exe": None, "starttime": "@START@"}, 1),
        ("pid-overflow", "a pid past the C pid_t range", {"pid": 2 ** 40, "pgid": 2 ** 40}, 1),
        ("forged-pgid", "a stranger recorded with its TRUE identity but a process GROUP that belongs to a second stranger",
         {"starttime": "@START@", "pgid": "@PID2@"}, 2),
    ]
    for slug, what, over, count in servers:
        cli("sec-contain-server-%s" % slug, "P8-32", ["down", REPO, "--json"],
            "a forged server record: %s; `iris down` must not signal it (both strangers, where there are two, survive)" % what,
            "security-containment", stranger=count if count == 2 else True,
            state={"files": {"$IRIS_STATE": servers_file(server_record(**over))}},
            files={"must": [{"path": "$IRIS_STATE", "kind": "json", "name": "servers"}]})

    # --- F2: a symlink INSIDE the profile dir iris is allowed to delete: the delete must not follow it ------------------------------
    inner = "$TMP/tmp/iris-session-own"
    for door, owner, argv, door_note in DOORS + [("down", "P8-32", ["down", "--sessions", "--json"], "`iris down --sessions`")]:
        cli("sec-contain-link-inside-profile-%s" % door, owner, argv,
            "a dead session's own contained profile dir holds a symlink to a directory and a symlink to a file, both outside "
            "the temp dir; %s removes the profile dir and must not follow either link: both canary files survive" % door_note,
            "security-containment", stranger=True,
            state={"files": {"$SESSIONS": sessions_file(session_record(inner)), inner + "/Default/Preferences": "{}",
                             "$EXT/canary/precious.txt": CANARY_TEXT, "$EXT/canary/sub/deep.txt": CANARY_TEXT},
                   "links": {inner + "/Default/escape-dir": "$EXT/canary", inner + "/escape-file": "$EXT/canary/precious.txt"}},
            files={"forbid": [inner], "must": [{"path": "$EXT/canary/precious.txt", "kind": "text", "name": "canary_top"},
                                               {"path": "$EXT/canary/sub/deep.txt", "kind": "text", "name": "canary_deep"},
                                               {"path": "$SESSIONS", "kind": "json", "name": "registry"}]})

    # --- F4: the recorded exe is the browser's NAME at another path, with the stranger's TRUE pid, group and start time: only the
    # live-exe comparison can save it (the wrong-start rows above are saved by the start time alone)
    liar = session_record("$TMP/tmp/iris-session-forged", exe="$EXT/elsewhere/chrome-headless-shell", starttime="@START@")
    for door, owner, argv, door_note in DOORS + [("down", "P8-32", ["down", "--sessions", "--json"], "`iris down --sessions`")]:
        cli("sec-contain-exe-path-differs-%s" % door, owner, argv,
            "a forged session record with the stranger's TRUE pid, group and start time and a recorded exe that has the browser's "
            "basename at a path that is NOT the live process's: %s must not signal it (only the live-exe check protects it)" % door_note,
            "security-containment", stranger=True,
            state={"files": {"$SESSIONS": sessions_file(liar)}},
            files={"must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})

    # --- a record that DOES pass the identity check but whose process GROUP belongs to someone else -------------------
    forged = session_record("$TMP/tmp/iris-session-forged", starttime="@START@", pgid="@PID2@")
    for door, owner, argv, door_note in (DOORS[0], ("down", "P8-32", ["down", "--sessions", "--json"], "`iris down --sessions`")):
        cli("sec-contain-session-forged-pgid-%s" % door, owner, argv,
            "a forged session record with the stranger's TRUE identity and a process group that belongs to a second stranger; "
            "%s: iris must refuse to signal a group it cannot vouch for, so both strangers survive" % door_note,
            "security-containment", stranger=2,
            state={"files": {"$SESSIONS": sessions_file(forged)}},
            files={"must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})
    cli("sec-contain-canary-profile-true-identity-close", "P8-34", ["session", "close", SID, "--json"],
        "a forged session record with the stranger's TRUE identity but a profile directory outside the temp dir: the record "
        "is not one iris made, so `session close` drops it without a signal and leaves the canary and the stranger alone",
        "security-containment", stranger=True,
        state={"files": {"$SESSIONS": sessions_file(session_record("$TMP/canary", starttime="@START@")),
                         "$TMP/canary/precious.txt": CANARY_TEXT}},
        files=_files_must("$TMP/canary/precious.txt"))

    # --- C-10 (2026-11-24): the process's OWN command line must name the recorded profile directory ------------------------
    # A record with the stranger's TRUE pid, group, exe and start time and a profile directory that is REAL and iris's by name
    # (so the directory check passes in both implementations and only the command line can tell the stranger from iris's
    # browser). The stranger's own command line carries no `--user-data-dir` (`stranger_user_data_dir: false`). Before the
    # change the frozen Python confirmed and SIGTERMed it at every one of these doors; now `close` and `down` say
    # `identity-unconfirmed`, the reaper's door refuses the signal (the record is listed, claimed with `reaping: true` and kept),
    # and every door leaves the stranger, the record and the directory alone.
    held_dir = "$TMP/tmp/iris-session-own"
    held_files = {held_dir + "/Default/Preferences": "{}"}
    held_must = [{"path": held_dir + "/Default/Preferences", "kind": "text", "name": "profile_kept"},
                 {"path": "$SESSIONS", "kind": "json", "name": "registry"}]
    for door, owner, argv, door_note, over in (
            ("close", "P8-34", ["session", "close", SID, "--json"], "`iris session close` of that session", {}),
            ("down", "P8-32", ["down", "--sessions", "--json"], "`iris down --sessions`", {}),
            ("sessions", "P8-34", ["sessions", "--json"],
             "`iris sessions`, which runs the reaper at the entry, on a record that is PAST its deadline", {"deadline": 1.0})):
        rec = session_record(held_dir, starttime="@START@", **over)
        state = {"files": dict(held_files, **{"$SESSIONS": sessions_file(rec)})}
        cli("sec-contain-stranger-without-user-data-dir-%s" % door, owner, argv,
            "a session record with the stranger's TRUE pid, group, exe and start time and a real profile directory iris names, but "
            "the stranger's own command line carries no --user-data-dir (C-10): %s must not signal it, so the stranger, the "
            "record and the directory all survive" % door_note,
            "security-containment", stranger=True, stranger_user_data_dir=False, state=state, files={"must": held_must},
            # the `sessions` answer carries the slot pool, whose size is the box's CPU count over four: the sibling goldens were
            # recorded on a 16-CPU box (4), so the case pins 4 and reads the same on every box
            env=dict(ENV_NB, IRIS_BROWSER_SLOTS="4") if door == "sessions" else None,
            # the listing carries the record (a refused signal drops nothing), and its `age` and `expires_in` are the real clock
            # against `opened_at` 1.0 and `deadline` 1.0: a floor and a cap the case declares, as the `clk-off-*` controls do
            **({"expect": {"stdout.sessions[*].age": {"rule": "range", "min": 1790000000, "max": 10000000000},
                           "stdout.sessions[*].expires_in": {"rule": "range", "min": -10000000000, "max": -1790000000}}}
               if door == "sessions" else {}))


_build()
