"""P8-10 group 27 (batch 6): the session lifecycle on a REAL MCP server (`tests/test_owner_scope.py`, `test_session.py`, `test_session_cap.py`,
`test_ttl_tick.py`, `test_slot_doors.py`, `test_shim.py`).

A session belongs to the server process that opened it (`procs.self_holder`: pid and start time), and over MCP every subagent of one Claude session shares
that one process, so "all means mine" is only visible when the opens and the close are calls of ONE server: an MCP case. A CLI process holds nothing across
calls, so the CLI half of an owner test (a `--all --owner` that lists what it skipped) has no boundary form of its own and is the MCP case; what the CLI
alone can show (a refused tag, the flag with nothing to act on, a named sid, `down --sessions`) is a CLI case with a seeded registry whose holder is DEAD
(the stranger's start time, wrong): every `--all` collects a dead holder's session, whoever tagged it.

What the tests read through `procs.exe_of(pid)` (is the browser alive) is read here from the registry file after the server exits or from the listing.
Two harness steps were added for this (P8-10f, each with a control in `tests/test_conformance_harness.py`): `{signal: TERM|KILL}` as the last step, and
`signal_after` on the last call (SIGTERM while a call is in flight): the server's exit status and what it left in the registry are the answer.
"""
import json

from gen_boundary_cases import case, cli, drop, dup, extra, mcp
from gen_security_cases import ENV_B, ENV_NB, closed, opened, tool
import neutral

PAGE = "<!doctype html><title>t</title><h1>Sess</h1><button>Go</button><p>Real text, so the capture clears the floor.</p>"
URL = "$FIXTURE_URL/index.html"
FX = {"files": {"index.html": PAGE}}
ENV5 = {"IRIS_CHROME": "$REAL_CHROME", "IRIS_SESSION_CAP": "6"}
REG = {"path": "$SESSIONS", "kind": "json", "name": "registry"}
REG_RULES = {"files.registry.json.sessions**.pid": {"rule": "bind", "name": "pid"}, "files.registry.json.sessions**.pgid": {"rule": "bind", "name": "pid"},
             "files.registry.json.sessions**.starttime": {"rule": "range", "min": 1}, "files.registry.json.sessions**.deadline": {"rule": "range", "min": 1000000000},
             "files.registry.json.sessions**.opened_at": {"rule": "range", "min": 1000000000},
             "files.registry.json.sessions**.holder.pid": {"rule": "bind", "name": "holder"},
             "files.registry.json.sessions**.holder.starttime": {"rule": "range", "min": 1}}


def o(name, owner=None, **kw):
    args = dict(kw)
    if owner is not None:
        args["owner"] = owner
    step = opened(URL, **args)
    step["bind"] = {name: "payload.session"}
    return step


def nb(step):
    return {k: v for k, v in step.items() if k != "bind"}


def sessions():
    return tool("iris_sessions", {})


def observe(sid):
    return tool("iris_observe", {"session": sid})


def oc(slug, script, note, env=None, must=None, expect=None, **kw):
    files = {"must": list(must)} if must else {}
    return mcp("bt-os-" + slug, "P8-40", script, note, "owner-scope", env=env or ENV5, session_rules=True, needs=["browser"], fixture=FX, timeout_s=240,
               expect=dict(expect or {}), **({"files": files} if files else {}), **kw)


def _owner_cases():
    oc("open-echoes-the-owner-and-untagged-says-none", [o("a", "agent-a"), o("u"), sessions(), tool("iris_close", {"everyone": True})],
       "`iris_open` with `owner agent-a` echoes `owner` agent-a and an untagged one says null; the listing carries the same owner on each row")
    oc("tagged-all-leaves-another-owners-session", [o("a", "a"), o("b", "b"), tool("iris_close", {"all": True, "owner": "a"}), observe("$b"), sessions(),
                                                                    closed("$b")],
       "`iris_close all owner a` closes only a's session and names b's under `skipped` (`{session, owner b}`) with a reason that says `left 1`; b is still alive "
       "(the NEXT call on it observes the page, never `no-such-session`) and the listing holds only b")
    oc("untagged-all-closes-untagged-and-names-the-tagged", [o("b", "b"), o("u"), tool("iris_close", {"all": True}), observe("$b"), sessions(),
                                                                                  closed("$b")],
       "an untagged `all` closes only the untagged session and names the tagged one under `skipped`; the tagged one still observes and is the only listed")
    oc("two-untagged-siblings-close-each-other", [o("u1"), o("u2"), tool("iris_close", {"all": True}), sessions()],
       "the stated limit: protection is opt-in by tagging, so an untagged `all` closes BOTH untagged sessions (the listing after is empty)")
    oc("everyone-closes-every-owner", [o("a", "a"), o("b", "b"), o("u"), tool("iris_close", {"everyone": True, "owner": "a"}), sessions()],
       "`everyone` ignores the tag: all three sessions are closed, `skipped` is empty and the listing after is empty")
    oc("close-by-sid-closes-a-tagged-session", [o("d", "d"), o("e", "e"), closed("$d"), tool("iris_close", {"session": "$e", "owner": "someone-else"}),
                                                              sessions()],
       "closing by session id ignores the tag, with no owner and with another owner's: both sessions are closed and the listing after is empty")
    hostile = ["a\nb", "a\x00b", "a‮b", "--everyone", "", "x" * 65, 5, ["b"]]
    steps = [o("b", "b")]
    for bad in hostile:
        steps.append(tool("iris_open", {"url": URL, "owner": bad}))
        steps.append(tool("iris_close", {"all": True, "owner": bad}))
    steps += [sessions(), closed("$b")]
    oc("hostile-owner-is-refused-nothing-opened-or-closed", steps,
       "eight hostile `owner` values (a newline, a NUL, a bidi override, a flag, empty, 65 characters, a number, a list) are each `refused:owner` on `iris_open` AND "
       "on `iris_close all`; the session b opened before them is still the only one listed")
    oc("stdin-eof-closes-every-owners-sessions", [o("a", "a"), o("b", "b"), o("u")],
       "the shutdown path: the server's stdin ends with three sessions held (two tagged, one not): it exits 0 and the registry file has NO session left "
       "(close-own closes what THIS process holds, whoever the tag says owns it)", must=[REG], expect=dict(REG_RULES))
    oc("sigterm-closes-every-owners-sessions-too", [o("a", "a"), o("b", "b"), {"signal": "TERM"}],
       "SIGTERM with two tagged sessions held: the server exits 143 (a handled SIGTERM) and the registry file has NO session left", must=[REG], expect=dict(REG_RULES))


def _cli_owner_cases():
    for slug, bad in (("newline", "a\nb"), ("flag", "--everyone"), ("empty", ""), ("too-long", "x" * 65)):
        cli("bt-os-cli-bad-owner-with-all-refused-" + slug, "P8-34", ["session", "close", "--all", "--owner=" + bad, "--json"],
            "`session close --all --owner=<%s>`: `refused:owner`, exit nonzero, before anything is read from the registry" % slug, "owner-scope", env=ENV_NB)
    for slug, bad in (("newline", "a\nb"), ("flag", "--everyone"), ("too-long", "x" * 65)):
        cli("bt-os-cli-bad-owner-beside-a-sid-refused-" + slug, "P8-34", ["session", "close", "s102", "--owner=" + bad, "--json"],
            "`session close s102 --owner=<%s>`: the sid path never reaches `close_scoped`, so the CLI's own check refuses: `refused:owner`, exit 2" % slug,
            "owner-scope", env=ENV_NB)
    cli("bt-os-cli-owner-alone-does-nothing", "P8-34", ["session", "close", "--owner", "a", "--json"],
        "`--owner a` with no `--all` and no sid: `nothing-asked-for`", "owner-scope", env=ENV_NB)


def _session_cases():
    mcp("bt-sess-mcp-session-survives-the-opening-call", "P8-40",
        [o("sid"), sessions(), closed("$sid"), observe("$sid"), tool("iris_open", {}), {"method": "ping"}],
        "the point of `iris_open`: the session is still there on the NEXT call (the listing holds it, `live_here` true), closing it leaves none, observing it after is "
        "`no-such-session`, and a call with no target is a clean `isError` (not a dead server: the ping after it is answered)", "sessions", env=ENV_B,
        session_rules=True, needs=["browser"], fixture=FX, timeout_s=180)
    cli("bt-sess-cli-probe-opens-closes-leaves-no-browser", "P8-34", ["session", "open", "--url", URL, "--json"],
        "the one-shot `session open` is a PROBE: `probed`, exit 0, the registry holds no session after and no browser profile directory is left under TMPDIR",
        "sessions", env=ENV_B, needs=["browser"], fixture=FX, timeout_s=180, files={"tree": ["$TMP/tmp"], "must": [REG]},
        expect={"stdout.pid": {"rule": "bind", "name": "pid"}, "stdout.deadline": {"rule": "range", "min": 1000000000}, "stdout.age": {"rule": "range", "min": 0, "max": 60},
                "stdout.opened_at": {"rule": "range", "min": 1000000000}, "stdout.expires_in": {"rule": "range", "min": 0, "max": 3600},
                "stdout.holder": {"rule": "bind", "name": "holder"}, "stdout.session": {"rule": "bind", "name": "session"},
                "stdout.artifact_dir": {"rule": "bind", "name": "dir"}, "stdout.elapsed": {"rule": "range", "min": 0, "max": 120},
                "stdout.waited": {"rule": "range", "min": 0, "max": 10}})
    cli("bt-sess-down-of-a-repo-never-started-has-a-state", "P8-32", ["down", "never-started", "--json"],
        "`down never-started`: a result with a `state` and a `reason`, like every other down", "sessions", env=ENV_NB)
    cli("bt-sess-down-sessions-carries-a-state", "P8-34", ["down", "--sessions", "--json"],
        "`down --sessions` with nothing held returns a result with a `state` and a `reason`, not a bare count", "sessions", env=ENV_NB)
    cli("bt-sess-close-of-an-unknown-id-single-shape", "P8-34", ["session", "close", "s999999", "--json"],
        "`session close s999999`: the single-close result keys (`state`, `session`, `url`, `reason`)", "sessions", env=ENV_NB)
    cli("bt-sess-close-all-has-the-single-close-keys", "P8-34", ["session", "close", "--all", "--json"],
        "`session close --all` with nothing held carries the same keys as a single close (`state`, `session`, `url`, `reason`)", "sessions", env=ENV_NB)
    cli("bt-sess-snap-of-an-unknown-session", "P8-33", ["snap", "--session", "nosuch", "--out", "$TMP/artifacts/snap.png", "--json"],
        "`snap --session nosuch`: `no-such-session`, exit 1, every snap result key present, no file written", "sessions", env=ENV_NB, files={"tree": ["$TMP/artifacts"]})
    c = mcp("bt-sess-snap-photographs-where-the-session-is", "P8-40",
        [dict(opened(URL, ttl=20), bind={"sid": "payload.session"}), tool("iris_snap", {"session": "$sid", "out": "$TMP/artifacts/snap.png"}), tool("iris_snap", {"session": "$sid"}),
         {"fs": {"write": {"$TMP/artifacts/afile": ""}}}, tool("iris_snap", {"session": "$sid", "out": "$TMP/artifacts/afile/x.png"}), {"pause": 6},
         tool("iris_snap", {"session": "$sid", "out": "$TMP/artifacts/again.png"}), sessions(), closed("$sid")],
        "`iris_snap` writes a PNG at the named path (the answer's `out`, `bytes`) and, with no `out`, into the session's own artifact directory; every snap answer "
        "carries the whole key set; an `out` below a plain file is `refused:out`, never a traceback; and a snap HOLDS the session open: opened with ttl 20, "
        "snapped after 6 s, the listing right after reads `expires_in` between 15 and 20 (an untouched session would read 14 or less)",
        "sessions", env=ENV_B, session_rules=True, needs=["browser"], fixture=FX, timeout_s=180,
        files={"must": [{"path": "$TMP/artifacts/snap.png", "kind": "png", "min_size": 200, "name": "snap"}]},
        expect={"messages[6].payload.sessions[0].expires_in": {"rule": "range", "min": 15, "max": 20}})
    c["expect"] = dict([(k, v) for k, v in c["expect"].items() if k.startswith("messages[6]")] + [(k, v) for k, v in c["expect"].items() if not k.startswith("messages[6]")])
    cli("bt-sess-profiles-repo-remote-demo-row", "P8-22", ["profiles", "--repo", "remote-demo", "--json"],
        "the `remote-demo` listing row (a remote profile FILE that signs in): `canvas` false (no canvas routes), `starts_server` false (a remote host), `settle` 15.0, `login` true, and the credential KEY (`remote-demo-dev`) "
        "never reaches the listing", "profiles", env=ENV_NB, forbid=["remote-demo-dev"], state=neutral.with_remote())
    cli("bt-sess-profiles-repo-demo-serve-row", "P8-22", ["profiles", "--repo", "demo-serve", "--json"],
        "the `demo-serve` row (a profile FILE that declares a start command): `starts_server` true", "profiles", env=ENV_NB, state=neutral.with_serve())


def _cap_slot_cases():
    mcp("bt-cap-a-third-open-is-refused-closing-one-makes-room", "P8-40",
        [o("a", "x", ttl=120), o("b", ttl=120), nb(opened(URL, ttl=120)), closed("$a"), o("d", ttl=120), closed("$b"), closed("$d")],
        "with `IRIS_SESSION_CAP=2`: the third `iris_open` is `refused:session-cap` and names the two open sessions with their owners (`x` and null); closing one makes "
        "room and the same open works", "session-cap", env={"IRIS_CHROME": "$REAL_CHROME", "IRIS_SESSION_CAP": "2"}, session_rules=True, needs=["browser"], fixture=FX, timeout_s=240)
    cli("bt-cap-a-probing-open-at-the-cap-is-not-refused", "P8-34", ["session", "open", "--url", URL, "--json"],
        "a probing `session open` (no `--keep-open`) is not counted against the cap: with `IRIS_SESSION_CAP=1` it is `probed`, exit 0. The held half (one session already "
        "held by this process) has no CLI form: a CLI process holds nothing across calls", "session-cap",
        env={"IRIS_CHROME": "$REAL_CHROME", "IRIS_SESSION_CAP": "1"}, needs=["browser"], fixture=FX, timeout_s=180,
        expect={"stdout.pid": {"rule": "bind", "name": "pid"}, "stdout.deadline": {"rule": "range", "min": 1000000000}, "stdout.age": {"rule": "range", "min": 0, "max": 60},
                "stdout.opened_at": {"rule": "range", "min": 1000000000}, "stdout.expires_in": {"rule": "range", "min": 0, "max": 3600},
                "stdout.holder": {"rule": "bind", "name": "holder"}, "stdout.session": {"rule": "bind", "name": "session"},
                "stdout.artifact_dir": {"rule": "bind", "name": "dir"}, "stdout.elapsed": {"rule": "range", "min": 0, "max": 120},
                "stdout.waited": {"rule": "range", "min": 0, "max": 10}})
    mcp("bt-slot-held-sessions-are-not-charged-a-slot", "P8-40",
        [o("a", ttl=120), o("b", ttl=120), nb(opened(URL, ttl=120)), tool("iris_observe", {"url": URL}), closed("$a"), closed("$b")],
        "with `IRIS_SESSION_CAP=2` and ONE browser slot (`IRIS_BROWSER_SLOTS=1`, wait 1 s): two held sessions open, the third open is `refused:session-cap`, and a one-shot "
        "`iris_observe` of the page still runs (`observed`): a held session is never charged a slot. The two-server half of the test has no case (one server per case)",
        "session-cap", env={"IRIS_CHROME": "$REAL_CHROME", "IRIS_SESSION_CAP": "2", "IRIS_BROWSER_SLOTS": "1", "IRIS_BROWSER_SLOT_WAIT": "1"}, session_rules=True,
        needs=["browser"], fixture=FX, timeout_s=240)


def _ttl_cases():
    mcp("bt-ttl-idle-short-session-reaped-by-the-tick", "P8-40",
        [dict(opened(URL, ttl=1), bind={"short": "payload.session"}), dict(opened(URL), bind={"def": "payload.session"}), {"pause": 9}, sessions(),
         closed("$def")],
        "the row's reason to exist: a `ttl 1` session is reaped by the server's tick (every 5 s) with NO call in between: after a 9 s pause the listing holds only the "
        "session opened with no `ttl` (the MCP default, 180 s); the listing is the first call after the open. The reaper is the tick, not the next call", "ttl-tick", env=ENV_B,
        session_rules=True, needs=["browser"], fixture=FX, timeout_s=180)
    mcp("bt-ttl-sigterm-while-idle-closes-the-sessions", "P8-40", [o("a", ttl=120), {"signal": "TERM"}],
        "SIGTERM to an idle server holding one session: it exits 143 (128 plus the signal) and the registry file holds no session", "ttl-tick", env=ENV_B,
        session_rules=True, needs=["browser"], fixture=FX, timeout_s=120, files={"must": [REG]}, expect=dict(REG_RULES))
    mcp("bt-ttl-sigterm-during-a-call-answers-then-closes", "P8-40",
        [o("a", ttl=120), dict(tool("iris_pause", {"session": "$a", "seconds": 2}), signal_after={"signal": "TERM", "seconds": 0.5})],
        "SIGTERM while a 2 s `iris_pause` is in flight: the handler only sets a flag, so the call is ANSWERED (`paused`), then the server closes its sessions and exits "
        "143; the registry holds no session", "ttl-tick", env=ENV_B, session_rules=True, needs=["browser"], fixture=FX, timeout_s=120, files={"must": [REG]},
        expect=dict(REG_RULES))
    mcp("bt-ttl-sigkill-cannot-clean-up", "P8-40", [o("a", ttl=120), {"signal": "KILL"}],
        "SIGKILL to a server holding one session: nothing runs, so the exit is -9 and the registry STILL holds the record (with its holder recorded); the backstop, a dead "
        "holder's session collected by any later `--all`, is the CLI cases' seeded dead holders", "ttl-tick", env=ENV_B, session_rules=True, needs=["browser"],
        fixture=FX, timeout_s=120, files={"must": [{"path": "$SESSIONS", "kind": "bytes", "min_size": 300, "name": "registry"}]})


_owner_cases()
_cli_owner_cases()
_session_cases()
_cap_slot_cases()
_ttl_cases()

O = "owner_scope::"
E = O + "TestEveryClosePathAndWhatOwnerMeansThere::"
C = O + "TestClosedRowsAndTheAggregateSayWhoseTheyWere::"
T = O + "TestTwoOwnersOneRealServer::"
drop(E + "down_sessions_is_everyones_and_takes_tagged_sessions", "unobservable",
     "`down --sessions` is a CLI call and the tagged sessions it must take are held by ANOTHER process (a live server): one case has one face. A record a case seeds is either a stranger (which the harness refuses to see killed: `process-killed`) or one with a wrong identity, which iris drops as `not-recorded` (measured: `closed 0 session(s)`). The MCP cases hold every tag and `bt-os-everyone-closes-every-owner` is the same everyone-takes-all answer")
dup(C + "the_cli_all_carries_skipped_and_names_the_owners_in_the_reason", "bt-os-tagged-all-leaves-another-owners-session",
    note="the CLI and the MCP tool share `session.close_scoped`; only one server can hold tagged sessions across calls, so the same `skipped`, `owner`, `scope` and reason "
         "are the MCP case's (a CLI process holds none)")
dup(C + "the_cli_untagged_all_says_it_left_the_tagged_ones", "bt-os-untagged-all-closes-untagged-and-names-the-tagged",
    note="the same `close_scoped` answer through the one server that can hold the tagged sessions")
dup(C + "every_row_has_the_owner_key_even_when_nothing_is_tagged", "bt-os-everyone-closes-every-owner",
    note="`everyone` over MCP: each closed row carries `owner` (null when untagged) and `skipped` is empty")
dup(C + "owner_with_a_named_sid_is_validated_but_does_not_scope_it", "bt-os-close-by-sid-closes-a-tagged-session",
    note="`iris_close` by session id with another owner (`someone-else`) closes the tagged session: the same shared `session.close_session` the CLI calls; a CLI process holds no session to name")
case(C + "a_bad_owner_on_close_refuses_and_closes_nothing", "bt-os-cli-bad-owner-with-all-refused-newline",
     "bt-os-cli-bad-owner-with-all-refused-flag", "bt-os-cli-bad-owner-with-all-refused-empty",
     "bt-os-cli-bad-owner-with-all-refused-too-long",
     note="the test's second half (every live browser is still alive) needs a held session, which a CLI cannot hold: the refusal is before any registry access")
case(C + "a_bad_owner_beside_a_named_sid_is_refused_too_and_the_sid_stays_open", "bt-os-cli-bad-owner-beside-a-sid-refused-newline",
     "bt-os-cli-bad-owner-beside-a-sid-refused-flag", "bt-os-cli-bad-owner-beside-a-sid-refused-too-long")
case(C + "owner_does_nothing_without_all_or_a_sid", "bt-os-cli-owner-alone-does-nothing")
case(T + "the_open_result_echoes_the_owner_and_an_untagged_one_says_none", "bt-os-open-echoes-the-owner-and-untagged-says-none")
case(T + "a_tagged_all_leaves_another_owners_session_alive_and_names_it", "bt-os-tagged-all-leaves-another-owners-session")
case(T + "an_untagged_all_closes_only_untagged_sessions_and_names_the_tagged_one", "bt-os-untagged-all-closes-untagged-and-names-the-tagged")
case(T + "two_untagged_siblings_still_close_each_other_which_is_the_stated_limit", "bt-os-two-untagged-siblings-close-each-other")
case(T + "everyone_still_closes_every_owner", "bt-os-everyone-closes-every-owner")
case(T + "close_by_sid_still_closes_a_tagged_session_whoever_asks", "bt-os-close-by-sid-closes-a-tagged-session")
case(T + "a_hostile_owner_is_refused_over_stdio_and_nothing_is_opened_or_closed", "bt-os-hostile-owner-is-refused-nothing-opened-or-closed")
case(T + "stdin_eof_closes_every_owners_sessions_the_server_goes_away", "bt-os-stdin-eof-closes-every-owners-sessions")
case(T + "sigterm_closes_every_owners_sessions_too", "bt-os-sigterm-closes-every-owners-sessions-too")

S = "session::"
case(S + "TestRealBrowserSessions::an_mcp_session_survives_the_call_that_opened_it", "bt-sess-mcp-session-survives-the-opening-call")
case(S + "TestRealBrowserSessions::the_cli_probe_opens_and_closes_and_leaves_no_browser", "bt-sess-cli-probe-opens-closes-leaves-no-browser")
case(S + "TestResultShapesDoNotDriftPerPath::down_sessions_carries_a_state_like_every_other_down", "bt-sess-down-of-a-repo-never-started-has-a-state",
     "bt-sess-down-sessions-carries-a-state")
case(S + "TestResultShapesDoNotDriftPerPath::session_close_all_carries_the_same_keys_as_a_single_close", "bt-sess-close-of-an-unknown-id-single-shape",
     "bt-sess-close-all-has-the-single-close-keys")
SN = S + "TestSnapPhotographsWhereTheSessionAlreadyIs::"
for n in ("it_writes_a_png_without_moving_the_page", "with_no_out_it_writes_into_the_sessions_artifact_directory", "every_path_carries_the_whole_result_shape",
          "an_unwritable_out_is_a_refusal_not_a_traceback", "a_snap_holds_the_session_open"):
    case(SN + n, "bt-sess-snap-photographs-where-the-session-is", note="one MCP run; the test read the file and the session's page url through `session.live`")
case(SN + "an_unknown_session_is_told_apart_from_one_it_cannot_drive", "bt-sess-snap-of-an-unknown-session")
ML = S + "TestMachineReadableListings::"
dup(ML + "profiles_round_trips_through_json", "profiles-list", note="the whole `profiles --json` listing is that case's stdout, compared as JSON")
dup(ML + "every_profile_row_carries_every_key", "profiles-list", note="exact key sets on every row")
case(ML + "the_row_says_what_the_row_asked_for", "bt-pl-repo-demo", "bt-sess-profiles-repo-remote-demo-row", "bt-sess-profiles-repo-demo-serve-row")
dup(ML + "landing_and_urls_are_built_by_url_for_not_by_the_consumer", "bt-pl-repo-demo", note="the demo row's `landing` and `urls` are exact strings in that golden")
case(ML + "the_login_flag_is_a_BOOLEAN_not_the_credential_key", "bt-sess-profiles-repo-remote-demo-row")
dup(ML + "an_unknown_repo_is_a_named_state_not_an_empty_list", "profiles-unknown-repo")

case("session_cap::TestOverRealStdio::a_third_iris_open_is_refused_and_closing_one_makes_room", "bt-cap-a-third-open-is-refused-closing-one-makes-room")
case("session_cap::TestOnTheRealBinary::a_probing_open_at_the_cap_is_not_refused", "bt-cap-a-probing-open-at-the-cap-is-not-refused")
case("slot_doors::TestTwoServersAtTheirCapCannotStarveAOneShot::four_held_sessions_at_k_two_leave_the_one_shots_unrefused", "bt-slot-held-sessions-are-not-charged-a-slot",
     note="one server (two held sessions at K 1) instead of two servers (four at K 2); the slot status read is the one-shot's success")
drop("slot_doors::TestOneShotsContendForSlotsOverRealStdio::a_held_slot_refuses_iris_observe_over_stdio_and_a_free_one_serves_it", "unobservable",
     "the slot is held by the TEST process (`slots.acquire`, a file lock the test keeps) while the server is asked: a case cannot start a process that holds a slot lock "
     "(the stranger of P8-09 holds none), and iris has no verb that holds one across calls")
TT = "ttl_tick::"
dup(TT + "TestServeOverARealDescriptor::a_stop_wakes_a_loop_blocked_on_an_idle_pipe", "bt-ttl-sigterm-while-idle-closes-the-sessions",
    note="the in-process `stop` is the SIGTERM handler's flag: an idle server is woken, closes its sessions and exits promptly")
drop(TT + "TestBothLoopsAnswerTheSameBytesTheSameWay::an_unterminated_cancel_with_an_id_at_eof_is_answered", "unobservable",
     "needs a last line with NO newline before the input ends (the `raw` step always ends its line), the same reason an earlier batch dropped the unterminated-last-line test")
dup(TT + "TestWhatTheServerDoesWithItsOwnSessions::the_session_is_held_before_anything_is_sent", "bt-os-open-echoes-the-owner-and-untagged-says-none",
    note="the control of the tests below: a listing after the open holds the session (the first listing of that case)")
dup(TT + "TestWhatTheServerDoesWithItsOwnSessions::stdin_eof_closes_the_sessions_it_holds_and_the_process_is_gone", "bt-os-stdin-eof-closes-every-owners-sessions",
    note="exit 0 and an empty registry")
case(TT + "TestWhatTheServerDoesWithItsOwnSessions::sigterm_while_idle_closes_the_sessions_and_the_process_is_gone", "bt-ttl-sigterm-while-idle-closes-the-sessions")
case(TT + "TestWhatTheServerDoesWithItsOwnSessions::sigterm_during_a_call_lets_the_call_answer_then_closes_the_sessions", "bt-ttl-sigterm-during-a-call-answers-then-closes",
     note="the in-flight call is a real `iris_pause` of 2 s (the test patched `iris_doctor` to sleep)")
case(TT + "TestWhatTheServerDoesWithItsOwnSessions::sigkill_mid_call_cannot_clean_up_and_the_dead_holder_is_the_backstop", "bt-ttl-sigkill-cannot-clean-up",
     note="killed while idle (the test killed it mid-call): the record is left behind either way; the backstop half is the seeded dead-holder CLI cases")
case(TT + "TestARealSessionExpiresWithNoCallsAtAll::an_idle_ttl_1_session_is_reaped_by_the_tick_and_the_default_one_is_not", "bt-ttl-idle-short-session-reaped-by-the-tick")

dup("shim::TestShimRunsThroughASymlink::shim_works_when_invoked_directly", "bt-ro-cli-doctor-real", note="the harness runs `bin/iris` itself: a `doctor --json` carrying `chrome_shell`")
dup("shim::TestShimRunsThroughASymlink::shim_serves_mcp_through_a_symlink", "bt-os-open-echoes-the-owner-and-untagged-says-none",
    note="every MCP case begins with `initialize` through the shim and reads `protocolVersion`; the symlink itself is an install detail no case can vary")
