"""P8-10 review round 1: the cases the review found missing. (The file name sorts first so its ledger rules win over the group-wide
wildcards of `bt_drops.py` and `bt_live.py`: the table's first matching rule decides a test.)

  * the human's live-recording switch, OFF and the schema ON (HIGH-1): `IRIS_LIVE_RECORDING` is the human's own control over filming; every take case
    sets it to `1`, so nothing pinned what a server WITHOUT it does. Exactly the digit one turns it on; unset, empty, `0`, `true`, `yes`,
    a padded or zero-led one and `2` each leave `iris_record_start` and `iris_record_stop` answering `refused:live-recording-off`, before
    any session is looked up, and write nothing (the whole private root is snapshotted and no registry or artifact appears). The switch is
    no tool argument. A refusal beside a seeded live record leaves the registry file exactly as seeded, and refusals in the middle of a real
    drive change no other answer.
  * the exit codes `tests/test_contract_extract.py` drives through `bin/iris` (MED-3): `refused:device`, `refused:no-holder`,
    `refused:no-login` (each exit 2), the bare `media` and `tab` verbs (usage, exit 2), the `--js` abbreviation of `--json` (argparse's
    `allow_abbrev`, which P8-06 recorded as unruled behaviour: the frozen Python's answer is the oracle, and the row that parses
    arguments (P8-20) either keeps it or retires the case), SIGHUP (exit 129) beside SIGTERM's 143.
  * `shoot --after` is no flag (the parser refuses it, exit 2, naming it).
  * the copy an upload hands the page survives each way the original can change (LOW-8): appended, truncated, swapped with the size and
    the mtime kept, rewritten in place with the mtime kept, renamed away.
"""
from gen_boundary_cases import case, cli, drop, dup, extra, mcp, partial
from gen_security_cases import ENV_B, ENV_NB, closed, opened, tool
from bt_lib import act, sess_case
import neutral
from sec_upload import BASE_FILES, BODY, ENV_ROOT, IN, READ_PAGE
import sec_contain

OWNER_LIVE = "P8-46"
SPELLINGS = (("unset", None), ("empty", ""), ("zero", "0"), ("true", "true"), ("yes", "yes"), ("padded-one", " 1"), ("zero-one", "01"),
             ("two", "2"))
START_STOP = [tool("iris_record_start", {"session": "s1"}), tool("iris_record_stop", {"session": "s1"})]
QUIET_ROOT = {"snapshot": ["$TMP"], "forbid": ["$SESSIONS", "$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"]}
TEXT = {"stdout": "text"}


def _switch():
    for slug, value in SPELLINGS:
        env = dict(ENV_NB)
        if value is not None:
            env["IRIS_LIVE_RECORDING"] = value
        mcp("bt-lrs-%s-refuses-start-and-stop" % slug, OWNER_LIVE, START_STOP,
            "the live-recording switch is %s: `iris_record_start` and `iris_record_stop` on a session id no server holds are each "
            "`refused:live-recording-off` (the switch is judged BEFORE the session is looked up), and the whole private root is as seeded "
            "afterwards (no registry, no artifact directory)" % ("unset" if value is None else "set to %r (only the digit 1 turns it on)" % value),
            "live-switch", env=env, files=QUIET_ROOT)
    mcp("bt-lrs-the-switch-is-no-tool-argument", OWNER_LIVE,
        [tool("iris_record_start", {"session": "s1", "enable": True}), tool("iris_record_start", {"session": "s1", "live_recording": "1"}),
         tool("iris_record_stop", {"session": "s1", "flag": "1"})],
        "the switch is no tool argument: a call that names `enable`, `live_recording` or `flag` beside the session leaves the server's live recording "
        "OFF, `refused:live-recording-off` each time (the off check comes before the schema check; the human's lever is the server's environment and "
        "nothing the model sends)", "live-switch", env=ENV_NB, files=QUIET_ROOT)
    mcp("bt-lrs-on-the-schema-is-closed", OWNER_LIVE,
        [tool("iris_record_start", {"session": "s1", "enable": True}), tool("iris_record_stop", {"session": "s1", "flag": "1"})],
        "with the switch ON (`1`), the same arguments are refused as unknown arguments by name: neither tool's schema can carry a switch",
        "live-switch", env=dict(ENV_NB, IRIS_LIVE_RECORDING="1"), files=QUIET_ROOT)
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    mcp("bt-lrs-off-leaves-a-live-record-alone", OWNER_LIVE,
        [tool("iris_record_start", {"session": sec_contain.SID}), tool("iris_record_stop", {"session": sec_contain.SID})],
        "with the switch unset, both tools called on the id of a LIVE record another process holds are `refused:live-recording-off`: the "
        "registry file is read back and is what was seeded (no lease, no deadline touched, no rewrite: the deadline is a literal in the seed), "
        "the whole root is as seeded, and the stranger is untouched", "live-switch", env=ENV_NB, stranger=True,
        state={"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}},
        files={"snapshot": ["$TMP"], "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"],
               "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]})
    page = "<!doctype html><title>Switch</title><button id=b>Go</button><p id=o>idle</p><script>document.getElementById('b').onclick=function(){document.getElementById('o').textContent='clicked'}</script>"
    sess_case("bt-lrs-refusals-in-a-real-drive-change-no-other-answer", OWNER_LIVE, "live-switch", {"index.html": page},
              [tool("iris_observe", {"session": "$sid"}), tool("iris_record_start", {"session": "$sid"}),
               act(role="button", name="Go", verb="click"), tool("iris_record_stop", {"session": "$sid"}),
               tool("iris_check", {"session": "$sid", "check": "text", "expected": "clicked", "deadline": 2}),
               tool("iris_check", {"session": "$sid", "check": "text", "expected": "never", "deadline": 0.3})],
              "with the switch unset, both tools called in the middle of a real drive on a live page are `refused:live-recording-off` and every "
              "other answer is what a drive with no such call gives: the observe lists the button, the click is `acted`, the check that holds "
              "is `assert-ok` and the one that does not is `fail:assert`; and both refusals name the same state each time", env=ENV_B)


def _exits():
    base = "http://localhost:1/"
    cli("bt-x2-session-open-device-is-refused", "P8-34", ["session", "open", "--url", base, "--device", "nokia", "--json"],
        "`session open --device nokia` names a device iris does not know: `refused:device` and its arm, exit 2, before any browser", "exit-2")
    # C-16: an open that asks for a sign-in (`--login`) goes whole to the Python from argv alone (C-6) until P8-39 ports the sign-in, so the two login refusals moved
    # forward by name from P8-34 (tag `exit-2`) to P8-39 (tag `signin`)
    cli("bt-x2-session-open-login-needs-a-holder", "P8-39", ["session", "open", "--repo", "remote-demo", "--login", "--json"],
        "`session open --repo remote-demo --login` (a remote profile FILE that signs in) without `--hold`: `refused:no-holder` and its arm, exit 2", "signin",
        state=neutral.with_remote())
    cli("bt-x2-session-open-login-needs-a-login", "P8-39", ["session", "open", "--repo", "demo", "--login", "--hold", "--json"],
        "`session open --repo demo --login --hold` for a profile file that declares no login: `refused:no-login` and its arm, exit 2", "signin",
        state=neutral.with_local())
    cli("bt-x2-media-alone-is-usage", "P8-34", ["media"], "`media` with no sub-verb is the parser's usage refusal: exit 2 and the usage signature. "
        "It is a verb whose handler prints the usage, so `cli.main` runs `session.reap_expired()` BEFORE it: moved from P8-20 to the row that ports the "
        "reaper (C-16), because the Rust front must not answer what the Python does work for first", "session-reaper", parse=TEXT)
    cli("bt-x2-tab-alone-is-usage", "P8-34", ["tab"], "`tab` with no sub-verb is the parser's usage refusal: exit 2 and the usage signature. "
        "A verb whose handler prints the usage, so the reaper runs first: moved from P8-20 to P8-34 (C-16)", "session-reaper", parse=TEXT)
    cli("bt-x2-shoot-has-no-after-flag", "P8-20", ["shoot", base, "--json", "--after", "x.json"],
        "`shoot` takes no `--after` (a flow is recorded against a known app, which is a profile, so it is a `verify` flag): the parser refuses "
        "it, exit 2, naming the flag", "usage", parse=TEXT)
    cli("bt-x2-an-abbreviation-of-json-runs-the-verb", "P8-27", ["shoot", base, "--js"],
        "`--js` is read as `--json` (argparse `allow_abbrev`, P8-06's unruled behaviour; the Rust front reproduces it, P8-20): the answer is the JSON "
        "refusal `refused:no-browser`, exit 1, exactly as `--json` gives. It runs `shoot`, so it moved forward from P8-20 to the row that ports "
        "the `refused:no-browser` answer (C-16)", "shoot-early", parse={"stdout": "json"},
        expect={"stdout.preflight.reason": {"rule": "free-text"}, "stdout.reason": {"rule": "free-text"}})
    mcp("bt-x2-mcp-sighup-exits-129", "P8-40", [{"method": "ping"}, {"signal": "HUP"}],
        "`iris mcp` stopped by SIGHUP after it answered a ping exits 129 (128 plus the signal): the handler only sets the stop flag, and the "
        "exit status is the answer (SIGTERM's 143 is `bt-ttl-sigterm-while-idle-closes-the-sessions`)", "exit-2", env=ENV_NB)


def _uploads():
    """Five more ways the ORIGINAL can change after the upload call; the P8-09 cases hold two (rewritten longer, removed)."""
    ops = (("appended", {"write": {IN + "/ok.txt": BODY + "APPENDED"}}, "appended to", None),
           ("truncated", {"write": {IN + "/ok.txt": BODY[:3]}}, "truncated to three bytes", None),
           ("swapped-same-size-and-mtime", {"write": {IN + "/ok.txt": "X" * len(BODY)}, "utime": {IN + "/ok.txt": 1700000000}},
            "swapped for other bytes of the SAME size with the SAME modification time put back (the change a copy cached on size and mtime cannot see)",
            1700000000),
           ("rewritten-same-size-mtime-kept", {"write": {IN + "/ok.txt": BODY.upper()}, "utime": {IN + "/ok.txt": 1700000000}},
            "rewritten in place with the same length and the modification time put back", 1700000000),
           ("renamed-away", {"rename": {IN + "/ok.txt": IN + "/ok.txt.moved"}}, "renamed away", None))
    for slug, op, what, mtime in ops:
        state = {"files": dict(BASE_FILES)}
        if mtime:
            state["mtimes"] = {IN + "/ok.txt": mtime}
        mcp("bt-up-copy-survives-original-%s" % slug, "P8-40",
            [opened("$FIXTURE_URL/read.html", allow_uploads=IN), tool("iris_observe", {"session": "$sid", "settle": 0}),
             tool("iris_upload", {"session": "$sid", "ref": "e1", "paths": [IN + "/ok.txt"]}), {"fs": op},
             tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Read"}),
             tool("iris_observe", {"session": "$sid", "settle": 0}), closed()],
            "the file is uploaded, then the ORIGINAL is %s, then the page reads it: the page gets iris's private copy and reads the %d original "
            "bytes (handed the original path it would read the new content or fail)" % (what, len(BODY)), "upload-adversarial", env=ENV_ROOT,
            session_rules=True, needs=["browser"], fixture={"files": {"read.html": READ_PAGE}}, state=state, timeout_s=120)


_switch()
_exits()
_uploads()

# ---- the ledger rows these cases answer (first match wins, so these come before the group wildcards) -----------------------------------
SW = "live_take::TestTheSwitchIsTheHumans::"
case(SW + "serve_reads_it_once_at_start",
     "bt-lrs-unset-refuses-start-and-stop", "bt-lrs-empty-refuses-start-and-stop", "bt-lrs-zero-refuses-start-and-stop",
     "bt-lrs-true-refuses-start-and-stop", "bt-lrs-yes-refuses-start-and-stop", "bt-lrs-padded-one-refuses-start-and-stop",
     "bt-lrs-zero-one-refuses-start-and-stop", "bt-lrs-two-refuses-start-and-stop",
     note="the switch's boundary effect: off for every spelling but the digit one (the on side is every take case, which sets `1`). The test's "
          "`once at start` half (the server environment cannot change under a running server) has no boundary form")
LC = "live_take::TestTheLedgerIsTheControls::"
case(LC + "the_flag_off_ledger_is_the_same_again_and_both_tools_refuse_over_stdio",
     "bt-lrs-unset-refuses-start-and-stop", "bt-lrs-zero-refuses-start-and-stop", "bt-lrs-true-refuses-start-and-stop",
     "bt-lrs-refusals-in-a-real-drive-change-no-other-answer",
     note="the unset, `0` and `true` spellings are the three the test pins; the drive with refusals in the middle is the real-page case (the "
          "test also times it against a control, which `timing` owns: a latency of the box)")
case(LC + "a_refused_call_over_stdio_leaves_the_registry_file_and_the_deadline_alone",
     "bt-lrs-off-leaves-a-live-record-alone", "bt-lrs-unset-refuses-start-and-stop",
     note="the registry file of a LIVE record is read back exactly as seeded (its deadline is a literal in the seed, so a touch is a difference)")
CE = "contract_extract::TestEveryExit2SiteExitsAsRecorded::"
case(CE + "each_site_prints_its_state_and_exits_with_its_code",
     "bt-x2-session-open-device-is-refused", "bt-x2-session-open-login-needs-a-holder", "bt-x2-session-open-login-needs-a-login",
     "bt-x2-media-alone-is-usage", "bt-x2-tab-alone-is-usage", "usage-no-verb", "usage-session-no-subverb",
     note="the sites the earlier cases do not hold are the three states (`refused:device`, `refused:no-holder`, `refused:no-login`) and the bare `media` "
          "and `tab`; the others are held by `refused:window`, `refused:owner`, `refused:no-profile`, `refused:session-id` and `nothing-asked-for` "
          "cases that already existed")
case(CE + "argparse_rejecting_an_argument_exits_2_with_text_on_stderr", "bt-x2-shoot-has-no-after-flag",
     note="the same door with another flag (the test's `--dpr 9`); the argparse-signature normaliser keeps the refusing parser and the flag Exact")
dup(CE + "a_refusal_that_is_not_an_argument_error_still_exits_1", "bt-early-shoot-ftp",
    note="`refused:scheme` is exit 1 (the ftp case); `refused:no-browser` exit 1 is the `--js` case's twin")
case(CE + "an_unambiguous_abbreviation_of_a_long_flag_runs_the_verb", "bt-x2-an-abbreviation-of-json-runs-the-verb")
dup("contract_extract::TestTheCommittedCountsMatchTheSpecTable::a_real_refused_no_browser_verdict_has_the_committed_44_keys",
    "bt-x2-an-abbreviation-of-json-runs-the-verb", note="the recorded answer of `shoot` with no browser is that case's golden: exit 1, `refused:no-browser`, and a key set "
    "compared Exact (44 keys; the committed `keys.json` count is the extractor's own test)")
case("contract_extract::TestIrisMcpExitsWith128PlusTheSignal::sigterm_and_sighup_exit_with_128_plus_the_signal_as_recorded",
     "bt-x2-mcp-sighup-exits-129", "bt-ttl-sigterm-while-idle-closes-the-sessions")
case("after::TestAgainstTheRealBinary::shoot_deliberately_has_no_after_flag", "bt-x2-shoot-has-no-after-flag")
case("uploads_real::TestTheCopyIsWhatThePageReads::the_page_reads_the_original_bytes_after_each_kind_of_change_to_the_source",
     "bt-up-copy-survives-original-appended", "bt-up-copy-survives-original-truncated", "bt-up-copy-survives-original-swapped-same-size-and-mtime",
     "bt-up-copy-survives-original-rewritten-same-size-mtime-kept", "bt-up-copy-survives-original-renamed-away",
     "sec-upload-copy-survives-original-rewritten", "sec-upload-copy-survives-original-removed",
     note="all six changes of the test, and two more: appended, truncated, swapped and rewritten in place with the size and mtime kept, renamed "
          "away (the new cases) and the P8-09 pair (rewritten longer, removed)")

# ---- the boundary tests the corrected rule found, written as drops (review MED-6): no case form exists today ------------------------------
HF = "hold_flush::TestHeldSessionOverARealPipe::"
_HOLD = ("NOT HELD by any case: the case runner reads a CLI answer only after the process exits (`communicate`), and this test asserts what a "
         "HELD `session open --hold --json` does while it is still alive on a pipe %s. The harness has no CLI step that reads stdout mid-run "
         "or closes the reader's end, and the test also closes the session from a second `iris` process and needs a real browser. The shape "
         "matters for the port (a Rust `println!` to a closed pipe panics with exit 101, where Python keeps the close verdict, exit 0): the row "
         "that ports the holder (P8-34) must carry a native test of it, or the harness grows a CLI reader step first")
drop(HF + "session_open_hold_json_delivers_opened_while_the_session_lives", "unobservable",
     _HOLD % "(the `opened` document is delivered before the holder ends: block-buffered stdout would hold it back)")
drop(HF + "a_reader_that_leaves_after_the_sid_does_not_turn_the_close_into_a_traceback", "unobservable",
     _HOLD % "(a reader that closes its end after the session id leaves the holder's exit at 0 with no traceback on stderr)")
SH = "shim::TestShimRunsThroughASymlink::"
_SHIM = ("the bug is the PYTHON shim `bin/iris` resolving its own path through a symlink (`realpath`, not `abspath`) so the package imports; the "
         "harness runs `$IRIS_BIN` as given and a Rust binary is one file with no package to find, so there is no boundary form of it that the "
         "port can fail. NOT HELD by any case")
drop(SH + "shim_is_executable", "python-ism", "reads the executable bit of `bin/iris`, the Python shim; the Rust port's binary is whatever the build installs. " + _SHIM)
drop(SH + "shim_works_through_a_symlink_from_an_unrelated_directory", "python-ism", "runs the shim through a symlink from another directory: " + _SHIM)
drop(SH + "shim_works_through_a_symlink_to_a_symlink", "python-ism", "runs the shim through a chain of two symlinks: " + _SHIM)

extra("bt-lrs-on-the-schema-is-closed", "the other half of the same test, with the switch on: the schema refuses the argument by name (`tests/test_live_take.py` "
      "`test_it_is_read_from_the_server_environment_and_not_from_a_tool_argument` reads `mcp_server.TOOLS` in process)")
extra("bt-lrs-the-switch-is-no-tool-argument", "the boundary form of `tests/test_live_take.py` `test_it_is_read_from_the_server_environment_and_not_from_a_tool_argument` "
      "(off the list: it reads `mcp_server.TOOLS` in process): a schema that carried the switch would accept these arguments")
