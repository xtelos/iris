"""P8-10 group 7: the early exits that need no browser: an unknown repo, a session nobody holds, a flag a verb does not take, the
artifact root, the window nobody can parse, the observe refusals.

Each test here is a `cli.main(argv)` or `mcp_server._call` in-process whose answer is decided BEFORE any browser would launch, so a
case needs no browser and `IRIS_CHROME=/nonexistent` changes nothing (a browser the verb never reaches). Owners are the rows that
flip the verb: `shoot-early` (P8-27), `verify` and `serve` and `down` (P8-32), `observe` (P8-35), `act` (P8-36), `check`
(P8-37), `sweep` (P8-42), and P8-20 for argparse's own refusals (exit 2). A usage error is exit 2 with the usage block turned
into a signature by the `argparse-signature` normaliser, so the refusing parser, the flags and the verb list stay Exact.
"""
from gen_boundary_cases import case, cli, drop, dup, extra, mcp
from gen_security_cases import tool
import neutral

ENV = {"IRIS_CHROME": "/nonexistent"}
REAL = {"IRIS_CHROME": "$REAL_CHROME"}
TEXT = {"stdout": "text"}


def run(cid, owner, argv, note, tag, **kw):
    return cli(cid, owner, argv, note, tag, env=kw.pop("env", ENV), **kw)


def _build():
    run("bt-early-serve-unknown-repo", "P8-32", ["serve", "no-such-repo", "--json"], "serve of an unknown repo is a named state, not a crash", "serve")
    run("bt-early-serve-no-start", "P8-32", ["serve", "demo", "--json"],
        "serve of a profile iris must not start (the profile file `demo` declares no `start`) is refused, naming it", "serve", state=neutral.with_local())
    run("bt-early-down-unrecorded", "P8-32", ["down", "demo", "--json"], "down on a repo no server was recorded for is a named state", "down", state=neutral.with_local())
    run("bt-early-sweep-unknown-repo", "P8-42", ["sweep", "not-a-repo", "--json"],
        "sweep of an unknown repo is refused with the known ones named", "sweep")
    run("bt-early-observe-no-target", "P8-20", ["observe", "--json"], "observe with no target is refused by the parser: exit 2 and the usage signature",
        "usage", parse=TEXT)
    run("bt-early-observe-unknown-repo", "P8-35", ["observe", "--repo", "no-such-repo", "--json"],
        "an unknown repo is reported in the observe shape (nodes, session, state), not as a bare refusal", "observe")
    run("bt-early-observe-unheld-session", "P8-35", ["observe", "--session", "s999999", "--json"],
        "a session this process does not hold is refused by name (`no-such-session`) in the observe shape", "observe")
    run("bt-early-act-unheld-session", "P8-36", ["act", "--session", "s404", "--ref", "e1", "--verb", "click", "--json"],
        "act on a session this process does not hold is `no-such-session`, exit 1", "act-verbs")
    run("bt-early-act-unknown-verb", "P8-20", ["act", "--session", "s1", "--ref", "e1", "--verb", "teleport", "--json"],
        "an unknown verb is rejected by the PARSER: exit 2 and the usage signature", "usage", parse=TEXT)
    run("bt-early-check-unheld-session", "P8-37", ["check", "--session", "s404", "--check", "not_blank", "--json"],
        "check on a session this process does not hold is `no-such-session`, exit 1", "check")
    run("bt-early-check-unknown-check", "P8-20", ["check", "--session", "s1", "--check", "vibes", "--json"],
        "an unknown check is rejected by the PARSER: exit 2 and the usage signature", "usage", parse=TEXT)
    for verb, argv in (("verify", ["verify", "demo", "/", "--allow-all-hosts"]), ("sweep", ["sweep", "demo", "--allow-all-hosts"]),
                       ("prove", ["prove", "demo", "--allow-all-hosts"]), ("observe", ["observe", "--url", "http://127.0.0.1:1/", "--allow-all-hosts"])):
        run("bt-early-%s-refuses-allow-all-hosts" % verb, "P8-20", argv,
            "`--allow-all-hosts` exists on `shoot` and on a session, not on `%s`: the parser refuses it, exit 2" % verb, "usage", parse=TEXT)
    run("bt-early-baseline-face-refuses", "P8-33", ["baseline", "record", "x", "--session", "s404", "--json"],
        "the baseline face refuses a session nobody holds the way the other faces do", "baseline")
    run("bt-early-shoot-ftp", "P8-27", ["shoot", "ftp://127.0.0.1/x", "--json"], "a scheme that is not allowed is refused before any browser", "shoot-early")
    run("bt-early-doctor-root-env", "P8-21", ["doctor", "--json"],
        "doctor names the artifact root and that it came from the environment, and does not make the root", "doctor",
        env=dict(ENV, IRIS_ARTIFACT_ROOT="$TMP/envroot"), files={"forbid": ["$TMP/envroot"]})
    run("bt-early-doctor-root-relative", "P8-21", ["doctor", "--json"],
        "a RELATIVE IRIS_ARTIFACT_ROOT is reported as ignored: the source is `default:env-relative-ignored`", "doctor",
        env=dict(ENV, IRIS_ARTIFACT_ROOT="rel"))
    run("bt-early-shoot-window-garbage", "P8-27", ["shoot", "http://127.0.0.1:1/", "--window", "garbage", "--json"],
        "a window iris cannot parse records NO size: the answer carries the key with null", "shoot-early")
    run("bt-early-shoot-window-empty", "P8-27", ["shoot", "http://127.0.0.1:1/", "--window", "", "--json"],
        "an empty window is refused rather than defaulted", "shoot-early")
    mcp("bt-early-mcp-close-everyone", "P8-40", [tool("iris_close", {"session": "--everyone"})],
        "a refused close carries its arm over MCP: `refused:session-id` is both the state and the arm", "mcp-face", env=ENV)
    mcp("bt-early-mcp-flow-enum", "P8-40", [tool("iris_check", {"session": "s", "check": "visible", "name_mode": "regex"})],
        "a name mode outside the enum is refused by name with `choose one of`, before any argv is built", "mcp-face", env=ENV)
    mcp("bt-early-mcp-record-bad-enum", "P8-40", [tool("iris_record", {"url": "http://x/", "path": "x.mp4", "cursor": "laser"})],
        "a bad enum over the dispatcher is a clean isError", "mcp-face", env=ENV)
    mcp("bt-early-mcp-unknown-argument", "P8-40", [tool("iris_measure", {"session": "s", "refs": ["e1"], "allow_all_hosts": True})],
        "an argument the schema does not name (`allow_all_hosts` on iris_measure) is refused by name", "mcp-face", env=ENV)


_build()

case("cli::TestCli::unknown_repo_exits_nonzero_with_a_named_reason", "bt-sbx-unknown-repo-as-before")
dup("cli::TestCli::no_args_prints_usage_and_fails", "usage-no-verb")
case("cli::TestCli::doctor_json_reports_the_binary_state", "doctor-no-browser", note="the chrome_shell and ok keys, exit 0 or 1")
case("cli::TestServeAndDownSurface::unknown_repo_is_a_named_state_not_a_crash", "bt-early-serve-unknown-repo")
case("cli::TestServeAndDownSurface::serve_refuses_a_profile_it_must_not_start", "bt-early-serve-no-start")
case("cli::TestServeAndDownSurface::down_on_an_unrecorded_repo_is_a_named_state", "bt-early-down-unrecorded")
case("sweep::TestTheSweepAgainstARealApp::an_unknown_repo_is_refused_with_the_known_ones_named", "bt-early-sweep-unknown-repo")
case("observe::TestObserveCli::observe_needs_a_target", "bt-early-observe-no-target")
case("observe::TestObserveCli::an_unknown_repo_is_reported_in_the_observe_shape", "bt-early-observe-unknown-repo")
drop("observe::TestObserveCli::a_target_that_is_not_listening_never_reads_as_an_empty_page", "timing",
     "needs a CLOSED loopback port to answer `unreachable`; on this box a connect to ports 1, 2, 9 and 59997 times out (5 s) while a just-closed "
     "ephemeral port is refused in 0.2 ms, so the reason text (`TimeoutError` or `ConnectionRefusedError`, and the wait) is the box's, not "
     "iris's. P8-11's stand-in answers it deterministically; the never-an-empty-page property is held by the P8-09 rows that name `unreachable`")
case("observe::TestObserveCli::a_session_this_process_does_not_hold_is_refused_by_name", "bt-early-observe-unheld-session")
dup("observe::TestTheSettleBudgetIsAFloorNotJustACeiling::a_nan_settle_through_the_real_cli_returns", "sec-num-mcp-observe",
    note="the P8-09 numeric table holds a non-finite settle on observe (over MCP; the shoot CLI has sec-num-shoot-settle-nan)")
case("verbs::TestTheActCli::a_session_this_process_does_not_hold_is_refused_by_name", "bt-early-act-unheld-session")
case("verbs::TestTheActCli::an_unknown_verb_is_rejected_by_the_parser", "bt-early-act-unknown-verb")
case("assertions::TestTheCheckCli::a_session_this_process_does_not_hold_is_refused", "bt-early-check-unheld-session")
case("assertions::TestTheCheckCli::an_unknown_check_is_rejected_by_the_parser", "bt-early-check-unknown-check")
case("viewport::TestTheCliFaces::the_baseline_face_refuses_the_same_way", "bt-early-baseline-face-refuses")
case("shoot_allow_all_hosts::TestTheFlagExistsOnShootAlone::verify_refuses_it", "bt-early-verify-refuses-allow-all-hosts")
case("shoot_allow_all_hosts::TestTheFlagExistsOnShootAlone::sweep_refuses_it", "bt-early-sweep-refuses-allow-all-hosts")
case("shoot_allow_all_hosts::TestTheFlagExistsOnShootAlone::prove_refuses_it", "bt-early-prove-refuses-allow-all-hosts")
case("shoot_allow_all_hosts::TestTheFlagExistsOnShootAlone::observe_refuses_it", "bt-early-observe-refuses-allow-all-hosts")
dup("allow_host::TestInternalHostsNeedTheSecondOptIn::without_the_opt_in_localhost_is_refused_before_a_browser_and_never_reached",
    "sec-policy-allow-host-internal-name", note="`--allow-host localhost` without `--allow-internal-hosts` is refused:allow-host (P8-09 holds the table)")
case("artifact_root::TestDoctorStatesTheRoot::doctor_names_the_root_and_where_it_came_from", "bt-early-doctor-root-env")
case("artifact_root::TestDoctorStatesTheRoot::a_relative_env_is_reported_as_ignored", "bt-early-doctor-root-relative")
case("cli_shoot_window::TestAWindowIrisCannotParseRecordsNoSize::an_unparsable_window_reports_null", "bt-early-shoot-window-garbage")
case("cli_shoot_window::TestAWindowIrisCannotParseRecordsNoSize::the_key_set_is_unchanged_on_that_path", "bt-early-shoot-window-garbage",
     note="the golden holds the whole key set of the answer")
case("cli_shoot_window::TestAWindowIrisCannotParseRecordsNoSize::an_empty_window_is_refused_rather_than_defaulted", "bt-early-shoot-window-empty")
case("arms::TestTheBoundaryStampsWhatABuilderMissed::a_refused_close_carries_its_arm_over_mcp", "bt-early-mcp-close-everyone")
case("name_modes::TestTheFaces::a_mode_outside_the_enum_is_refused_by_name_before_any_argv", "bt-early-mcp-flow-enum")
case("variants::TestTheMcpDoor::a_bad_enum_over_the_dispatcher_is_a_clean_iserror", "bt-early-mcp-record-bad-enum")
case("measure::TestTheMcpTool::an_argument_the_schema_does_not_name_is_refused", "bt-early-mcp-unknown-argument")
extra("bt-early-shoot-ftp", "the scheme refusal the early-exit shoot tests lean on; P8-09 holds the full scheme table, this is the plain ftp one on the shoot verb")
drop("cli_shoot_window::TestTheFlagSaysWhatItIsNot::the_cli_help_refuses_to_call_it_a_phone", "python-ism",
     "pins phrases inside argparse's `--help` layout; the flag's help string is in `conformance/contract/cli.json` (Exact, extracted from "
     "the frozen parser), and its layout is the parser's, which the allowed-differences file does not pin")
drop("shoot_allow_all_hosts::TestTheFlagExistsOnShootAlone::the_help_says_it_is_off_by_default", "python-ism",
     "pins a phrase inside argparse's `--help` layout; the help string is Exact in `conformance/contract/cli.json`")
drop("session_allow_all_hosts::TestTheCliFrontDoor::the_help_says_it_is_off_by_default", "python-ism",
     "pins a phrase inside argparse's `--help` layout; the help string is Exact in `conformance/contract/cli.json`")
