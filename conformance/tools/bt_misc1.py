"""P8-10 group 21: the session verb of `tests/test_wait_real.py`, the rest of `tests/test_uploads_real.py` and `tests/test_name_modes_real.py`.

The waits run through `iris_wait` on a page where the control is already there (`wait_fixture`'s `/now`), so a met wait is one poll and the reason
(`is visible after 0.006s (1 poll)`) is the same on every run (the seconds are masked by `wait-seconds`); the tests use `/mount700`, whose poll count
moves, and a timeout's reason carries the poll count too, which no allowed difference covers (so the timeout tests are dropped as timing). A flow the test
writes to a temp path is seeded under `$CFG/iris/flows/`. What a CLI verb does on a live session is not a case (a session does not outlive one CLI process).
"""
import json

from gen_boundary_cases import case, drop, dup, partial
from gen_security_cases import ENV_B, ENV_NB, closed, mcp, opened, raw_call, tool
from bt_lib import act, check_text, flow_read, sess_case
from bt_waits import N, W, pg
from bt_uploads import OK, ucase, upload as _upload, observe as _observe  # noqa: F401

OWNER = "P8-40"
NOW = {"index.html": pg("/now"), "now.html": pg("/now")}
GO = {"role": "button", "name": "Go"}


def wait(**kw):
    return tool("iris_wait", dict({"session": "$sid", "until": "visible", "role": "button", "name": "Go", "timeout": 5}, **kw))


def wcase(slug, steps, note, pages=None, **kw):
    return sess_case("bt-wsv-" + slug, OWNER, "wait", pages or NOW, steps, note, **kw)


def _build():
    fp, fr = flow_read("waited.flow.json")
    wcase("met-wait-is-logged-and-saved", [wait(), tool("iris_flow", {"session": "$sid", "action": "save", "path": "waited.flow.json"})],
          "a met wait on a session is `waited` (a session of one met wait asked nothing: the verdict stays `unverified`), and the saved flow holds one "
          "`wait` step with the button locator (read back as JSON)", must=[fp], expect=fr)
    bad = [{"until": "visible"}, {"until": "present", "text": "x", "role": "button", "name": "y"},
           {"until": "visible", "role": "button", "name": "Go", "nth": "two"}, {"until": "url", "url": "http://h/{{pass}}"}]
    wcase("bad-requests-are-refused-by-name", [tool("iris_wait", dict({"session": "$sid"}, **a)) for a in bad] +
          [tool("iris_flow", {"session": "$sid", "action": "save", "path": "none.flow.json"})],
          "four bad requests (no target, text beside a role, a non-numeric `nth`, a `{{pass}}` placeholder in a url) are each refused by name and "
          "log nothing: the flow save that follows holds no step")
    wcase("timeout-ceiling-is-clamped-and-says-so",
          [wait(timeout=1e9), raw_call("iris_wait", '{"session":"$sid","until":"visible","role":"button","name":"Go","timeout":NaN}')],
          "a timeout past the ceiling is clamped to 120 s and the answer says so (`clamped`); a NaN timeout is 5.0")
    mcp("bt-wsv-no-such-session", OWNER, [tool("iris_wait", {"session": "no-such-session", "until": "visible", "role": "button", "name": "Go"})],
        "a wait on a session that does not exist is refused by name: `no-such-session`", "wait", env=ENV_NB)
    mcp("bt-wsv-until-outside-the-enum", OWNER, [tool("iris_wait", {"session": "s1", "until": "eventually"})],
        "an `until` outside the enum is an `isError` answer that says `choose one of`", "wait", env=ENV_NB)
    flow = json.dumps({"format": 3, "steps": [{"kind": "wait", "until": "visible", "locator": GO}, {"kind": "navigate", "url": "/now.html"},
                                              {"kind": "wait", "until": "present", "locator": GO}]})
    wcase("flow-run-honours-its-waits", [tool("iris_flow", {"session": "$sid", "action": "run", "path": "run.flow.json"})],
          "a flow of wait, navigate, wait run into the session: the steps read `waited`, `navigated`, `waited` and the verdict is `acted`",
          state={"files": {"$CFG/iris/flows/run.flow.json": flow}})
    # ---- uploads ---------------------------------------------------------------------------------------------------------------
    ucase("refusal-is-logged-so-the-session-is-not-green", "form.html",
          [tool("iris_observe", {"session": "$sid"}), _upload([IN_NOPE], ref="e1"),
           tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Single", "name_mode": "prefix", "deadline": 0})],
          "an upload refused for its path (`refused:upload-path`) is logged: after a settled observe (which alone leaves the verdict `acted`), the "
          "next check's `session_verdict` is `unverified`, never green over a missing upload", observe_first=False)
    ucase("clean-upload-does-not-unverify-the-ledger", "form.html",
          [tool("iris_observe", {"session": "$sid"}), _upload([OK], ref="e1"), tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Single", "name_mode": "prefix", "deadline": 0})],
          "a clean upload does not make the ledger `unverified` by itself: after a settled observe, the next check's `session_verdict` is `acted` "
          "(an observe that did not settle would make it `unverified` on its own)", observe_first=False)
    ucase("no-absolute-path-in-any-result", "form.html", [_upload([OK], ref="e1"), _upload([IN_NOPE], ref="e1")],
          "no absolute path of the caller's file is in any answer, uploaded or refused (the transcript is searched for a path ending `/in/ok.txt` or `/in/nope.txt`; the upload ROOT, the directory that holds them, is legitimately in the open answer, so the files are forbidden by a regex, not by the secret scanner, which counts a truncated part of the path as a hit)",
          forbid=[{"regex": "/in/(?:ok|nope)\\.txt"}])
    ucase("origin-and-isolation-are-reported", "form.html", [_upload([OK], ref="e1")],
          "the upload answer names the origin of the page the file went to (`http://127.0.0.1:<port>`, no credentials) and its isolation")
    # ---- name modes ------------------------------------------------------------------------------------------------------------
    nm = pg("/names")
    mcp("bt-nm-pattern-over-the-cap-is-refused", OWNER,
        [opened("$FIXTURE_URL/names.html", ttl=120), act(verb="click", role="button", name="x" * 65, name_mode="pattern"), closed()],
        "a pattern over the cap (65 characters, the cap 64) is `unverified:no-target` and the reason names 64", "name-modes", env=ENV_B,
        session_rules=True, needs=["browser"], fixture={"files": {"names.html": nm}}, timeout_s=120)
    fuzzy = json.dumps({"format": 4, "steps": [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Approvals", "nth": None,
                                                                                            "name_mode": "fuzzy"}}]})
    mcp("bt-nm-flow-with-an-unknown-mode", OWNER,
        [tool("iris_flow_validate", {"path": "fuzzy.flow.json"}), opened("$FIXTURE_URL/names.html", ttl=120),
         tool("iris_flow", {"session": "$sid", "action": "run", "path": "fuzzy.flow.json"}), tool("iris_observe", {"session": "$sid", "settle": 0}), closed()],
        "a flow with an unknown name mode is refused by validate (`invalid`, the reason names `name_mode`) and by the runtime (`unverified:locator`), "
        "and the page's title is still `names`: it was not run as exact", "name-modes", env=ENV_B, session_rules=True, needs=["browser"],
        fixture={"files": {"names.html": nm}}, timeout_s=120, state={"files": {"$CFG/iris/flows/fuzzy.flow.json": fuzzy}})


IN_NOPE = "/tmp/never-there-p810.txt"
try:
    from sec_upload import IN as _IN
    IN_NOPE = _IN + "/nope.txt"
except ImportError:      # pragma: no cover
    pass
_build()

S = W + "TestTheSessionVerb::"
case(S + "the_cli_verb_waits_and_logs_a_step_flow_save_carries", "bt-wsv-met-wait-is-logged-and-saved",
     note="the MCP half (the CLI verb on a live session cannot be a case); the logged step is read from the saved flow")
drop(S + "a_timeout_exits_one_and_is_not_a_fail", "timing",
     "a timeout's answer carries `waited 0.4s, N polls` in its reason and `polls`; the poll count moves with the box (`range-wait-polls` and `wait-timeout-measures-in-reason` of P8-12 bound it now, as `range-ready-polls` of P8-14 bounds the readiness waits' count, so the drop is a case nobody has written, not a missing rule)")
case(S + "a_bad_request_is_refused_by_name_and_logs_nothing", "bt-wsv-bad-requests-are-refused-by-name")
case(S + "a_timeout_past_the_ceiling_is_clamped_and_says_so", "bt-wsv-timeout-ceiling-is-clamped-and-says-so")
case(S + "a_wait_on_a_session_that_does_not_exist_is_refused_by_name", "bt-wsv-no-such-session")
drop(S + "a_wait_that_matched_a_typed_credential_is_logged_sealed", "white-box",
     "the test plants `browser._iris_typed_secrets` directly: no tool types into a password field (the door refuses `credential-step`), so a typed secret cannot be put in a session at the boundary; the sealing is held by the flow-save credential cases (`sec-cred-*`)")
partial(S + "the_mcp_tool_is_the_same_door", "bt-wsv-met-wait-is-logged-and-saved", kind="timing",
        uncovered="the second half (`iris_wait` on a button that never appears, timeout 0.3, answers `unverified:wait-timeout`) is not a case: the "
                  "answer carries `waited 0.4s, N polls` in its reason and `polls`, and the poll count moves with the box (a documented bound exists now) "
                  "(P8-14 bounds the readiness waits' count by `range-ready-polls`; this answer's count has `range-wait-polls` since P8-12 and the case is not written)",
        note="the met wait over MCP is that case")
case(S + "the_mcp_tool_refuses_an_until_outside_the_enum_by_name", "bt-wsv-until-outside-the-enum")
case(S + "a_flow_run_into_the_session_honours_its_waits", "bt-wsv-flow-run-honours-its-waits", note="the flow is seeded as a file the case names")
U = "uploads_real::"
case(U + "TestWhatIsRecorded::a_refusal_is_logged_so_the_session_is_not_green_over_a_missing_upload", "bt-up-refusal-is-logged-so-the-session-is-not-green")
case(U + "TestWhatIsRecorded::a_clean_upload_does_not_make_the_ledger_unverified_by_itself", "bt-up-clean-upload-does-not-unverify-the-ledger")
case(U + "TestWhatIsRecorded::no_absolute_path_of_the_callers_file_is_in_any_result", "bt-up-no-absolute-path-in-any-result")
drop(U + "TestTheMcpFaceHonoursOnlyTheHumansRoots::the_cli_face_names_its_own_root_with_the_flag", "unobservable",
     "`session open --keep-open --allow-uploads` on the CLI opens a session that does not outlive the process, so the root it named cannot be used by a second call; the open answer's `uploads.root` is the MCP open cases'")
case(U + "TestTheOriginIsReported::the_origin_and_isolation_of_the_page_the_file_went_to_are_named", "bt-up-origin-and-isolation-are-reported")
N2 = N + "TestTheFacesAndTheFlow::"
case(N2 + "a_pattern_over_the_cap_is_refused_on_the_cli", "bt-nm-pattern-over-the-cap-is-refused",
     note="the MCP half; the logged step's missing locator (so a saved flow skips it) is the in-memory log")
case(N2 + "a_flow_with_an_unknown_mode_is_refused_by_validate_and_by_the_runtime", "bt-nm-flow-with-an-unknown-mode",
     note="the MCP validate and a run into a session; the test uses the CLI for both")
