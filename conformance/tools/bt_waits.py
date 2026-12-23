"""P8-10 group 16: the shoot `--ready-*` flags and the MCP `ready` object (`tests/test_wait_real.py`), and the name modes on a live session
(`tests/test_name_modes_real.py`), on the pages of `tests/wait_fixture.py` (read from that file, so a case and the test cannot drift).

Both modules call `cli.main` or `mcp_server._call` in one process, spy on the browser and read `document.title` through a raw evaluate. Over
the boundary the same facts are the shoot answer (`verdict`, `arm`, `ready`) and the answers of `iris_act`, `iris_check`, `iris_wait` and
`iris_flow` on a session. What a CLI verb does on a live session (the "both faces agree" halves) cannot be a case: a session does not outlive
one CLI process, so those tests are held on the MCP face only and each row says so. A page that mounts a control after 700 ms is a static page
with a `setTimeout`; the wait the case asks for is the step's own `timeout`.
"""
import importlib.util
import os

from gen_boundary_cases import case, cli, drop, dup
from gen_security_cases import PNG_MIN_BYTES, ENV_B, ENV_NB, closed, mcp, opened, secret, tool

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("bt_wait_fixture", os.path.join(os.path.dirname(os.path.dirname(_here)), "tests", "wait_fixture.py"))
_fx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fx)
_PAGES = _fx._pages(1)


def pg(route):
    return _PAGES[route].decode()


W = "wait_real::"
N = "name_modes_real::"
RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
         "stdout.elapsed": {"rule": "range", "min": 0}}


def shoot(slug, route, note, *flags, browser=True, waited_cap=None, polls_cap=None, **kw):
    argv = ["shoot", "$FIXTURE_URL/%s.html" % route, "--json"] + list(flags)
    rules = dict(RULES)
    if waited_cap is not None:
        # how long THIS run's readiness wait waited (D-4 range-run-clock): a floor of 0 and the wait's own timeout plus a poll or two
        rules["stdout.ready.waited_s"] = {"rule": "range", "min": 0, "max": waited_cap}
    if polls_cap is not None:
        # P8-14 (D-4 range-ready-polls): how many readings the wait took, at least one and at most one per `presence.FIRST_POLL` (0.1 s)
        # of its timeout plus the first; the count moved by one between a quiet recording and a loaded replay (4 against 5 in 0.5 s)
        rules["stdout.ready.polls"] = {"rule": "range", "min": 1, "max": polls_cap}
    return cli("bt-wt-%s" % slug, "P8-30", argv, note, "shoot-default", env=ENV_B if browser else ENV_NB,
               needs=["browser"] if browser else [], fixture={"files": {route + ".html": pg("/" + route)}}, expect=rules,
               timeout_s=120, **kw)


def shoot_call(**args):
    return tool("iris_shoot", dict({"url": "$FIXTURE_URL/mount5000.html"}, **args))


def act(**kw):
    return tool("iris_act", dict({"session": "$sid"}, **kw))


def ncase(slug, steps, note, forbid=None, **kw):
    script = [opened("$FIXTURE_URL/names.html", ttl=120)] + list(steps) + [closed()]
    extra = {"forbid": forbid} if forbid else {}
    return mcp("bt-nm-%s" % slug, "P8-40", script, note, "name-modes", env=ENV_B, session_rules=True, needs=["browser"],
               fixture={"files": {"names.html": pg("/names")}}, timeout_s=120, **extra, **kw)


def _build():
    shoot("ready-met", "mount700", "a button that mounts at 700 ms and a `--ready-role button --ready-name Go` wait of 5 s: `pass`, "
          "`ready.met` true and `ready.asked` says what it waited for", "--ready-role", "button", "--ready-name", "Go", "--ready-timeout", "5", waited_cap=7, polls_cap=51)
    shoot("ready-unmet", "mount5000", "the same wait for a button that mounts at 5 s with a 1 s timeout: `unverified:not-ready`, exit 1, "
          "`ready.met` false, and the picture is still taken (`png_bytes` above zero)", "--ready-role", "button", "--ready-name", "Go",
          "--ready-timeout", "1", waited_cap=3)
    shoot("ready-text-met", "text700", "`--ready-text` for text that appears after 700 ms: `pass`, asked `text \"Order confirmed\"`",
          "--ready-text", "Order confirmed", waited_cap=7, polls_cap=51)
    shoot("ready-text-unmet", "now", "`--ready-text` for text that never appears, 0.5 s: `unverified:not-ready`, exit 1",
          "--ready-text", "Order confirmed", "--ready-timeout", "0.5", waited_cap=2, polls_cap=6)
    shoot("no-ready-flags", "now", "without the flags nothing changes: `ready` is null and the verdict is `pass` (a page with nothing that mounts "
          "late: the test's `/mount700` has a control that appears 0.7 s after load, so a shot without a wait counts one control or two by "
          "when it is taken, which two recordings of the same case did not agree on under load)")
    for slug, flags, what in (("bad-role", ("--ready-role", "paragraph", "--ready-name", "x"), "a role outside the set"),
                              ("role-without-name", ("--ready-role", "button"), "a role with no name"),
                              ("timeout-alone", ("--ready-timeout", "3"), "a timeout with nothing to wait for"),
                              ("text-and-role", ("--ready-text", "x", "--ready-role", "button", "--ready-name", "y"), "text beside a role"),
                              ("empty-text", ("--ready-text", ""), "an empty text")):
        shoot("ready-bad-" + slug, "now", "%s: refused before any browser: `unverified` and `unverified:not-looked`, exit 1, `png_bytes` 0, "
              "the reason says `invalid --ready-`" % what, *flags, browser=False)
    mcp("bt-wt-mcp-ready-object", "P8-40", [shoot_call(ready={"role": "button", "name": "Go", "timeout": 1}),
                                            shoot_call(ready={"text": "Real text", "timeout": 1}), shoot_call(ready={"role": "button"})],
        "the MCP `ready` object is the same door: an unmet wait is `unverified:not-ready`, a met text wait is `pass`, a role with no name is "
        "`unverified` and says `invalid --ready-`", "shoot-default", env=ENV_B, needs=["browser"],
        fixture={"files": {"mount5000.html": pg("/mount5000")}}, timeout_s=120, expect=dict(
            {"messages[*].payload.preflight.port": {"rule": "bind", "name": "port"}, "messages[1].payload.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES}, "messages[2].payload.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
             "messages[*].payload.elapsed": {"rule": "range", "min": 0},
             "messages[*].payload.ready.waited_s": {"rule": "range", "min": 0, "max": 3},
             "messages[*].payload.ready.polls": {"rule": "range", "min": 1, "max": 11}}))
    mcp("bt-wt-mcp-ready-object-is-closed", "P8-40", [shoot_call(url="$FIXTURE_URL/now.html", ready=bad) for bad in
                                                      ({}, {"bogus": 1}, "button", ["button"], 5, {"role": "button", "name": "Go", "also": 1})],
        "the `ready` object is closed: an empty one, an unknown key, a string, a list, a number and a known key beside an extra one are each "
        "an `isError` answer that names `ready`", "shoot-default", env=ENV_NB, fixture={"files": {"now.html": pg("/now")}})
    mcp("bt-wt-mcp-ready-flag-is-not-injectable", "P8-40", [shoot_call(url="$FIXTURE_URL/now.html", ready={"role": "button",
                                                                                                         "name": "--allow-all-hosts"})],
        "a ready name that looks like a flag is a name: the answer is `unverified` and `blackhole` stays true (it never switched the isolation off)",
        "shoot-default", env=ENV_B, needs=["browser"], fixture={"files": {"now.html": pg("/now")}}, timeout_s=120,
        expect={"messages[*].payload.preflight.port": {"rule": "bind", "name": "port"}, "messages[*].payload.elapsed": {"rule": "range", "min": 0},
                "messages[*].payload.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
                "messages[*].payload.ready.waited_s": {"rule": "range", "min": 0, "max": 7},
                "messages[*].payload.ready.polls": {"rule": "range", "min": 1, "max": 51}})

    # --- the name modes, on a live session (MCP half of each both-faces test) ---------------------------------------------------------
    ncase("ambiguity-is-refused", [act(verb="click", role="button", name="Approvals", name_mode="prefix")],
          "a prefix that two buttons share is `unverified:ambiguous` and clicks nothing")
    ncase("single-match-clicks", [act(verb="click", role="link", name="Review", name_mode="prefix")],
          "a prefix that exactly one link has is `acted`: the loose locator resolved to `Review all`")
    ncase("check-visible", [tool("iris_check", {"session": "$sid", "check": "visible", "role": "button,link", "name": "Review", "name_mode": "prefix"}),
                            tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Review", "name_mode": "prefix"})],
          "a check by prefix over two roles that match twice is `unverified:assert`; narrowed to one role it is `assert-ok`")
    ncase("wait-by-prefix", [tool("iris_wait", {"session": "$sid", "until": "visible", "role": "button", "name": "export", "name_mode": "prefix",
                                                "timeout": 1})],
          "a prefix wait that matches (`export` for `Export (v2)`, case-insensitive) is `waited`")
    ncase("mode-needs-a-role-or-name",
          [tool("iris_check", {"session": "$sid", "check": "text", "expected": "Real text", "name_mode": "prefix"}),
           tool("iris_wait", {"session": "$sid", "until": "network-idle", "name_mode": "normalised"}),
           act(verb="click", name_mode="prefix"),
           tool("iris_check", {"session": "$sid", "check": "text", "expected": "Real text"})],
          "a name mode with no role or name is refused by name and never dropped: the text check is `unverified:assert` naming `name_mode`, "
          "the idle wait is `unverified:bad-value`, the act is not `acted`; the same text check without a mode is `assert-ok`")
    ncase("mode-outside-the-set", [act(verb="click", role="button", name="x", name_mode="regex")],
          "a mode outside the set is an `isError` answer that says `choose one of`")
    ncase("batch-takes-the-mode",
          [act(steps=[{"verb": "click", "role": "button", "name": "approvals a", "name_mode": "prefix"}]),
           act(steps=[{"verb": "click", "role": "button", "name": "ok"}, {"verb": "click", "role": "button", "name": "x", "name_mode": "regex"}])],
          "a batch step takes the mode (`approvals a` clicks `Approvals archive`); one bad mode refuses the whole batch: `refused:steps`, "
          "`steps_run` 0")
    pw = secret("bt-nm-loose-password")
    ncase("loose-locator-never-types-a-password",
          [act(steps=[{"verb": "type", "role": "textbox", "name": "account pass", "name_mode": "prefix", "value": pw}])],
          "a loose locator never types into a password field: the step is `refused:credential-step` and the value is in no answer", forbid=[pw])
    ncase("loose-act-saves-and-replays",
          [act(verb="click", role="button", name="approvals a", name_mode="prefix"), act(verb="click", role="button", name="Review"),
           tool("iris_check", {"session": "$sid", "check": "visible", "role": "button,link", "name": "Review all", "name_mode": "normalised"}),
           tool("iris_flow", {"session": "$sid", "action": "save", "path": "loose.flow.json"}),
           tool("iris_flow", {"session": "$sid", "action": "run", "path": "loose.flow.json"})],
          "a flow saved from a loose act records the mode (the file is read back as JSON: prefix, none, normalised, with the exact act's "
          "derived locator unchanged) and a replay into the held session runs the loose step loosely: `acted`, `acted`, `assert-ok`",
          files={"must": [{"path": "$CFG/iris/flows/loose.flow.json", "kind": "json", "name": "flow"}]},
          expect={"files.flow.json.recorded_at": {"rule": "range", "min": 1000000000}, "files.flow.json.steps[*].at": {"rule": "range", "min": 1000000000},
                  "files.flow.json.skipped[*].at": {"rule": "range", "min": 1000000000},
                  "files.flow.json.header.iris_version": {"rule": "any-string"}})


_build()

F = W + "TestTheShootFlags::"
case(F + "a_met_condition_is_a_pass_and_says_what_it_waited_for", "bt-wt-ready-met", note="the test also reads the PNG's size on disk; `png_bytes` is the answer's")
case(F + "an_unmet_condition_is_not_ready_and_the_png_is_still_written", "bt-wt-ready-unmet")
case(F + "a_text_condition", "bt-wt-ready-text-met", "bt-wt-ready-text-unmet")
drop(F + "a_met_condition_never_lifts_unsettled", "timing",
     "a page that never settles is shot with `--settle 1.5` and the answer carries the capture's own measures of an animating page (`contrast.measured` read 5 then 4, `unmeasured_nodes` 0 then 1, `ink`, `watched`): two recordings of the same case differ, so no case can be recorded stable, and a count has no documented bound to range on; the `unverified:unsettled` verdict itself is held by the settle rows (`bt-sp-*`)")
case(F + "without_the_flags_nothing_changes", "bt-wt-no-ready-flags")
case(F + "a_bad_declaration_is_refused_before_any_browser", "bt-wt-ready-bad-bad-role", "bt-wt-ready-bad-role-without-name", "bt-wt-ready-bad-timeout-alone",
     "bt-wt-ready-bad-text-and-role", "bt-wt-ready-bad-empty-text")
case(F + "the_mcp_ready_object_is_the_same_door", "bt-wt-mcp-ready-object")
case(F + "the_mcp_ready_object_is_closed", "bt-wt-mcp-ready-object-is-closed")
case(F + "the_mcp_flag_is_not_injectable", "bt-wt-mcp-ready-flag-is-not-injectable")
M = N + "TestTheFacesAndTheFlow::"
case(M + "both_faces_refuse_the_same_ambiguity_and_click_nothing", "bt-nm-ambiguity-is-refused",
     note="the MCP half only (the CLI verb on a live session cannot be a case); `document.title` after the refusal (still `names`) is a raw evaluate, so the case holds the refusal, not that nothing was clicked")
case(M + "both_faces_click_the_same_single_match", "bt-nm-single-match-clicks", note="the MCP half only; the page's title after the click is a raw evaluate")
case(M + "a_check_on_both_faces", "bt-nm-check-visible", note="the MCP half only")
case(M + "a_wait_on_both_faces", "bt-nm-wait-by-prefix", note="PARTLY, the MCP half only: the second half (a prefix that matches nothing in 0.5 s is `unverified:wait-timeout`) is not a case, because a timeout's reason carries the seconds waited AND the poll count (`waited 0.512s, 6 polls`), and no allowed difference covers a poll count; the test also reads the logged step's `name_mode` from the session's in-memory log")
case(M + "a_name_mode_with_no_role_or_name_is_refused_by_name_never_dropped_on_both_faces", "bt-nm-mode-needs-a-role-or-name",
     note="the MCP half only; the test's count of logged steps (only the two acts are logged) is the in-memory log")
case(M + "a_mode_outside_the_set_is_refused_by_name_over_mcp", "bt-nm-mode-outside-the-set")
case(M + "a_batch_step_takes_the_mode_and_a_bad_one_refuses_the_whole_batch", "bt-nm-batch-takes-the-mode", note="over MCP `steps` (the test drives the CLI `--steps`)")
case(M + "a_loose_locator_never_types_into_a_password_field", "bt-nm-loose-locator-never-types-a-password",
     note="the test also reads the input's value through an evaluate (still empty); the case holds the refusal and that the value is in no answer")
case(M + "a_flow_saved_from_a_loose_act_records_the_mode_and_round_trips", "bt-nm-loose-act-saves-and-replays",
     note="PARTLY: the test also validates the file with `screenplay.validate`, loads it with `readable=(1, 2, 3)` (a format refusal) and runs it through the CLI; the case holds the saved file and the MCP replay")
