"""P8-10 group 13: tabs (`tests/test_tabs_real.py`), on the popup fixture server.

A tab is a popup a page opened in a session opened with `keep_tabs`; the tests drive it with `session.open_session` and `cli.main` in
one process and read `Browser` attributes (`_worlds`, `_top_frame`, `pending_dialog`, `tab_watch`, `window`) and Chrome's own target
list. Over the boundary the same facts are the answers of `iris_open keep_tabs`, `iris_act` (its `opened_pages` rows),
`iris_tabs list|switch|close` and the tools that read the driven page after a switch (`iris_observe`, `iris_check`, `iris_look`,
`iris_snap`, `iris_flow save`). The pages are the popup server's own (`fixture: {"server": "popup"}`, `conformance/servers/popup_fixture.py`:
`/tabs.html` with its links and buttons, `/tab.html?n=` with Go, Ask, More, Fetch and Err, the `/dlg.html` dialog pages), served by
a process of its own; a popup arrives a few ms after the click that opened it, so a case takes a `pause` before it asks for the list
(a tab still loading is listed under its url). A tab id is the session's own (`t1`, `t2`), never Chrome's target id.

What no boundary can read is dropped by name below: a `Browser` private, a patched module constant (`tabs.LOAD_WAIT`), Chrome's
target list, a process group, a mock of the CDP call. The refused ones that need no browser (`record --keep-tabs`, a device with
`keep_tabs`, a session that does not exist, the MCP argument door) are cases with no browser.
"""
from gen_boundary_cases import case, cli, drop, dup
from gen_security_cases import PNG_MIN_BYTES, ENV_B, ENV_NB, closed, mcp, opened, secret, tool

OWNER = "P8-40"
FX = {"server": "popup"}
P = "tabs_real::"
FLOW = {"path": "$CFG/iris/flows/%s", "kind": "json", "name": "flow"}
FLOW_RULES = {"files.flow.json.recorded_at": {"rule": "range", "min": 1000000000},
              "files.flow.json.steps[*].at": {"rule": "range", "min": 1000000000},
              "files.flow.json.skipped[*].at": {"rule": "range", "min": 1000000000},
              "files.flow.json.header.iris_version": {"rule": "any-string"}}


def act(**kw):
    return tool("iris_act", dict({"session": "$sid"}, **kw))


def click(role, name, **kw):
    return act(verb="click", role=role, name=name, **kw)


def link(name):
    return click("link", name)


def button(name):
    return click("button", name)


def tabs(action=None, tab=None, sid="$sid"):
    args = {"session": sid}
    if action:
        args["action"] = action
    if tab:
        args["tab"] = tab
    return tool("iris_tabs", args)


def observe():
    return tool("iris_observe", {"session": "$sid", "settle": 0})


def pause(s=1.0):
    return {"pause": s}


def clean():
    return tool("iris_check", {"session": "$sid", "check": "console_clean", "deadline": 0})


def tcase(cid, steps, note, keep_tabs=True, path="/tabs.html", forbid=None, files=None, expect=None, timeout_s=150, close=True, tag="tabs", **open_args):
    args = dict(open_args)
    if keep_tabs is not None:
        args["keep_tabs"] = keep_tabs
    script = [opened("$FIXTURE_URL" + path, **args)] + list(steps) + ([closed()] if close else [])
    kw = {}
    if forbid:
        kw["forbid"] = forbid
    if files:
        kw["files"] = files
    c = mcp(cid, OWNER, script, note, tag, env=ENV_B, session_rules=True, needs=["browser"], fixture=FX, timeout_s=timeout_s,
            expect=expect, **kw)
    # A node id is Chrome's per DOCUMENT, so a click in a second tab can land on the id a first tab's node had in one run and on
    # another in the next (measured under load: pattern [0,0,1,1,0,0] against [0,0,1,1,2,2]). The shared `node` name would then
    # demand a recurrence across tabs that is a coincidence; each message binds its own (bound, then exact, within the message).
    mine, idx = {}, 0
    for step in c["script"]:
        if "method" in step:
            mine["messages[%d].payload**.backend_node_id" % idx] = {"rule": "bind", "name": "node%d" % idx}
            idx += 1
    # (a case file is written with sorted keys, so a specific rule cannot be ordered before the wildcard: the wildcard goes)
    c["expect"] = dict(mine, **{k: v for k, v in c["expect"].items() if k != "messages[*].payload**.backend_node_id"})
    return c


TWO = [link("Open tab one"), link("Open tab two"), pause()]
SWITCH_T3 = tabs("switch", "t3")


def _build():
    # --- the done-when -------------------------------------------------------------------------------------------------------------
    tcase("bt-tab-three-tabs", TWO + [tabs("list")],
          "two `target=_blank` links make the list say three tabs with the opener, the active one, their titles and urls; each act that "
          "opened a tab names it (`opened_pages` row `t2`, `closed_by_iris` false, `iris kept 1 as tab`) and does not follow it")
    tcase("bt-tab-switch-act-stale", [observe(), link("Open tab one"), link("Open tab two"), pause(), tabs("switch", "t3"), observe(),
                                      button("Go"), act(verb="click", ref="e1"), tabs("list")],
          "a switch makes the second page the one `observe` shows (Go, not Open tab one) and an act on it works; an `e1` from the page "
          "the session left is refused by generation (`unverified:stale-ref`); the active tab stays `t3`")
    tcase("bt-tab-switch-back", TWO + [tabs("switch", "t2"), tabs("switch", "t1"), observe(), tabs("list")],
          "the former tab stays open and is driven again by a switch back: `observe` lists Open tab one again, three tabs remain")
    tcase("bt-tab-close-current-returns-to-opener", TWO + [SWITCH_T3, tabs("close"), tabs("list"), tabs("close", "t2"), tabs("close"), tabs("list")],
          "closing the current tab switches to its opener (`switched_to` t1, title read back); after t2 is closed too the last tab is "
          "`refused:last-tab` and one tab remains")
    tcase("bt-tab-close-background", TWO + [tabs("close", "t2"), tabs("list")],
          "closing a background tab leaves the current page alone (`switched_to` null, active t1) and the list is t1, t3")
    tcase("bt-tab-close-no-opener", TWO + [tabs("close", "t1"), tabs("list")],
          "closing the current tab when it has no opener goes to the first remaining tab (`t2`)")
    tcase("bt-tab-close-session-registry-empty", TWO + [closed(), tool("iris_sessions", {})],
          "three tabs, then the session is closed: `closed`, and `iris_sessions` lists no session afterwards (an extra tab's browser "
          "group is not left holding a registry entry)", close=False)
    # --- what a switch rebinds, read at the boundary -------------------------------------------------------------------------------
    tcase("bt-tab-switch-console-error", TWO + [SWITCH_T3, button("Err")],
          "a console error raised by a click in the new tab is that step's `console_errors` (`tab boom 2`)")
    tcase("bt-tab-switch-network", TWO + [SWITCH_T3, button("Fetch"), pause(1.2),
                                         tool("iris_check", {"session": "$sid", "check": "network_ok", "deadline": 0})],
          "`network_ok` after a switch to the new tab answers `assert-ok` with `0 in-scope request(s), none failed`: the watch that sees "
          "the 700 ms Fetch is armed by hand in the test (`netwatch.arm`) and by `wait --until network-idle` at the boundary, whose "
          "reason has no case (see the drop below), so the ARMED read is not held here")
    tcase("bt-tab-switch-load-throw", [link("Open throwing tab"), pause(), tabs("list"), tabs("switch", "t2"), clean()],
          "a tab that threw while it loaded is NOT clean after the switch: Chrome replays its console into the session iris attaches, "
          "and `console_clean` names LOADBOOM (and the opener's own errors are not the new tab's evidence)")
    tcase("bt-tab-former-late-error", [link("Open tab one"), button("Late error"), pause(), tabs("switch", "t2"), pause(1.5), clean()],
          "an error the FORMER tab logs after the switch (800 ms later) is not the new tab's: `console_clean` on the new tab is `assert-ok`")
    tcase("bt-tab-switch-dialog", TWO + [SWITCH_T3, button("Ask"), act(verb="dialog", value="dismiss")],
          "a dialog the new tab raises is held and answered THERE: `dialog_open` names the message (`tab asks 2`), the `dialog` verb "
          "answers it")
    tcase("bt-tab-nested-popup", TWO + [SWITCH_T3, link("More"), pause(), tabs("list")],
          "a popup the new tab opens is that tab's child: `opened_pages` names `t4` (not nested), and the list's openers are "
          "null, t1, t1, t3")
    tcase("bt-tab-switch-current-keeps-refs", TWO + [tool("iris_observe", {"session": "$sid", "settle": 0}, bind={"r": "payload.nodes[0].ref"}), tabs("switch", "t1"), act(verb="click", ref="$r")],
          "a switch to the current tab changes nothing (`already` in the reason) and keeps the refs: the first ref the observe issued "
          "(bound from it, not the locator acts' own `e1`) still acts")
    tcase("bt-tab-switch-waits-for-load", [link("Open slow tab"), tabs("switch", "t2"), observe()],
          "a switch to a tab whose response is held 1.5 s waits for the document and says so (`loaded` true), and `observe` then shows "
          "its Arrived button")
    # --- a tab's own geometry and url ------------------------------------------------------------------------------------------------
    tcase("bt-tab-sized-popup", [button("Sized popup"), pause(), tabs("switch", "t2"), tool("iris_look", {"session": "$sid"}),
                                 tabs("switch", "t1"), tool("iris_look", {"session": "$sid"})],
          "a 400x300 popup is read at its own window and scale: `look` after the switch has dpr 1.0 and boxes inside 400x300, and after "
          "a switch back the first page's own window is the one read again")
    tcase("bt-tab-session-url", TWO + [SWITCH_T3, tool("iris_snap", {"session": "$sid"}), tabs("switch", "t1"),
                                       tool("iris_snap", {"session": "$sid"})],
          "the session's url is the new tab's after a switch (`snap` labels its result with `/tab.html?n=2`) and the first page's after "
          "a switch back", expect={"messages[*].payload**.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES}})
    # --- background tabs' dialogs -----------------------------------------------------------------------------------------------------
    held = [button("Confirm tab"), tabs("list")]
    for slug, value, title in (("dismiss", "dismiss", "answered:false"), ("accept", "accept", "answered:true")):
        tcase("bt-tab-bg-confirm-" + slug, held + [tabs("switch", "t2"), observe(), act(verb="dialog", value=value), tabs("switch", "t1"),
                                                   pause(0.5), observe()],
              "a confirm a popup raises at load is HELD and not answered (`opened_pages[0].dialog.answer` held, BLOCKED in the reason, the "
              "list's t2 row names it); a switch makes it the session's held dialog (`observe` is `refused:dialog-open`), the caller's "
              "`%s` reaches the page, and the opener's title (read after a switch back) is `%s`" % (value, title))
    tcase("bt-tab-bg-prompt", [button("Prompt tab"), tabs("list"), tabs("switch", "t2"), act(verb="dialog", value="accept"),
                               tabs("switch", "t1"), pause(0.5), observe()],
          "a prompt at load is held and answered by the caller: accepted with no text reaches the page as the empty string (the "
          "opener's title is `answered:`)")
    tcase("bt-tab-bg-alert", [button("Alert tab"), tabs("list"), pause(0.5), observe()],
          "an alert at load is acknowledged and named like the page iris drives (`dialog.answer` dismissed, `alert` in the reason), is "
          "not held (the list's t2 row has no dialog), and the opener hears `answered:alert`")
    tcase("bt-tab-bg-late-confirm", [button("Late confirm tab"), pause(2.0), tabs("list"), tabs("switch", "t2"),
                                     act(verb="dialog", value="accept")],
          "a confirm a kept tab raises later on its own timer (no iris call in between) is held in the background and the list names it "
          "(LATEASK); a switch and the caller's answer settle it")
    tcase("bt-tab-bg-beforeunload", [button("Unload tab"), tabs("list"), tabs("close", "t2"), tabs("list")],
          "a tab armed with `beforeunload` is closed by iris and the close does not stall: `tab-closed`, one tab left")
    cid = "bt-tab-bg-dialog-message-scrubbed"
    pw = secret(cid)
    tcase(cid, [act(verb="type", role="textbox", name="Password", value=pw), button("Echo confirm tab"), tabs("list"),
                tabs("switch", "t2"), act(verb="dialog", value="dismiss")],
          "a password typed into the opener's field is echoed into a popup's confirm message: the act result, the list and the switch "
          "carry it in no field", forbid=[pw])
    tcase("bt-tab-bg-held-then-close-session", [button("Confirm tab"), tabs("list"), closed(), tool("iris_sessions", {})],
          "the session still closes cleanly with a confirm held in a background tab: `closed`, and no session is left", close=False)
    tcase("bt-tab-promoted-errors-count", [button("Error confirm tab"), tabs("switch", "t2"), act(verb="dialog", value="accept"), clean(),
                                           tabs("switch", "t1"), tabs("switch", "t2"), clean()],
          "a tab promoted from watched to driven (a confirm held at load whose page then logs an error) counts its errors: after the "
          "caller's answer `console_clean` is `fail:assert` naming LOADX, and still is after a switch away and back")
    # --- flows across a switch ------------------------------------------------------------------------------------------------------------
    tcase("bt-tab-flow-ends-at-switch", [link("Open tab one"), tabs("switch", "t2"), button("Go"),
                                         tool("iris_flow", {"session": "$sid", "action": "save", "path": "across.flow.json"})],
          "a flow recorded across a tab switch ENDS at the switch: the answer says `truncated_at` tab-switch, 1 step saved and 1 not, "
          "and the file holds only the step before the switch (Open tab one) with the tab-switch and the click in `skipped`",
          files={"must": [dict(FLOW, path=FLOW["path"] % "across.flow.json")]}, expect=FLOW_RULES)
    tcase("bt-tab-flow-header-viewport", [button("Plain"), button("Sized popup"), pause(), tabs("switch", "t2"),
                                          tool("iris_flow", {"session": "$sid", "action": "save", "path": "sized.flow.json"}),
                                          tabs("switch", "t1"), tool("iris_flow", {"session": "$sid", "action": "save", "path": "again.flow.json"})],
          "the saved header records the viewport the saved steps ran in (the opener's), not the 400x300 popup's the session is on, "
          "and the same after a switch back",
          files={"must": [dict(FLOW, path=FLOW["path"] % "sized.flow.json")]}, expect=FLOW_RULES)
    # --- the cap and the schemes ---------------------------------------------------------------------------------------------------------
    tcase("bt-tab-twenty-popups-cap", [button("Twenty tabs"), pause(1.5), tabs("list")],
          "twenty popups in one click leave eight tabs (the cap, this page included) and the rest closed: `opened_pages_total` 20 on "
          "the act, `count` 8 in the list")
    tcase("bt-tab-blob-popup", [button("Blob"), pause(), tabs("list"), tabs("switch", "t2")],
          "a blob popup is closed and never a tab: the row says `scheme_ok` false and `scheme` blob with no tab, one tab remains, and "
          "`t2` is `refused:no-such-tab`")
    tcase("bt-tab-file-popup", [button("file"), pause(), tabs("list")],
          "a `file:` popup creates nothing: `opened_pages` is empty and one tab remains")
    # --- the refusals -------------------------------------------------------------------------------------------------------------------------
    tcase("bt-tab-no-keep-tabs", [link("Open tab one"), tabs("list"), tabs("switch", "t2"), tabs("close")],
          "a session that keeps no tabs closes its popups (`opened_pages` row `closed`, no tab) and refuses `list`, `switch` and `close` "
          "by name (`refused:no-tabs`)", keep_tabs=None)
    tcase("bt-tab-unknown-tab", TWO + [tabs("switch", "t99"), tabs("switch", "t0"), tabs("switch", "main"), tabs("switch", "TOP"),
                                       tabs("switch", "../x"), tabs("close", "t99"), tabs("close", "0123456789ABCDEF0123456789ABCDEF"),
                                       tabs("list")],
          "an unknown tab, a Chrome-shaped target id and path-like text are each `refused:no-such-tab` naming the tabs there are, "
          "and nothing is closed (three tabs remain)")
    tcase("bt-tab-switch-while-dialog-held", TWO + [button("Confirm"), tabs("switch", "t2"), tabs("close", "t2"), tabs("list"),
                                                    act(verb="dialog", value="dismiss"), tabs("switch", "t2")],
          "a switch or a close while a dialog is held is `refused:dialog-open` and changes nothing; the list still answers (active t1, "
          "three tabs); after the dialog is dismissed the switch works")
    mcp("bt-tab-device-refuses-keep-tabs", OWNER, [tool("iris_open", {"url": "http://127.0.0.1:1/x", "keep_tabs": True, "device": "iphone-se"}),
                                                   tool("iris_sessions", {})],
        "`iris_open` with `keep_tabs` and a device is `refused:keep-tabs` with no session (a popup under a device runs as a desktop: the "
        "premise measured in the test's own class), and the registry holds none", "tabs", env=ENV_B, needs=["browser"], timeout_s=60)
    cli("bt-tab-cli-device-refuses-keep-tabs", "P8-34", ["session", "open", "--url", "http://127.0.0.1:1/x", "--keep-open", "--keep-tabs",
                                                         "--device", "iphone-se", "--json"],
        "the CLI face refuses `--keep-tabs` with a device the same way: `refused:keep-tabs`, exit 1", "tabs", env=ENV_B, needs=["browser"], timeout_s=60)
    cli("bt-tab-cli-record-refuses-keep-tabs", "P8-44", ["record", "does-not-matter.json", "--keep-tabs", "--json"],
        "`record --keep-tabs` is `refused:keep-tabs` by name (a take films ONE page), exit 1, before anything is opened", "record")
    cli("bt-tab-cli-no-such-session", "P8-37", ["tabs", "--session", "s99999", "--json"],
        "`tabs` on a session that does not exist is `no-such-session`, exit 1", "tabs")
    mcp("bt-tab-mcp-string-false", OWNER, [opened("$FIXTURE_URL/tabs.html", keep_tabs="false"), closed()],
        "`keep_tabs` given as the TEXT `false` does not turn tabs on: the session opens with `keep_tabs` false", "tabs", env=ENV_B,
        session_rules=True, needs=["browser"], fixture=FX, timeout_s=90)
    mcp("bt-tab-mcp-bad-arguments", OWNER, [tool("iris_tabs", {"session": "s1", "action": "open"}),
                                            tool("iris_tabs", {"session": "s1", "frame": "x"}),
                                            tool("iris_tabs", {"session": "s1", "action": "switch", "tab": "--json"}),
                                            tool("iris_tabs", {"session": "s1", "action": "switch"})],
        "the `iris_tabs` argument door: an action outside the enum is `not a known action`, an extra argument `takes no argument`, a "
        "flag-shaped tab and a switch with no tab are each refused", "tabs", env=ENV_NB)


_build()

# --- what became what -----------------------------------------------------------------------------------------------------------------------
D = P + "TestTheDoneWhen::"
case(D + "two_blank_links_make_three_tabs_with_their_opener", "bt-tab-three-tabs", note="the page-target count (`pages()`, Chrome's own list) is the list's count")
case(D + "the_act_that_opened_a_tab_names_it_and_does_not_follow_it", "bt-tab-three-tabs", note="the session title read back is not at the boundary; the list's active tab (t1) after the act is")
case(D + "a_switch_shows_the_second_page_an_act_works_and_an_old_ref_is_refused", "bt-tab-switch-act-stale")
case(D + "the_former_tab_stays_open_and_is_driven_again_by_a_switch_back", "bt-tab-switch-back")
case(D + "closing_the_current_tab_returns_to_its_opener_and_the_last_tab_is_refused", "bt-tab-close-current-returns-to-opener")
case(D + "closing_a_background_tab_leaves_the_current_page_alone", "bt-tab-close-background")
case(D + "closing_the_current_tab_without_an_opener_goes_to_the_first_remaining", "bt-tab-close-no-opener")
case(D + "closing_the_session_ends_every_tab_with_it", "bt-tab-close-session-registry-empty",
     note="`procs.is_alive` and the process group are not at the boundary; the registry empty after the close is")
R = P + "TestWhatASwitchRebinds::"
drop(R + "the_isolated_world_and_the_frame_are_the_new_pages", "white-box",
     "reads `Browser._top_frame` and `_worlds`; the same fact at the boundary (the new page's title and heading are what a probe reads) is `observe` after the switch in `bt-tab-switch-act-stale`")
drop(R + "the_network_idle_tracker_is_off_and_turns_on_in_the_new_session", "timing",
     "asserts `network_armed` and `_inflight` (private) and that `wait --until network-idle` works on the new page; the wait's reason carries `no request has been in flight for N ms` and N moved by a millisecond between two runs of one case (241 and 242), so NO case holds it: it was never committed as a case, nothing is quarantined for it, and no allowed difference or documented bound covers a count that moves by a millisecond. The `wait --until network-idle` half is NOT HELD; `network_ok` on the new page is `bt-tab-switch-network`")
drop(R + "the_network_evidence_is_the_new_pages_not_the_old_ones", "white-box",
     "reads `Browser.events()`, the raw CDP event buffer; what the evidence is FOR (`console_clean`, `network_ok` on the new page) is `bt-tab-switch-load-throw`, `bt-tab-former-late-error` and `bt-tab-switch-network`")
case(R + "a_console_error_in_the_new_tab_is_the_new_steps", "bt-tab-switch-console-error")
case(R + "a_tab_that_threw_while_loading_is_not_clean_after_the_switch", "bt-tab-switch-load-throw", note="the `Runtime.exceptionThrown` event read is private; the check's answer is the case")
case(R + "the_replay_is_attributed_to_the_tab_it_came_from", "bt-tab-switch-load-throw", note="the per-event `sessionId` is private; that the opener's errors are not the new tab's evidence is the check's answer")
case(R + "a_former_tabs_error_after_the_switch_is_not_the_new_tabs", "bt-tab-former-late-error")
case(R + "a_dialog_in_the_new_tab_is_held_and_answered_there", "bt-tab-switch-dialog")
case(R + "a_popup_the_new_tab_opens_is_that_tabs_child", "bt-tab-nested-popup")
drop(R + "the_refs_pointer_and_last_observation_are_the_former_pages", "white-box",
     "reads `Session.refs.generation`, `last_nodes` and `pointer.position`; the boundary form of a retired ref table is the stale ref in `bt-tab-switch-act-stale`")
case(R + "a_switch_waits_for_a_tab_that_is_still_loading_and_says_so", "bt-tab-switch-waits-for-load", note="the test also asserts the switch took over 0.4 s: a duration, held by the `loaded` flag and the Arrived button, not by a floor")
case(R + "a_switch_to_the_current_tab_changes_nothing_and_keeps_the_refs", "bt-tab-switch-current-keeps-refs")
drop(R + "events_of_the_detached_session_are_dropped_not_read_as_the_new_page", "white-box",
     "calls `Browser._from_dead_session` and reads `_dead_sessions` directly")
G = P + "TestASwitchReadsTheTabsOwnGeometryAndUrl::"
case(G + "a_sized_popup_is_read_at_its_own_window_and_scale", "bt-tab-sized-popup", note="`innerWidth` and `effect.scale_of` are internal; `look`'s dpr and boxes are the read at the boundary")
case(G + "switching_back_restores_the_first_pages_window", "bt-tab-sized-popup")
case(G + "look_places_its_boxes_at_the_tabs_scale", "bt-tab-sized-popup")
drop(G + "contrast_measures_a_node_of_the_sized_tab", "white-box",
     "calls `contrast.read(browser, png)` on a hand-taken screenshot; contrast is an arm of `shoot`, not a call on a live session, so the live-session boundary has no contrast read")
case(G + "the_session_url_is_the_new_tabs_after_a_switch_and_back_after_a_switch_back", "bt-tab-session-url", note="`Session.url` is private; `snap` labels its result with it")
case(G + "network_ok_is_scoped_to_the_tab_the_session_is_on", "bt-tab-switch-network", note="PARTLY: the test arms the network watch by hand (`netwatch.arm`) before the Fetch, which no tool does; the case holds the unarmed answer (0 in-scope requests), not the scoped read of the 700 ms request")
B = P + "TestABackgroundTabsDialogIsNeverSilentlyAnswered::"
case(B + "a_confirm_at_load_is_held_not_answered_and_the_answer_is_the_callers", "bt-tab-bg-confirm-dismiss")
case(B + "a_confirm_accepted_by_the_caller_reaches_the_page_as_true", "bt-tab-bg-confirm-accept")
case(B + "a_prompt_at_load_is_held_and_answered_by_the_caller", "bt-tab-bg-prompt")
case(B + "an_alert_at_load_is_acknowledged_and_named_like_the_page_iris_drives", "bt-tab-bg-alert")
case(B + "a_confirm_a_kept_tab_raises_later_on_a_timer_is_held_in_the_background", "bt-tab-bg-late-confirm")
case(B + "a_beforeunload_armed_tab_is_closed_by_iris_and_the_close_does_not_stall", "bt-tab-bg-beforeunload", note="Chrome's own page count after the close is not read; the list is")
dup(B + "the_dialog_log_of_the_page_iris_drives_is_untouched_by_a_tabs_dialog", "bt-tab-bg-confirm-dismiss",
    note="`Browser.dialog_log` and `pending_dialog` are private; the boundary form is that the opener's act answers show no `dialog_open` and `observe` is refused only AFTER the switch")
dup(B + "a_tab_that_raises_no_dialog_is_kept_and_watched", "bt-tab-three-tabs",
    note="the `opened_pages` row of a plain link has no `dialog` key; `Browser.tab_watch` is private")
drop(B + "the_automatic_attach_is_off_again_when_the_step_returns", "white-box",
     "reads `Browser.tab_watching`; why it matters (a popup opened between calls must not freeze the opener) is NOT HELD by any case: see the timer-popup drop and the 10 ms spam drop below, neither of which became a case")
drop(B + "a_popup_a_timer_opens_between_calls_does_not_freeze_the_opener", "timing",
     "the popup opens 150 ms after the click that armed the timer, which is INSIDE the act's own watch window in some runs and outside it in others, so the act's `opened_pages` holds the row (with a title that is null or text depending on the parse) or does not: a race between two real clocks that a golden of one answer cannot hold, so no case was committed and nothing is quarantined (a quarantine entry needs a committed case and a measured flake of it, and neither exists). NOT HELD by any case, and so is the freeze it guards (the 10 ms spam test dropped below for the same race)")
case(B + "a_switch_hands_the_tab_to_the_session_and_watches_the_one_it_left", "bt-tab-switch-dialog", note="`tab_watch` membership is private; the tab the session drives holding its own dialog is `dialog_open`")
case(B + "a_tab_dialog_message_is_scrubbed_of_a_typed_credential", "bt-tab-bg-dialog-message-scrubbed")
case(B + "the_session_still_closes_cleanly_with_a_dialog_held_in_a_background_tab", "bt-tab-bg-held-then-close-session")
Q = P + "TestAPromotedTabIsTheSessionsOwnPageNotAWatchedOne::"
case(Q + "a_promoted_tab_answers_runtime_evaluate_and_its_errors_count", "bt-tab-promoted-errors-count", note="`Browser._session` and `tab_watch` membership are private; that the promoted tab's errors count is `console_clean`")
case(Q + "a_plain_switch_to_the_same_kind_of_tab_counts_its_errors_too", "bt-tab-promoted-errors-count")
S = P + "TestAPopupPausedWhenAutoAttachGoesOffIsStillResumed::"
drop(S + "a_10ms_popup_spam_never_freezes_the_opener_in_ten_trials", "timing",
     "a race counted over ten trials (3 of 10 froze before the fix); the second act's accepted states are a SET (acted, intercepted, moved-under-cursor), which a golden of one answer cannot hold, and the verdict of each trial is the timing of a 10 ms popup loop")
drop(S + "auto_attach_switched_off_while_a_popup_is_paused_leaves_no_frozen_opener", "white-box",
     "calls `Browser.watch_tabs(True/False)` and reads `_paused`: the browser-level auto-attach is internal and no tool switches it")
drop(S + "the_idle_tick_resumes_a_popup_it_finds_paused", "white-box",
     "calls `Browser.watch_tabs` and `session.service_sessions()` directly; the idle tick is internal")
X = P + "TestATypedCredentialNeverReachesIrisTabs::"
case(X + "the_popup_url_and_title_are_scrubbed_in_list_switch_and_the_act_result", "bt-tab-bg-dialog-message-scrubbed",
     note="the same fact for a dialog message; the popup URL and title of `Echo popup` are scrubbed by the same door (the test also reads `Session.steps`, a private)")
drop(X + "without_a_typed_credential_the_title_is_reported_as_the_page_wrote_it", "needs-fixture",
     "opens `/echo.html?q=visible-title` through `Browser.evaluate`; the only click that reaches `/echo.html` reads a PASSWORD field, whose value is a typed credential, so no boundary case can show a title the page wrote with a visible query")
F = P + "TestAFlowRecordedAcrossATabSwitchEndsAtTheSwitch::"
case(F + "the_saved_flow_replays_only_the_steps_before_the_switch", "bt-tab-flow-ends-at-switch")
case(F + "the_header_records_the_viewport_the_saved_steps_ran_in_not_the_switched_tabs", "bt-tab-flow-header-viewport")
C = P + "TestTheCapAndTheSchemes::"
case(C + "twenty_popups_leave_eight_tabs_and_the_rest_closed", "bt-tab-twenty-popups-cap")
case(C + "a_blob_popup_is_closed_and_never_a_tab", "bt-tab-blob-popup")
case(C + "a_file_popup_creates_nothing", "bt-tab-file-popup")
drop(C + "a_tab_a_timer_opened_between_acts_is_found_by_the_listing", "timing",
     "opens the timer popup through `Browser.evaluate` between calls; the page's own `Later` button does the same but races the next act's watch window (see the timer test above), so no case was committed and nothing is quarantined: NOT HELD by any case")

T = P + "TestTheRefusals::"
case(T + "a_session_that_keeps_no_tabs_closes_its_popups_and_refuses_the_verbs_by_name", "bt-tab-no-keep-tabs")
case(T + "an_unknown_tab_is_refused_by_name_and_names_the_tabs_there_are", "bt-tab-unknown-tab")
case(T + "a_chrome_target_id_is_not_a_tab_id", "bt-tab-unknown-tab", note="the test uses a real target id (run-specific); the case uses a Chrome-shaped one, refused by the same rule")
case(T + "a_switch_while_a_dialog_is_held_is_refused_and_changes_nothing", "bt-tab-switch-while-dialog-held", note="the direct `tabs.switch` call under the CLI's is the same door")
drop(T + "a_navigation_in_flight_is_refused_as_busy", "white-box",
     "sets `Browser._pending_nav` by hand and calls `tabs.switch` and `tabs.close`; a navigation in flight that spans two tool calls cannot be made at the boundary")
drop(T + "the_current_page_closing_itself_is_named_and_a_switch_recovers", "needs-fixture",
     "closes the CURRENT page with `Browser.evaluate('window.close()')`; the popup server has no tab page that closes itself while the session drives it (its self-closing page is a popup closed before any switch)")
case(T + "record_refuses_keep_tabs_by_name", "bt-tab-cli-record-refuses-keep-tabs")
case(T + "verbs_on_a_session_that_does_not_exist", "bt-tab-cli-no-such-session")
H = P + "TestBothFaces::"
case(H + "iris_open_keep_tabs_then_iris_tabs_list_switch_close", "bt-tab-three-tabs", "bt-tab-close-current-returns-to-opener",
     note="the MCP half; the test's second half (the CLI `tabs` answer equal to the MCP one) needs a session across a process, refused:not-live-here, so it is not a case")
case(H + "a_string_false_does_not_turn_keep_tabs_on", "bt-tab-mcp-string-false")
case(H + "the_schema_is_closed_and_the_vocabulary_is_an_enum", "bt-tab-mcp-bad-arguments", note="the `tools/list` entry (closed schema, enum, no readOnlyHint) is held by the P8-07 `tools/list` golden")
case(H + "both_faces_refuse_a_device_with_keep_tabs", "bt-tab-device-refuses-keep-tabs", "bt-tab-cli-device-refuses-keep-tabs")
