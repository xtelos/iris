"""P8-30: what became of the 58 verb-shaped fixture tests the P8-12 ledger left pending under P8-30.

`verb_ledger.py` gave a test with no `ritual.verify` call of its own (it drives a verb through a class helper the extractor does not follow) the fallback owner P8-30
and the tag `shoot-default`, and gave a test whose call needs a flag `shoot` has no spelling for the same pair: a placeholder for "nobody has looked", not a
decision. A row cannot close with a pending test (`verb_ledger.owner_problems`), so P8-30 read each of the 58 (what it drives, and whether the CLI spells it) and
this module is the answer, in two tables the ledger reads:

  HAND   two tests ARE `shoot` behaviours this row ports (native flags only) whose page the automatic translation could not serve (a redirect, a page that
         dies on the second mount). Each has a case written here, RECORDED from the frozen `bin/iris` like every other (`record --id`), and the ledger credits the
         test with it only while the golden reads the verdict the test's own process read (`verb_ledger` checks it; a case that reads another is `white-box`).
  MOVES  the other 56 drive a verb or a flag a later row owns (`session open`, `record`, `observe`, `act`, `check`, a flow, a sign-in, a profile's `verify`, the live
         take, `--stay`, a per-call viewport): each moves FORWARD BY NAME to the row that ports that verb, with the tag that row lists (C-16). Nothing is dropped:
         the obligation stays pending, counted, with its new owner, and that row cannot close until the test is a case or a written drop.

`--stay` has no row of its own in the map: a profile's `stay` and `verify --stay` are P8-32's. P8-30's native `shoot` handed a `--stay` run whole to the Python, so the
four tests that use it moved to P8-32; P8-32 slice C then ported `--stay` and the arm (`unverified:moved`, `shoot::NATIVE_FLAGS`), and the seven tests the row held (the four
`--stay` ones, the wide-by-design frame and the two `optional_requests` ones) are `HAND` entries below, credited with cases recorded from the frozen Python (`st9_c32.py`).
So of the 58, nine are hand cases now (two of P8-30, seven of P8-32) and 49 are `MOVES` owed to their named rows.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B

#: test id -> (case id, owner) the test is credited with. The verdict the case's golden reads must be one the test's own `ritual.verify` calls read.
HAND = {
    # P8-32 slice C: the seven tests the row held, each now a case recorded from the frozen Python (`st9_c32.py`) or several. A hand case stands for EVERY call of its test and is credited
    # only while its golden reads a verdict the test's own process read.
    "tests.test_frames_real.TestOverflowInAFrame.test_a_page_declared_wide_by_design_is_not_failed_for_its_frame": [("st-c32-verify-wide-by-design-frame-passes", "P8-32")],
    "tests.test_ritual.TestOptionalRequestsEndToEnd.test_declared_the_same_page_passes_and_says_what_was_waived": [("st-c32-verify-optional-declared-passes-and-says", "P8-32")],
    "tests.test_ritual.TestOptionalRequestsEndToEnd.test_undeclared_the_missing_asset_fails_the_run": [("st-c32-verify-optional-undeclared-fails-network", "P8-32")],
    "tests.test_moved.TestAgainstTheRealBinary.test_a_client_side_move_is_read_the_same_way": [("st-c32-shoot-stay-client-side-move", "P8-32")],
    "tests.test_moved.TestAgainstTheRealBinary.test_a_move_a_healthy_site_makes_is_not_a_move_under_stay": [
        ("st-c32-shoot-stay-not-a-move-slash-added", "P8-32"), ("st-c32-shoot-stay-not-a-move-slash-removed", "P8-32"), ("st-c32-shoot-stay-not-a-move-index-html", "P8-32"),
        ("st-c32-shoot-stay-not-a-move-client-slash", "P8-32")],
    "tests.test_moved.TestAgainstTheRealBinary.test_a_withdrawn_status_and_a_move_under_stay_say_each_thing_once": [("st-c32-shoot-stay-withdrawn-status-and-move", "P8-32")],
    "tests.test_moved.TestAgainstTheRealBinary.test_the_same_run_under_stay_reads_unverified_and_still_has_the_field": [("st-c32-shoot-stay-server-redirect-to-sign-in", "P8-32")],
    "tests.test_moved.TestAgainstTheRealBinary.test_another_origin_reads_elsewhere_and_names_the_final_url": [("st-vp-moved-another-origin-reads-elsewhere", "P8-30")],
    "tests.test_ritual.TestRitualAgainstRealBrowser.test_bounce_detects_a_genuine_remount_failure_end_to_end": [("st-vp-bounce-a-page-that-dies-on-remount", "P8-30")],
    # P8-39: the two `--after` tests, each a case recorded from the frozen Python (`st4_seam.py`, tag `flow-run`)
    "tests.test_dialogs.TestEveryOneShotDoorAnswersInsteadOfHanging.test_an_after_flow_whose_click_raises_a_confirm_reads_unverified_naming_it": [("st-cli-verify-an-after-flow-whose-click-raises-a-confirm", "P8-39")],
    "tests.test_ready_real.TestVerifyOnARealPage.test_a_flow_that_never_opened_its_state_skips_the_wait_and_says_why": [("st-cli-verify-an-unopened-flow-skips-the-ready-wait", "P8-39")],
}

_RECORD = "drives `recorder.record` (`iris record`, a take, which P8-44 ports)"
_PROFILE = "needs a profile's field (a seeded profile file read by `iris verify <profile>`, which P8-32 flips): `shoot` has no flag for it"
_STAY = ("`--stay` is a flag the native `shoot` hands whole to the Python (`shoot::NATIVE_FLAGS`; a profile's `stay` and `verify --stay` are P8-32's), and the arm it "
         "reads, `unverified:moved`, is owed there")
_LOGIN = "needs a profile's sign-in (`login`, `login_url`: a profile and a credentials file, a flow typed into the page), which `shoot` has no flag for: P8-39 ports the sign-in"
_AFTER = "needs `--after` (a saved flow run before the capture), a flag of `verify` and not of `shoot`: P8-39 ports flows"
_ACT = "drives `actions.act` (`iris act`, which P8-36 ports)"

#: test id -> (owner, tag, why). Every pair is on a `Cases:` line of the owner's row in docs/phase8/SESSION-MAP.md (`verb_ledger.owner_problems` checks it), and the test
#: id must still be one the ledger would otherwise leave pending under P8-30 (`verb_ledger.build` refuses a stale entry).
_T = "tests.test_"
#: P8-33: a test that cannot be a CASE of any row, with the kind and the reason (the ledger reads this table as it reads `HAND` and `MOVES`: a drop is WRITTEN, never silent).
DROPS = {
    _T + "viewport_real.TestASessionOpenedAsADeviceIsPutBackToThatDevice.test_the_pixel_scale_under_a_device_override_is_still_right": (
        "needs-fixture",
        "the pixel scale under a per-call viewport in a session opened as a device exists only INSIDE a held session (`snap`, `baseline --session` and `act --at` refuse from "
        "outside the process that holds the CDP pipe), and no CLI invocation can hold one: a CLI case cannot say it. What holds it instead: the MCP-face contract cases "
        "`bt-vp-device-comes-back` and `bt-vp-pixel-phone-comes-back-with-its-ratio` (owner P8-40, tag `snap`, recorded from the frozen Python; P8-40 replays them against the Rust "
        "server), and in THIS row cargo tests on the real browser: `rust/crates/iris-ritual/tests/emulation_real.rs` "
        "(`scale_of_is_the_pictures_width_over_the_window_times_the_page_scale_and_never_asks_the_page`: 1179 px wide at 393 x 3, a scale of 1.2 and not 3, and a page that "
        "redefines `devicePixelRatio` moves nothing; `a_per_call_viewport_is_read_back_held_to_its_pictures_size_and_taken_out_on_every_way_out`: on a phone the override keeps "
        "`mobile: true` and is put back to THAT phone, never cleared)"),
}

#: P8-34: the eight tests that drive `session.open_session` through the library and read the session's own record and handle. Each is a WRITTEN drop (a test whose facts live inside a held session
#: cannot be a CLI case: no CLI invocation can hold one past its own process, T-25), and the reason says what holds the fact instead: the OPEN RESULT as a `--keep-open` case recorded from the frozen
#: Python (`st11_p834.py`), and the record, the listing row and the live handle as cargo tests on the real browser (`iris-ritual/tests/sessions_real.rs`, `iris/tests/session_interop.rs`).
_HELD = ("exists inside a held session (its record, its listing row and its live handle belong to the process holding the CDP pipe, T-25), so a CLI case can say only what `session open` ANSWERS: ")
DROPS.update({
    _T + "allow_host.TestSessionOnTheRealBinary.test_a_listed_host_loads_and_the_session_records_and_names_the_widening": ("needs-fixture", _HELD +
        "the answer is the case `st-c34-keep-open-allow-host-widens-and-says-so` (`allow_hosts`, the resolver rule, `isolation`, the WIDENED reason, exit 0). The page the listed host loads and the "
        "record, the row and `Session.allow_hosts` are held by `sessions_real.rs` (`a_held_open_writes_the_pythons_record_and_a_close_leaves_nothing` for the record's keys, and the `allow_hosts` "
        "key in its record, the row and `Session.allow_hosts` by `an_open_that_names_a_host_records_it_lists_it_and_the_blackhole_stays_on_for_everything_else`) and by `session_interop.rs`, which lists the record from the other implementation"),
    _T + "allow_host.TestSessionOnTheRealBinary.test_allow_all_hosts_wins_and_nothing_is_recorded_as_widened": ("needs-fixture", _HELD +
        "the answer is the case `st-c34-keep-open-allow-all-hosts-wins-and-says-moot` (`blackhole: false`, no resolver rule, the reason says the list was moot); the record carries no widening "
        "key (`an_open_that_names_a_host_records_it_lists_it_and_the_blackhole_stays_on_for_everything_else`, its allow-all half)"),
    _T + "allow_host.TestSessionOnTheRealBinary.test_the_default_session_records_no_key_and_lists_an_empty_list": ("needs-fixture", _HELD +
        "the answer is the case `st-c34-keep-open-the-default-names-no-widening`; the record has NO `allow_hosts` key and the listing row says `[]` (`a_held_open_writes_the_pythons_record_and_a_close_leaves_nothing` pins "
        "the exact key list of a default record)"),
    _T + "session_allow_all_hosts.TestTheRealBinary.test_the_default_session_cannot_reach_a_second_host": ("needs-fixture", _HELD +
        "whether the page reached a second host is read from inside the held browser (`evaluate`). What the open says of the policy is `st-c34-keep-open-the-default-names-no-widening`, and the "
        "blackhole itself is held where every one-shot's is: the launch flag (`--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`) the shoot cases read, and the browser's own refusal of a "
        "second host (`oneshot_real.rs`: `allow_all_hosts_omits_the_resolver_flag_and_the_default_blackholes_a_third_party`), and in a HELD session `sessions_real.rs` reads it "
        "from inside the browser (`an_open_that_names_a_host_records_it_lists_it_and_the_blackhole_stays_on_for_everything_else`)"),
    _T + "session_allow_all_hosts.TestTheRealBinary.test_the_flag_lets_the_session_load_it_and_says_so": ("needs-fixture", _HELD +
        "the answer is `st-c34-keep-open-allow-all-hosts-wins-and-says-moot` (`blackhole: false`, no rule); that the second host then loads is read from inside the held browser, and the launch "
        "carrying no resolver rule at all is the case's `resolver_rule: null`"),
    _T + "dialogs.TestASessionHoldsAConfirmForTheCaller.test_an_alert_on_load_opens_the_session_and_says_it_dismissed_it": ("needs-fixture", _HELD +
        "the answer is `st-c34-keep-open-an-alert-on-load-is-dismissed-and-said` (an alert is dismissed and said, `dialog_open` null) and, for the confirm the same test's class holds, "
        "`st-c34-keep-open-a-confirm-on-load-is-held-and-named`; that a held session refuses every verb while a confirm stands is `sessions_real.rs` "
        "(`a_held_session_holds_a_confirm_and_every_verb_refuses_while_it_stands`: `require_live`)"),
    _T + "moved_doors.TestARealSessionOpenSaysItMoved.test_a_session_opened_on_a_redirected_url_carries_moved_and_the_note": ("needs-fixture", _HELD +
        "the answer is `st-c34-keep-open-a-redirect-carries-moved-and-the-note` (`moved: {asked, ended}` and the unjudged note, `the session is on the page it ended on`)"),
    _T + "moved_doors.TestARealSessionOpenSaysItMoved.test_a_session_opened_where_it_was_asked_carries_none": ("needs-fixture", _HELD +
        "the answer is `st-c34-keep-open-where-it-was-asked-carries-no-moved` (`moved: null`, no note)"),
})

#: P8-35: the two `observe` listings of `tests.test_reach` this row owed. They make no `ritual.verify` call, so the ledger cannot credit a case to them by capture; each is a WRITTEN drop
#: naming the case that holds its facts (`st12_p835.py`, recorded from the frozen Python and replayed equal and stamped rust) and the cargo tests that hold the rest.
DROPS.update({
    _T + "reach.TestObserveNoLongerClaimsCompletenessOverThem.test_a_page_with_unaddressable_cards_is_NOT_observed": ("needs-fixture",
        "the test builds the page with `tests.fixture_proc.STATIC_FIXTURE` and reads `observe.observe` through the library, a call the boundary extractor does not follow. Its page and every "
        "assertion are the case `st-p35-observe-div-cards-are-not-observed` (`observed-partial`, `offtree_clickable` 2, the sentence `carry no role, tabindex or href` in the reason and the "
        "listing, `omitted` 0), recorded from the frozen Python and answered by Rust; the off-tree reading itself is held by `reach::tests` and `perceive_real.rs`"),
    _T + "reach.TestObserveNoLongerClaimsCompletenessOverThem.test_the_fixed_twin_is_observed": ("needs-fixture",
        "the test reads `observe.observe` through the library on a static page. Its page and every assertion are the case `st-p35-observe-the-fixed-twin-is-observed` (`observed`, "
        "`offtree_clickable` 0, no off-tree sentence, the three cards in the listing), the NEGATIVE CONTROL of the case above, recorded from the frozen Python and answered by Rust"),
})

#: P8-36: the three `tests.test_worlds_review` tests that drive `actions.act` with the `contextmenu` verb (the ledger's owed lines of P8-30). They need a held session (a ref from an observation, an act
#: over it: T-25), so no CLI case can say them, and each is a WRITTEN drop naming the cargo test that holds its facts on the real browser (`iris-ritual/tests/act_real.rs`,
#: `an_untrusted_contextmenu_does_not_arm_the_listener`: a page that swallows the real event reads `unverified:effect` with `iris_listener_ran` false, a page that also forges a prevented
#: `contextmenu` of its own arms nothing and is never `acted`, and a real page that takes the menu over reads `acted` with `default_prevented` true).
_CTX = ("needs-fixture", "drives `actions.act` with the `contextmenu` verb over a ref the test observed first, which exists only inside a held session (T-25, `act` refuses from outside the process that "
        "holds the CDP pipe), so a CLI case cannot say it; held on the real browser by the cargo test `an_untrusted_contextmenu_does_not_arm_the_listener` in `rust/crates/iris-ritual/tests/act_real.rs`, "
        "which drives the same three pages through the Rust verb table")
DROPS.update({
    _T + "worlds_review.TestAnUntrustedContextmenuDoesNotArmTheListener.test_a_page_that_swallows_the_real_event_is_unverified": _CTX,
    _T + "worlds_review.TestAnUntrustedContextmenuDoesNotArmTheListener.test_a_real_page_that_takes_the_menu_over_still_reads_it": _CTX,
    _T + "worlds_review.TestAnUntrustedContextmenuDoesNotArmTheListener.test_a_synthetic_prevented_event_does_not_make_it_acted": _CTX,
})

#: P8-37: the three `tests.test_wrapped_links` tests the P8-30 ledger owed this row (tag `check`). They drive `actions.check`, the ACTIONABILITY GATE (`act::gate::check`, ported by P8-36), over a
#: page loaded in a held browser and a ref observed from it, which exists only inside a held session (T-25): no CLI invocation holds one, so each is a WRITTEN drop. What holds the facts instead
#: is the cargo test file `rust/crates/iris-ritual/tests/gate_wrapped_links_real.rs`, which loads the SAME fixture pages (the Python's `PAGES`, byte for byte) on a real Chrome and holds BOTH
#: halves of each test: the Rust gate's verdict AND the Rust occlusion sweep's reading (`readings::occlusion_read`, `readings::occluded`, P8-32) over the same page, which is the agreement the
#: class is named for (review P8-37 LOW-2: the file first held the gate half only).
_WRAP = ("needs-fixture", "drives `actions.check` (the actionability gate) over a ref observed in a held browser, which exists only inside a held session (T-25), so a CLI case cannot say it; both "
         "halves are held on the real browser by the cargo test `%s` in `rust/crates/iris-ritual/tests/gate_wrapped_links_real.rs`: the Rust gate over the same fixture pages AND the Rust "
         "occlusion sweep (`occlusion.read` / `occlusion.occluded`) on the same page, asserted to agree as the Python test does")
DROPS.update({
    _T + "wrapped_links.TestTheGateAgreesWithTheSweepOnTheSamePage.test_RESIDUAL_a_link_wholly_under_a_sticky_header_is_refused_by_the_gate_wrapped_or_not": (
        _WRAP[0], _WRAP[1] % "residual_a_link_wholly_under_a_sticky_header_is_refused_by_the_gate_wrapped_or_not"),
    _T + "wrapped_links.TestTheGateAgreesWithTheSweepOnTheSamePage.test_a_clean_wrapped_link_is_actionable_at_a_point_INSIDE_a_line_box": (
        _WRAP[0], _WRAP[1] % "a_clean_wrapped_link_is_actionable_at_a_point_inside_a_line_box"),
    _T + "wrapped_links.TestTheGateAgreesWithTheSweepOnTheSamePage.test_where_the_sweep_finds_a_cover_the_gate_refuses_and_names_it": (
        _WRAP[0], _WRAP[1] % "where_every_line_is_covered_the_gate_refuses_and_names_a_point_inside_a_line_box"),
})

#: P8-39: the thirteen tests of the saved-flow and sign-in rows that no CLI invocation can say (a held session, or a profile that signs in, which only a remote profile did in the frozen Python). Each is a WRITTEN drop that
#: names what holds the fact instead and what it does not hold.
DROPS.update({
    _T + 'scrub_layers.TestTheCallersLocatorSurvivesFlowSave.test_a_button_named_like_the_typed_password_saves_and_replays': ("needs-fixture", "drives `iris act` and then `flow save` over a session, which exists only inside the process that holds its CDP pipe (T-25), so no CLI invocation can say it. What holds it instead: `rust/crates/iris-ritual/tests/flow_differential.rs` (`a session's log becomes a flow: every kind of step, refusal and skip`: `flow.save` over a session log, the saved file and its refusals EQUAL to the frozen Python's, key for key, the file's lines included). The one shape this test pins (a locator whose NAME equals the typed password survives the save) is NOT a separate case or scenario: it is a gap, named here."),
    _T + 'scrub_layers.TestTheCallersLocatorSurvivesFlowSave.test_a_profile_sign_in_then_steps_save_and_replay': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/flow_differential.rs` (`a sign-in signs in, and the credential is in no reason`, and the save scenario above) hold the sign-in and the save; the two together in one session are not one scenario."),
    _T + 'scrub_layers.TestTheCallersLocatorSurvivesFlowSave.test_a_role_list_is_saved_as_the_caller_wrote_it': ("needs-fixture", "drives `iris act` and then `flow save` over a session, which exists only inside the process that holds its CDP pipe (T-25), so no CLI invocation can say it. What holds it instead: `rust/crates/iris-ritual/tests/flow_differential.rs` (`a session's log becomes a flow: every kind of step, refusal and skip`: `flow.save` over a session log, the saved file and its refusals EQUAL to the frozen Python's, key for key, the file's lines included). The role LIST shape of a locator is held by the same scenario's `role` steps only to the extent that scenario writes one; a list spelled by the caller is not a separate scenario."),
    _T + 'signin.TestSigningIntoARealApp.test_a_credentials_entry_that_is_not_a_credential_is_a_refusal_not_an_exception': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/flow_differential.rs` (`a credential that is missing or malformed is a refusal and never an anonymous sign-in`, equal to the Python). One deviation is carried: an unreadable `credentials.json` is a traceback out of `verify` in the Python and a named refusal in the Rust."),
    _T + 'signin.TestSigningIntoARealApp.test_a_half_working_login_is_never_a_pass': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`a_wrong_password_is_unverified_login_and_the_page_that_echoes_it_leaks_nothing`, `a_403_to_an_anonymous_probe_outranks_a_failed_login_as_the_frozen_python_ranks_it`) and `judge_login_after.rs` (arm pair 6), with `rust/crates/iris-ritual/tests/flow_differential.rs` (`a replay stops at the step that did not work and never types the password after it`)."),
    _T + 'signin.TestSigningIntoARealApp.test_iris_goes_back_to_the_route_after_the_login_lands_elsewhere': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`a_sign_in_that_worked_judges_the_route_not_the_sign_in_page_and_withdraws_the_stale_status`: `final_url` is the route, the stale 403 preflight is withdrawn)."),
    _T + 'signin.TestSigningIntoARealApp.test_the_authenticated_page_is_what_gets_photographed': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`a_sign_in_that_worked_judges_the_route_not_the_sign_in_page_and_withdraws_the_stale_status`: a `pass` over the signed-in route, `login.state` `signed-in`). The PNG's pixels are not read by that test."),
    _T + 'signin.TestSigningIntoARealApp.test_the_password_appears_in_nothing_iris_hands_back_or_writes': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (the canary tests: the password, in every form `withhold.forms` lists, is absent from the whole result and the redaction mark is present, and the same tests FAIL with the door scrub removed, shown in a `bin/sweep-copy` mutant) and `rust/crates/iris-ritual/tests/flow_differential.rs` (the canary through every flow door). What it did NOT cover: a written file other than a saved flow (the sidecar), which no door of this row writes."),
    _T + 'signin.TestSigningIntoARealApp.test_the_routes_own_failed_request_survives_the_login_boundary': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`the_routes_own_failed_request_survives_the_login_boundary`: a `fail:network` naming the route's own failed request after a sign-in)."),
    _T + 'signin.TestSigningIntoARealApp.test_the_sign_in_pages_console_is_not_blamed_on_the_route': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`the_sign_in_pages_console_and_requests_are_filed_under_login_and_not_blamed_on_the_route`: the route is a `pass`, the sign-in page's console error stays readable under `login`)."),
    _T + 'verify_redaction.TestRitualVerifyScrubsTheWholeResult.test_a_signed_in_run_keeps_its_console_text_and_loses_only_the_password': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`a_dev_build_that_logs_its_own_payload_leaks_nothing_through_the_door`: the console line is kept and only the password is replaced)."),
    _T + 'verify_redaction.TestRitualVerifyScrubsTheWholeResult.test_every_leak_shape_through_ritual_verify': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (the canary is echoed into the console, the URL hash, an `alert`, the page text and a route console line, and read in four forms). The test's other shapes (a network URL query, a cookie) are NOT separate scenarios: a gap, named here."),
    _T + 'verify_redaction.TestRitualVerifyScrubsTheWholeResult.test_the_bounced_get_form_names_where_it_ended_without_the_password': ("needs-fixture", "needs a profile's sign-in, which no case here can drive. The test drives `ritual.verify(login=...)` through the library; a CLI case cannot say it. What holds it instead: `rust/crates/iris-ritual/tests/signin_verify_real.rs` (`final_url` and `moved.ended` read `.../login#[redacted]` in the wrong-password test: where the document ended is said, without the password)."),
})

#: P8-43: the eight pending `learn` tests of the P8-12 ledger. Each drives `learn.crawl`, `learn.measure` or `learn.mount_seconds` through the library; each is a WRITTEN drop that
#: names the contract case that says the same fact through the CLI (recorded from the frozen Python) and the cargo test that holds the Rust engine.
DROPS.update({
    _T + 'learn.TestAgainstTheRealBinary.test_a_KNOWN_mount_is_measured_from_the_frame_series': ("needs-fixture", "`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.measure` and reads a mount time from a known frame series. The CLI says the same fact through a real late-painting page: the case `st-cli-learn-a-late-paint-has-a-mount-and-a-verified-budget` (a page that paints at a known instant: a `settle` of twice the worst mount, rounded up, and the budget verified in a second browser), recorded from the frozen Python with the seconds masked by the one allowed difference `learn-seconds-in-notes-and-the-human-form`. What holds it in the Rust: `rust/crates/iris-ritual/src/learn.rs` (`the_budget_is_twice_the_worst_mount_rounded_up_and_nothing_for_no_mount`) and the real-browser `rust/crates/iris-ritual/tests/film_real.rs` (`a_film_started_first_and_navigated_from_inside_it_spans_the_load`: the film opened before the navigation spans the late paint; the Exact `settle` of the case above is what bounds the mount to (0.5, 1.0]). The test's frame-series double (a hand-made series with a chosen last change) is NOT a case: a gap, named here."),
    _T + 'learn.TestAgainstTheRealBinary.test_a_TRUNCATED_film_cannot_say_the_page_settled': ("needs-fixture", "`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. feeds `learn.mount_seconds` a hand-built TRUNCATED film (`dropped_frames > 0`), which no real page of a CLI case can produce on demand (the cap is hit only by a film of many frames). What holds it instead: `rust/crates/iris-ritual/src/learn.rs` (`a_truncated_film_cannot_say_the_page_settled`: no mount, a reason that says `truncated` and the dropped count, with the untruncated control reading the film's seconds; and `a_film_duration_iris_cannot_use_yields_no_mount_and_the_film_that_ran_beats_the_one_asked_for` for `nan`, `inf`, zero and a negative duration). No contract case holds it."),
    _T + 'learn.TestAgainstTheRealBinary.test_a_page_offering_NO_links_is_reported_not_passed_over': ("needs-fixture", '`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.crawl` for the page that offers no link. The CLI says it: the case `st-cli-learn-a-page-with-no-links-is-reported` (the start route alone, and the `unreachable` row that says the page offered no same-origin links, recorded from the frozen Python), with the human form in `st-cli-learn-the-human-form-prints-an-unreachable-line`. The Rust engine is held on the real browser by `rust/crates/iris-ritual/tests/learn_real.rs` (`a_page_offering_no_links_is_reported_not_passed_over`, with a control page that does offer links).'),
    _T + 'learn.TestAgainstTheRealBinary.test_a_page_that_NEVER_settles_has_no_mount_and_does_not_hang': ("needs-fixture", "`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.measure` on a page that repaints for ever. The CLI says it: the case `st-cli-learn-a-page-that-never-settles-has-no-mount` (a page that repaints every 60 ms: no mount, no `settle` line, a note that it was still repainting, exit 0 and no hang), recorded from the frozen Python with the seconds masked by `learn-seconds-in-notes-and-the-human-form`. What holds the bound in the Rust: `rust/crates/iris-ritual/tests/learn_real.rs` (`a_route_that_is_a_file_has_no_samples_and_says_why` for the sample count, and the wall clock below) and the case's own replay finishing inside the harness timeout."),
    _T + 'learn.TestAgainstTheRealBinary.test_the_crawl_finds_links_and_is_BOUNDED': ("needs-fixture", '`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.crawl` with a route cap. The CLI says both halves: the cases `st-cli-learn-the-crawl-follows-a-link-and-measures-each-route` (the links are routes) and `st-cli-learn-max-routes-bounds-the-crawl` (the cap), with `st-cli-learn-depth-zero-follows-nothing` for the depth, all recorded from the frozen Python. The Rust engine is held on the real browser by `rust/crates/iris-ritual/tests/learn_real.rs` (`the_crawl_finds_links_and_is_bounded`: the three links, the cap of two, and depth zero).'),
    _T + 'learn.TestAgainstTheRealBinary.test_the_crawl_respects_its_WALL_CLOCK': ("needs-fixture", "`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.crawl` with a deadline that has already passed, which is a timing a CLI case cannot arrange without a sleep (`--timeout` is a per-load bound, not the crawl's wall clock, and the CLI spells no other). What holds it instead: `rust/crates/iris-ritual/tests/learn_real.rs` (`the_crawl_respects_its_wall_clock`: an expired deadline leaves only the start route, with the control that follows when there is none, and the check removed from the crawl fails it, shown by a mutant). No contract case holds it."),
    _T + 'no_document_doors.TestLearnRefusesAFile.test_measure_reads_the_raw_navigations_answer': ("needs-fixture", "`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.measure` beside raw browser reads of the navigation's own answer. The CLI says it for the start url and for a route among the seeded ones: the cases `bt-nd-learn-refuses-a-file-start-url` (`refused:no-document`) and `st-cli-learn-a-file-among-the-seeded-routes-is-not-emitted` (a PDF route has no samples, is reported and is not emitted), recorded from the frozen Python. The Rust engine is held on the real browser by `rust/crates/iris-ritual/tests/learn_real.rs` (`a_route_that_is_a_file_has_no_samples_and_says_why`, with a page-route control) and `rust/crates/iris-ritual/tests/film_real.rs` (`a_raw_navigation_to_a_file_is_a_download_the_outcome_says_so`: the raw navigation's kept reply, which the unfixed Python threw away and so filmed `about:blank`)."),
    _T + 'target_policy.TestAgainstTheRealBinary.test_the_crawl_follows_a_same_origin_link_and_no_file_javascript_view_source_or_chrome_link': ("needs-fixture", '`learn` is a verb this row (P8-43) ports; its library entry points (`learn.crawl`, `learn.measure`, `learn.mount_seconds`) are driven here directly with a page and a wall clock a CLI invocation cannot hand them. drives `learn.crawl` beside raw browser reads on a page that links a file, `javascript:`, `view-source:` and `chrome:` url. The CLI says it: the case `st-cli-learn-only-same-origin-web-links-are-routes` (only the same-origin web link is a route), recorded from the frozen Python. The Rust engine is held on the real browser by `rust/crates/iris-ritual/tests/learn_real.rs` (`only_same_origin_web_links_are_routes`, which adds a foreign-origin link).'),
})

#: P8-44 stage 5: the two `rehearse` tests that hold a login. Each drives `recorder.record(login=profiles.Login(..), login_url=..)` through the library with a hand-built `Login` and a served page; a CLI
#: invocation reaches the same sign-in only through a SANDBOX COPY of the remote profile file `remote-demo` pinned to a loopback TLS fixture (`--repo remote-demo@p5`), so each is a WRITTEN drop that names the case
#: recorded from the frozen Python that says the same fact through that door, and the cargo tests that hold the Rust engine.
DROPS.update({
    _T + "rehearse.TestALoginIsDisclosed.test_the_sign_in_is_reported_and_the_password_is_not": ("needs-fixture", "drives `recorder.record(rehearse=True, login=profiles.Login(..))` with a hand-built `Login` and a served plain-http page, which the CLI cannot be handed (a profile's `login` rides only a sandbox copy of a remote profile, `--repo remote-demo@<sandbox>`, pinned to a loopback TLS fixture). The CLI says the same fact: the case `st-cli-record-rehearse-signs-in-first-and-says-so` (a rehearsal signs in first, the result carries `login` with state `signed-in`, the reason says `iris signed in first (see login)`, both steps resolve, and the password is in no stdout, file or timeline: `forbid` and the tree scan), recorded from the frozen Python. What holds the Rust engine: `rust/crates/iris-ritual/tests/take_real.rs` (`a_rehearsal_signs_in_first_and_reports_it_and_never_the_password`) and the unit tests of `rust/crates/iris-ritual/src/take_login.rs`."),
    _T + "rehearse.TestALoginIsDisclosed.test_a_login_that_cannot_run_still_refuses_before_the_screenplay": ("needs-fixture", "drives `recorder.record(rehearse=True, login=profiles.Login(cred='nope'))` with a hand-built `Login`, which the CLI cannot be handed (a profile's `login` rides only a sandbox copy of a remote profile pinned to a loopback TLS fixture). The CLI says the same fact: the case `st-cli-record-rehearse-no-credential-refuses-the-login` (the profile's credential key is absent from the credentials file: `refused:login`, no step dispatched, no password anywhere), recorded from the frozen Python. What holds the Rust engine: `rust/crates/iris-ritual/tests/take_real.rs` (`a_login_that_cannot_run_refuses_before_the_screenplay_and_dispatches_nothing`) and the unit tests of `rust/crates/iris-ritual/src/take_login.rs`."),
})

#: P8-46: the two `nav_entry` tests of the S5 review that no verb can be handed. `Browser.nav_entry` is the read a live take's camera makes of a tab it leaves and enters; the tests call it on the library's
#: browser, beside `Page.reload` and the deferral counters. The boundary form of what the camera does with it is the `live-tabs` case `bt-ls5-key-history-back-after-the-stick-lifted` (the shield's re-raise on a history
#: restore), and the read itself is a cargo test on the real browser in `real_tabs.rs`, each shown red under a mutant of the behaviour it holds.
DROPS.update({
    _T + "live_s5_review_real.TestTheNavigationEntryIsTheIdentityOfADocumentInHistory.test_a_reload_keeps_its_entry_and_an_unreadable_session_is_none_within_the_timeout": ("needs-fixture", "reads `Browser.nav_entry` through the library on a live browser, beside `Page.reload` and a session id Chrome does not have, which a CLI or MCP call cannot be handed (the entry is the read a live take's camera makes of a tab it leaves and enters: S5 review F1 and F2). The boundary form of what the camera does with it is the case `bt-ls5-key-history-back-after-the-stick-lifted`. What holds the Rust engine: `rust/crates/iris-cdp/tests/real_tabs.rs` (`nav_entry_a_reload_keeps_its_entry_in_a_new_document` and `nav_entry_an_unreadable_session_is_none_within_the_timeout`, the second also holding that a read given no time is not waited for and that a held dialog is refused at once with nothing sent)."),
    _T + "live_s5_review_real.TestTheNavigationEntryIsTheIdentityOfADocumentInHistory.test_the_read_replays_nothing_to_an_ordinary_reader_and_queues_what_it_did_not_ask_for": ("needs-fixture", "reads `Browser.nav_entry` and `Browser.defer_state` through the library on a live browser, the Python reader's deferral queue counters (`replayed_total`, `waiting`), which a CLI or MCP call cannot be handed. The Rust reader keeps no deferral queue (D-17: nothing is queued or replayed), so the counters have no Rust form; what a read must not do is held instead: it sends ONE command and takes nothing the page raised away from the evidence. The boundary form of the camera's use of the read is the case `bt-ls5-key-history-back-after-the-stick-lifted`. What holds the Rust engine: `rust/crates/iris-cdp/tests/real_tabs.rs` (`nav_entry_read_sends_one_command_and_leaves_the_pages_own_events_for_the_ordinary_reader`)."),
})

MOVES = {}

#: A page that renders on its first mount and is blank and throwing on every mount after (`sessionStorage` survives the bounce's trip to another document, which the
#: test's counting server did by request number): `tests.test_ritual._RemountServer`.
DIES = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{font:16px sans-serif;margin:8px}</style><h1 id=x>hello iris</h1>"
        "<p>Some real text, so the first mount clears the blank floor of a 300x200 window.</p>"
        "<script>if(sessionStorage.getItem('been')){document.body.innerHTML='';throw new Error('died on remount')}sessionStorage.setItem('been','1')</script>")


def build():
    import gen_state_cases as g
    rules = dict(g.RULES)
    rules["stdout**.backend_node_id"] = {"rule": "bind", "name": "node"}            # entry `bind-chrome-node-ids`
    rules["stdout.dialogs[*].at"] = {"rule": "range", "min": 1000000000}           # entry `range-dialog-clock`
    gsc.cli("st-vp-bounce-a-page-that-dies-on-remount", "P8-30", ["shoot", "$FIXTURE_URL/", "--json", "--window", "300x200", "--bounce"],
            "translated by hand from `test_ritual.TestRitualAgainstRealBrowser.test_bounce_detects_a_genuine_remount_failure_end_to_end` (the counting server of the test cannot be a static "
            "fixture): a page that renders on its first mount and is blank and throwing on every mount after reads `fail:remount` through `shoot --bounce`, the arm emitted end to end "
            "and not only reachable in `judge`", "bounce", env=ENV_B, needs=["browser"],
            fixture={"routes": {"/": {"status": 200, "content_type": "text/html", "body": DIES}}}, expect=rules, timeout_s=180)
    gsc.cli("st-vp-moved-another-origin-reads-elsewhere", "P8-30", ["shoot", "$FIXTURE_URL/to-localhost", "--json", "--allow-all-hosts"],
            "translated by hand from `test_moved.TestAgainstTheRealBinary.test_another_origin_reads_elsewhere_and_names_the_final_url` (the static pages of the automatic translation cannot "
            "redirect): `/to-localhost` of the redirect server answers a 302 to `localhost` on the same port, another ORIGIN, and with the blackhole off (`--allow-all-hosts`) Chrome really "
            "loads it, so the document ended elsewhere: `unverified:elsewhere`, naming the final url", "shoot-default", env=ENV_B, needs=["browser"],
            fixture={"server": "redirect"}, expect=rules, timeout_s=180)

#: P8-44 stage 4: the owed P8-30 take tests (`test_cursor_glide` x2, `test_film_not_lost`, `test_recorder_quality`, `test_variants` x2) and three more of the same two classes that the stage
#: gave a cargo test. Each is a WRITTEN drop: none of them can be a CLI case (a case compares what `iris record --json` PRINTS and the NAMES of the files it left, never a sidecar's
#: contents, a film's decoded frames, a browser factory or a stand-in), and the reason says what holds the property instead: a cargo test on the real browser in
#: `rust/crates/iris-ritual/tests/film_take_real.rs` (each drives `film_take::film` over a real Chrome, the compositor Chrome encodes in and the container reader of `mp4.rs`) or a unit test.
_FILM = "rust/crates/iris-ritual/tests/film_take_real.rs"
DROPS.update({
    _T + "cursor_glide.TestTheFilmShowsTheGlide.test_THE_FILMS_FRAMES_SHOW_MANY_CURSOR_POSITIONS_NOT_THREE": ("needs-fixture",
        "decodes the kept film's frames in a scratch Chrome with a page-side script that finds the cursor's centroid in each (a decoder the port must not author, I-9 and the asset rule), so no case can "
        "say it. What holds the property: the compositor's OWN receipt of how many distinct cursor positions it painted, the number the Python's own comment names (\"a glide drawn as a jump reads about "
        "3 here\"), read from the sidecar by the cargo test `a_glide_is_drawn_at_many_positions_and_the_sidecar_counts_them` in " + _FILM + " (three clicks over a 960x600 page: `positions_drawn` at least 30)"),
    _T + "cursor_glide.TestTheFilmShowsTheGlide.test_the_sidecar_says_how_many_positions_the_compositor_drew": ("needs-fixture",
        "reads `pointer.positions_drawn` and `pointer.glide_pushes` out of the SIDECAR, whose contents a case does not compare (a case reads stdout and the NAMES of the files left). Held by the cargo "
        "test `a_glide_is_drawn_at_many_positions_and_the_sidecar_counts_them` in " + _FILM + ", which parses the sidecar a native take wrote and asserts the same two numbers with the same bounds"),
    _T + "cursor_glide.TestTheFilmShowsTheGlide.test_A_DRAG_IS_DRAWN_AS_A_CARRY_NOT_A_JUMP_TOO": ("needs-fixture",
        "decodes the film's frames to count the positions past x=560 (a page-side decoder the port must not author). Held by the cargo test `a_drag_is_drawn_as_a_carry_and_not_a_jump` in " + _FILM + ": a click "
        "then a drag over the same page, both steps `acted`, and the compositor's own receipt `positions_drawn` at least 15 (a drag drawn as a jump reads about 3)"),
    _T + "film_not_lost.TestTheControlSeesDirectionMoveTheLedgerThroughThePagesClock.test_the_shipped_direction_does_not_move_the_ledger_on_a_page_with_a_clock": ("needs-fixture",
        "compares the ledgers of the shipped take with direction and of a control with it removed, patched in through the library on a page with a clock, and reads captions and zooms: direction's drawing "
        "half is P8-45's, and since its stage 2 the take draws both. What holds the property here is the pair of cargo tests in " + _FILM + ": "
        "`the_ledger_a_take_produces_is_the_rehearsals_and_direction_changes_nothing_on_a_page_with_a_clock` (a page whose counter changes every 50 ms; the take directed, the take with "
        "`--no-direction` and the rehearsal of the same screenplay read the same steps, states and verdict) and `a_captioned_zoomed_take_leaves_the_ledger_a_rehearsal_produces_on_a_page_with_a_clock` (the "
        "same three runs over a screenplay that carries a caption, a locator zoom, a `changed` zoom and two regions: the take draws all of them and the three ledgers are equal)"),
    _T + "recorder_quality.TestDpr2IsACaseOnTheTimeSensitiveControl.test_a_directed_dpr_2_take_leaves_the_ledger_a_dpr_1_take_produces": ("needs-fixture",
        "launches the take's browser at a device pixel ratio of 2 through the library's `browser_factory`, a door `iris record` has no flag for (`--dpr` belongs to `snap` and `baseline`), and the Rust take "
        "opens at ratio 1 only, so no CLI invocation can say it. What holds the property it names (the camera moves no step's state through the page's clock) is the cargo test "
        "`the_ledger_a_take_produces_is_the_rehearsals_and_direction_changes_nothing_on_a_page_with_a_clock` in " + _FILM + "; the ratio itself is the one the front never exposes, so it is a residual named in `docs/gotchas/recorder-film.md`"),
    _T + "recorder_quality.TestARealTakeReadsBackWhatTheRecorderDid.test_a_ceiling_ask_is_clamped_and_the_recorder_reads_the_clamp_back": ("needs-fixture",
        "reads the clamped bit rate and the recorder's read-back out of the library result, beside a `--bitrate` ask over the ceiling; the achieved rate is a run-size reading. Held by the cargo test "
        "`a_ceiling_ask_is_clamped_and_the_recorder_reads_the_clamp_back_even_with_no_file` in " + _FILM + ": `bitrate_requested` is 16000000, the clamp is said in `adjusted`, and the recorder's own setting is "
        "`recorder read-back`"),
    _T + "recorder_quality.TestARealTakeReadsBackWhatTheRecorderDid.test_no_file_still_reads_the_recorder_back": ("needs-fixture",
        "reads the recorder back out of the library result of a take with no file; the golden of `st-cli-record-no-out-keeps-no-file` (owner P8-44, recorded from the frozen Python, replayed equal and stamped `rust`) carries a `quality` block whose `avc_profile` is 66 from the "
        "`recorder mimeType read-back` and whose `video_bits_per_second` is 2500000 from the `recorder read-back`, with `container: null`: the no-file read-back; the same assertions hold in the cargo test "
        "`a_ceiling_ask_is_clamped_and_the_recorder_reads_the_clamp_back_even_with_no_file` in " + _FILM),
    _T + "variants.TestARealTakeShowsTheVariant.test_a_binary_that_ignores_the_emulation_says_read_back_false_and_names_it": ("needs-fixture",
        "runs the take on a browser class that ACKNOWLEDGES the emulation command and ignores it (`_DeafToEmulation`, a library `browser_factory`), which no CLI invocation can ask for. Held by the sentence "
        "and the read-back apart: `emulation::describe` is the clause the result's reason carries (unit test `a_variant_that_did_not_read_back_says_so_on_the_sentence_and_one_that_did_says_nothing` in "
        "`rust/crates/iris-ritual/src/emulation.rs`), `emulation::read_back` over a deaf page is `emulation_standin.rs` (P8-33), and the film's own colour is the case family `st-cli-record-rehearse-with-variant`"),
    _T + "variants.TestAVariantNeverSpendsTheStepsClock.test_a_busy_page_costs_the_ledger_nothing_and_the_variant_reads_unmeasured": ("timing",
        "a page that busy-loops its main thread for 30 s starting 1.5 s after load, read through a wall-clock bound (`time` minus `time`): a run-clock reading no case can pin exactly. Held on the real browser by "
        "the cargo test `a_busy_page_costs_the_ledger_nothing_and_the_variant_reads_unmeasured` in " + _FILM + " (the dark take's ledger equals the plain take's, `read_back` and `read` are null, the "
        "reason says `not measured`, and the dark take costs at most the two bounded calls more)"),
})


#: P8-45 stage 2: the three `regions_page` tests that read a control's rect through `regions.read_node` on the library's own door (a `RefTable` and a browser object, which no CLI spells). The
#: property each names (what a rect is cut by, and what refuses it) is held as a CASE through the door a take uses, a `rect_of` region over the same page, recorded from the frozen Python and replayed
#: equal and stamped `rust` (`st26_p845_captions.py`), so each is a written drop that names its case.
_REGION_PAGE = "(the page of `tests/test_regions_page.py` `SCROLLER`, a 1000x700 take that clicks one control and reads a region of another)"
DROPS.update({
    _T + "regions_page.TestARectIsCutByWhatClipsIt.test_a_control_half_inside_a_clipper_is_cut_and_says_so": ("needs-fixture",
        "calls `regions.read_node` with a `RefTable` and a browser object, a library door no CLI spells. The property (a control half inside an `overflow:hidden` box has a rect cut to what shows, `clipped` true, "
        "its uncut box beside it) is the case `st-cli-record-rect-of-a-control-half-inside-a-clipper` " + _REGION_PAGE + ": the region's rect reads `clipped: true`, height 15 against 24 uncut"),
    _T + "regions_page.TestARectIsCutByWhatClipsIt.test_a_controls_own_overflow_does_not_clip_its_own_border_box": ("needs-fixture",
        "calls `regions.read_node` on a library door no CLI spells. The property (a button's own `overflow:hidden` clips its content and not its border box, so the rect is the whole 120x40 box and not clipped) "
        "is the case `st-cli-record-rect-of-own-overflow-keeps-the-border-box` " + _REGION_PAGE),
    _T + "regions_page.TestARectIsCutByWhatClipsIt.test_a_located_control_scrolled_out_of_its_scroller_is_refused_too": ("needs-fixture",
        "calls `regions.read_node` on a library door no CLI spells. The property (a control scrolled out of its scroller is refused, `clipped away by a container that scrolls or hides its overflow`, never a ring on "
        "empty page) is the case `st-cli-record-rect-of-a-control-scrolled-out-of-its-scroller` " + _REGION_PAGE),
})


#: P8-45 stage 3 close-out: the four `test_timeline_take` tests that were moved here from P8-30. Each is a written drop. The three cases `st-cli-record-clock-page-ledger-*` (`st29_p845_ledger.py`, recorded
#: from the frozen Python) say the ledger and the timeline reads of a take on a page with a clock; the cargo tests are in `film_take_real.rs`.
_CLOCK_CASES = ("the cases `st-cli-record-clock-page-ledger-with-a-camera`, `st-cli-record-clock-page-ledger-no-direction` and `st-cli-record-clock-page-ledger-rehearsed` (owner P8-45, tag `timeline`, "
                "recorded from the frozen Python, replayed equal and stamped `rust`): one screenplay on the page of `tests/test_film_not_lost.py` whose `Confirm` exists for 5 s after `Open`, with a caption and two regions on each act, "
                "run with a camera, with `--no-direction` and rehearsed; each ledger prints `acted`, `acted`, `assert-ok`, and a take that spent the page's time on a read would print `fail:locator`")
DROPS.update({
    _T + "timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_a_chunked_take_hashes_what_the_spool_appended_and_what_the_write_out_added": ("needs-fixture",
        "reads the sidecar FILE a chunked take wrote and compares its `file.sha256` and the timeline's `film.sha256` with the SHA-256 of the film's bytes on disk: a case compares what `iris record --json` prints and the "
        "NAMES of the files left, never a sidecar's contents, and a film's hash is a different number on every encode (the case `st-cli-record-chunked-a-take-completes`, owner P8-44, recorded from the frozen Python, replayed equal and stamped `rust`, holds the chunked take's printed answer, "
        "with the result's `timeline.film.sha256` as any string). Held by the cargo test `a_chunked_take_spools_chunks_while_it_runs_and_the_film_that_lands_is_whole` in " + _FILM + ": it takes `--chunked`, "
        "asserts the spool wrote chunks mid-take, and since P8-45 asserts that the sidecar's `file.sha256`, the sidecar's `timeline.film.sha256` and the result's `timeline.film.sha256` are all the SHA-256 of the "
        "bytes at `--out`, then runs both validators over the sidecar with the film rehashed"),
    _T + "timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_no_direction_returns_a_timeline_with_regions_and_targets_and_no_captions": ("needs-fixture",
        "drives `recorder.record(direct=False)` through the library and reads the returned timeline's rows. The property (a `--no-direction` take still reads the acted element's rect and its regions, draws and "
        "claims no caption, carries the step's id, and the sidecar holds the schema) is said through the CLI by the cases `st-cli-record-rect-of-with-no-direction-still-reads` (a recorded take whose row 1 "
        "has a `target` with a rect and two regions with rects, `caption` null) and `st-cli-record-caption-with-no-direction` (`direction.on` false, no caption counted, the row's caption null), and the step ids "
        "by `st-cli-record-still-with-no-direction` (owner P8-45, recorded from the frozen Python, replayed equal and stamped `rust`). Held in Rust by the cargo test "
        "`a_take_with_no_direction_draws_nothing_and_still_reads_its_regions` in " + _FILM + " (the sidecar judged by BOTH validators)"),
    _T + "timeline_take.TestTheSameScreenplayWithoutACameraOrWithoutDirection.test_the_ledger_is_the_rehearsals_with_a_camera_and_without": ("needs-fixture",
        "takes one screenplay three times through the library (a camera, `direct=False`, `film=False`) and compares the three ledgers in one process: a case is ONE invocation, so the comparison is made across "
        "goldens. It is " + _CLOCK_CASES + ", and `tests.test_conformance_harness` `TestTheLedgerOfATakeIsTheRehearsals` reads the three goldens and asserts the three step lists are the same list. Held in Rust by the cargo tests "
        "`the_ledger_a_take_produces_is_the_rehearsals_and_direction_changes_nothing_on_a_page_with_a_clock` and `a_captioned_zoomed_take_leaves_the_ledger_a_rehearsal_produces_on_a_page_with_a_clock` in " + _FILM +
        ", which take the three runs in one process and compare them"),
    _T + "timeline_take.TestV05TheReadsDoNotMoveAPageThatHasAClock.test_the_shipped_reads_leave_the_ledger_a_rehearsal_produces": ("needs-fixture",
        "takes the same screenplay with a camera, with `direct=False` and rehearsed through the library, on a page whose `Confirm` exists for 5 s, and compares the three ledgers; it then reads the first row's rects. "
        "It is " + _CLOCK_CASES + ", and the goldens of the first two carry the rows' rects (row 1: the `target` and both regions have rects). The slow-read mutants of the same class (`test_the_control_goes_red_*`) "
        "patch `regions.read_node` and `regions.read_text` in the library (white-box controls of the frozen suite, not among the 808 verb-shaped tests of this ledger). Held in Rust by the cargo tests `the_ledger_a_take_produces_is_the_rehearsals_and_direction_changes_nothing_on_a_page_with_a_clock` and "
        "`a_captioned_zoomed_take_leaves_the_ledger_a_rehearsal_produces_on_a_page_with_a_clock` in " + _FILM + " and by the replay of the "
        "three cases through the front, which is the 5 s window on the Rust take"),
})
