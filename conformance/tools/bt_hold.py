"""P8-10 group 18: a held key and a long press (`tests/test_hold.py`, the real-binary classes).

The tests read `window.log` (every keydown, keyup, pointer event and click with `performance.now()`) through a raw evaluate and spy on or
make fail the browser's `call` / `pump`. Over the boundary the page is the witness: it writes a summary of the events it saw into a
`<div id=o>` (`SEQ keydown,repeat,keyup`, a flag for five or more repeats, a flag when the hold span lies inside the test's own bounds), and
`iris_check text` reads it. A fault the test injects with a mock (a `keyUp` that fails, a pump that raises) has no boundary form and is
dropped as white-box; a dialog the page raises, a flow file, a batch and the off-tree door are real and are cases. A hold's repeat count and
`held_for` are timings, bounded by `actions_hold.REPEAT_DELAY` (0.5 s) and `REPEAT_PERIOD` (1/30 s) in the entry `range-hold-measures`.
"""
from gen_boundary_cases import case, drop, dup
from gen_security_cases import tool
from bt_lib import act, check_text, flow_read, sess_case

OWNER = "P8-40"
H = "hold::"

_JS = """<script>
var log=[];var o=document.getElementById('o');
function show(){
  var seq=[];
  log.forEach(function(e){var s=(e.type=='keydown'&&e.repeat)?'repeat':e.type;
    if(%(rep)s||s!='repeat'){if(seq.length&&seq[seq.length-1]==s)return;seq.push(s)}});
  var kd=log.filter(function(e){return e.type=='keydown'}),ku=log.filter(function(e){return e.type=='keyup'});
  var pd=log.filter(function(e){return e.type=='pointerdown'}),pu=log.filter(function(e){return e.type=='pointerup'});
  var t=['SEQ',seq.length?seq.join(','):'none'];
  if(kd.filter(function(e){return e.repeat}).length>=5)t.push('REPEATS-GE-5');
  var a=ku.length?ku[0]:pu[0],b=kd.length?kd[0]:pd[0];
  if(a&&b&&%(lo)s>0){var s=(a.t-b.t)/1000;if(s>=%(lo)s&&s<=1.6)t.push('SPAN-OK')}
  if(document.getElementById('t')&&document.getElementById('t').value.length>3)t.push('LEN-GT-3');
  t.push('LAST-'+(log.length?log[log.length-1].type:'none'));
  o.textContent=t.join(' ')+(window.extra?window.extra():'');
}
['keydown','keyup','pointerdown','pointerup','click','contextmenu'].forEach(function(n){
  document.addEventListener(n,function(e){log.push({type:e.type,repeat:e.repeat===undefined?null:e.repeat,t:performance.now()});show();setTimeout(show,0)},true)});
show();
</script>"""


def logger(lo=0.0, rep=True, extra=""):
    return (("<script>" + extra + "</script>" if extra else "") + _JS) % {"lo": lo, "rep": "true" if rep else "false"}


def page(title, body, lo=0.0, rep=True, extra=""):
    return "<!doctype html><title>%s</title>%s<div id=o>SEQ</div>%s" % (title, body, logger(lo, rep, extra))


FORM = "<input id=t aria-label=Box><button id=b>Go</button>"
DIALOG_JS = ("<script>window.asked=0;document.getElementById('t').addEventListener('keydown',function(e){if(!e.repeat){asked++;confirm('Sure?')}});"
             "document.getElementById('b').addEventListener('pointerdown',function(){confirm('Really?')});</script>")
CONFIRM_JS = ("<script>window.keyups=0;window.clicks=0;document.getElementById('t').addEventListener('keyup',function(e){"
              "if(e.key==='Enter'){keyups++;confirm('Submit?')}});document.getElementById('b').addEventListener('click',function(){clicks++;confirm('Delete?')})</script>")
COUNTS = "window.extra=function(){return ' KEYUPS-'+(window.keyups||0)+' CLICKS-'+(window.clicks||0)}"

RULES = {"messages[*].payload.detail.repeats": {"rule": "range", "min": 0, "max": 14},
         "messages[*].payload.steps[*].detail.repeats": {"rule": "range", "min": 0, "max": 14},
         "messages[*].payload.detail.held_for": {"rule": "range", "min": 0, "max": 10},
         "messages[*].payload.steps[*].detail.held_for": {"rule": "range", "min": 0, "max": 10}}
PRESS = dict(verb="press", role="textbox", name="Box")


def hcase(slug, pages, steps, note, **kw):
    ex = dict(RULES)
    ex.update(kw.pop("expect", {}))
    return sess_case("bt-hold-" + slug, OWNER, "act", pages, steps, note, expect=ex, **kw)


def _build():
    hcase("key-sequence", {"index.html": page("hold", FORM, 0.85)},
          [act(**PRESS, value="ArrowDown", hold=0.9), check_text("SEQ keydown,repeat,keyup REPEATS-GE-5 SPAN-OK")],
          "a key held 0.9 s is one non-repeat keydown, repeats, then one keyup about the hold later (the page's own summary: `keydown,repeat,keyup`, "
          "five or more repeats, a span of 0.85 to 1.6 s) and the answer says `released` with `hold` 0.9 and the repeat count")
    hcase("short-hold-is-one-down-one-up", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="ArrowDown", hold=0.3), check_text("SEQ keydown,keyup")],
          "a hold shorter than the repeat delay is one keydown and one keyup (repeats 0)")
    hcase("held-character-types-per-repeat", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="q", hold=0.8), check_text("SEQ keydown,repeat,keyup REPEATS-GE-5 LEN-GT-3")],
          "a held character types once per repeat: more than three characters in the box after 0.8 s")
    hcase("default-press-carries-no-hold", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="ArrowDown"), check_text("SEQ keydown,keyup")],
          "a plain press is unchanged: `keydown`, `keyup` and no `hold` in the detail")
    hcase("hold-on-hover-is-refused", {"index.html": page("hold", FORM)},
          [act(verb="hover", role="button", name="Go", hold=1), check_text("SEQ none"), act(verb="click", role="button", name="Go")],
          "`hold` on a verb that cannot hold is `unverified:bad-value` and nothing is sent (the page saw no event), and the refusal is not logged "
          "as a step: the next click's `session_verdict` is not poisoned")
    hcase("bad-hold-values", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="a", hold=h) for h in (0, -1, 11, "abc")] + [check_text("SEQ none")],
          "a hold of 0, -1, 11 and a string is refused (the schema's range, `hold` named) and nothing is dispatched")
    hcase("hold-with-a-pixel-target-is-refused", {"index.html": page("hold", FORM)},
          [act(verb="click", at="10,10", hold=1), check_text("SEQ none")],
          "`hold` with a pixel target (`at`) is `unverified:bad-value` and the page saw nothing")
    nav = ("<!doctype html><title>nav</title><input id=t aria-label=Box>" + "<div id=o>SEQ</div>" + logger() +
           "<script>document.getElementById('t').addEventListener('keydown',function(e){if(!e.repeat)setTimeout(function(){location.href='/hold.html'},150)});</script>")
    hcase("navigation-mid-hold-releases-into-the-new-page", {"index.html": nav, "hold.html": page("hold", FORM)},
          [act(**PRESS, value="ArrowDown", hold=0.7), check_text("LAST-keyup")],
          "a navigation 150 ms into the hold: the answer is `acted` and the new document's last event is the keyup (the release went to the page "
          "that is there now; the held key's repeats follow it into that page)")
    hcase("confirm-from-the-held-key", {"index.html": page("dialog", FORM.replace(">Go<", ">Press me<") + DIALOG_JS)},
          [act(**PRESS, value="ArrowDown", hold=2), act(verb="dialog", value="accept"), act(verb="hover", role="button", name="Press me"),
           check_text("SEQ keydown,keyup")],
          "a confirm the first keydown raises: `unverified:dialog`, `dialog_open` a confirm, the key named STILL stuck (`stuck_key`) and the hold "
          "ended early (`held_for` under 2 s); after the answer the next verb releases it first (`released_stuck` ArrowDown) and the page saw "
          "one keyup")
    hcase("long-press-whose-click-raises-a-confirm", {"index.html": page("confirm", FORM.replace(">Go<", ">Delete<") + CONFIRM_JS, 0.0, True, COUNTS)},
          [act(verb="click", role="button", name="Delete"), act(verb="dialog", value="dismiss"),
           act(verb="click", role="button", name="Delete", hold=0.4), act(verb="dialog", value="dismiss"),
           check_text("SEQ pointerdown,pointerup,click,pointerdown,pointerup,click"), check_text("CLICKS-2"), act(verb="hover", role="button", name="Delete")],
          "a long press whose click raises a confirm reads like a plain click: both `acted`, `dialog_open` a confirm, no `stuck_button`, no STILL; "
          "after two rounds the page saw `pointerdown,pointerup,click` twice and two clicks; the next hover has no `released_stuck`")
    hcase("held-enter-keyup-raises-a-confirm", {"index.html": page("confirm", FORM.replace(">Go<", ">Delete<") + CONFIRM_JS, 0.0, True, COUNTS)},
          [act(**PRESS, value="Enter", hold=0.3), act(verb="dialog", value="dismiss")] +
          [act(verb="hover", role="button", name="Delete") for _ in range(3)] + [check_text("KEYUPS-1")],
          "a held Enter whose keyup raises a confirm is `unverified:dialog` with no `stuck_key` and no STILL; three later hovers have no "
          "`released_stuck` and the page's keyup handler ran once (`KEYUPS-1`)")
    hcase("held-character-into-a-password-field", {"index.html": page("secret", "<input id=t type=password aria-label=Secret>")},
          [act(verb="press", role="textbox", name="Secret", value="Q", hold=0.7)],
          "a held character into a password field is withheld as a press is: `acted`, `sensitive` true, and the answer carries no `Q` "
          "(read from the golden)")
    hcase("long-press-pointerdown-to-pointerup", {"index.html": page("hold", FORM, 0.75)},
          [act(verb="click", role="button", name="Go", hold=0.8), check_text("SEQ pointerdown,pointerup,click SPAN-OK")],
          "a long press: `pointerdown` to `pointerup` about the hold apart (0.75 to 1.6 s), the click follows, `hold` 0.8, `released` true, and "
          "the detail carries the landing gate's receipt (`received_by`)")
    hcase("confirm-on-pointerdown", {"index.html": page("dialog", FORM.replace(">Go<", ">Press me<") + DIALOG_JS)},
          [act(verb="click", role="button", name="Press me", hold=2), act(verb="dialog", value="dismiss"),
           act(verb="hover", role="button", name="Press me")],
          "a confirm on pointerdown: `unverified:dialog`, the button named stuck (`stuck_button` left, `NOT confirmed`), and after the answer the "
          "next verb releases it (`released_stuck` left)")
    fp, fr = flow_read("held.flow.json")
    hcase("session-step-saves-as-format-five", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="ArrowDown", hold=0.6), tool("iris_flow", {"session": "$sid", "action": "save", "path": "held.flow.json"})],
          "a held press is logged with its hold and the saved flow is format 5 with `hold` 0.6 on the step and nothing skipped (read back as JSON)",
          must=[fp], expect=fr)
    pp, pr = flow_read("plain.flow.json")
    hcase("session-without-hold-saves-format-three", {"index.html": page("hold", FORM)},
          [act(**PRESS, value="ArrowDown"), tool("iris_flow", {"session": "$sid", "action": "save", "path": "plain.flow.json"})],
          "a session with no hold saves format 3 and the step has no `hold` key", must=[pp], expect=pr)
    bp, br = flow_read("batch.flow.json")
    hcase("batch-step-holds-and-is-logged", {"index.html": page("hold", FORM, 0.0, False)},
          [act(steps=[dict(PRESS, value="ArrowDown", hold=0.6), {"verb": "click", "role": "button", "name": "Go", "hold": 0.4}]),
           check_text("SEQ keydown,keyup,pointerdown,pointerup,click"),
           tool("iris_flow", {"session": "$sid", "action": "save", "path": "batch.flow.json"})],
          "a batch step holds and is logged like a single act: both steps `acted`, the page saw the keyup and then the pointerup (repeats left out "
          "of the summary), and the saved flow carries holds 0.6 and 0.4", must=[bp], expect=br)
    off = ("<!doctype html><title>o</title><span class=dot style=\"display:inline-block;padding:8px;cursor:pointer\" "
           "onclick=\"window.n=(window.n||0)+1\">Tap</span><div id=o>SEQ</div>" + logger(0.65))
    hcase("offtree-act-holds", {"index.html": off},
          [act(offtree="span.dot", offtree_text="Tap", verb="click", hold=0.7), check_text("SEQ pointerdown,pointerup,click SPAN-OK")],
          "an off-tree act holds for real: `unverified:offtree`, `released` true and the page's pointerdown to pointerup span is at least 0.65 s")
    hcase("offtree-bad-hold-is-refused", {"index.html": off},
          [act(offtree="span.dot", verb="hover", hold=1), check_text("SEQ none")],
          "a hold on the off-tree door's hover is `unverified:bad-value` before the page is read (the page saw nothing)")


_build()

A = H + "TestAHeldKeyIsHeldLikeARealOne::"
case(A + "the_page_sees_one_keydown_then_repeats_then_one_keyup_about_the_hold_apart", "bt-hold-key-sequence",
     note="the first keydown is not a repeat and the rest are: the summary's `keydown,repeat,keyup` has one `keydown` then only repeats; the exact `repeats == len(downs) - 1` is the answer's own count, ranged")
case(A + "a_hold_shorter_than_the_repeat_delay_is_one_keydown_and_one_keyup", "bt-hold-short-hold-is-one-down-one-up")
case(A + "a_held_character_types_once_per_repeat_like_a_real_keyboard", "bt-hold-held-character-types-per-repeat",
     note="PARTLY: `value.length == 1 + repeats` is not expressible (the repeat count is a range): the case holds more than three characters")
case(A + "the_default_press_is_unchanged_and_carries_no_hold", "bt-hold-default-press-carries-no-hold")
case(A + "hold_on_a_verb_that_cannot_hold_is_refused_and_nothing_is_sent", "bt-hold-hold-on-hover-is-refused",
     note="the step count the test reads from `session.live(...).steps` is shown by the next click's `session_verdict`")
case(A + "a_bad_hold_over_the_cli_is_refused_by_name_for_every_bad_value", "bt-hold-bad-hold-values",
     note="PARTLY: the MCP schema refuses 0, -1, 11 and a string; the CLI spellings `nan`, `inf`, `-inf`, `1e999` are the numeric table's (`sec-num-mcp-act`, P8-36 owns `--hold`)")
case(A + "hold_with_a_pixel_target_is_refused", "bt-hold-hold-with-a-pixel-target-is-refused")
S = H + "TestTheReleaseThatDidNotHappenIsAFailure::"
dup(S + "without_the_fault_the_same_hold_is_acted_and_the_key_is_up", "bt-hold-short-hold-is-one-down-one-up",
    note="the unfaulted hold: `acted` and the key up (the page's last event is the keyup); the faulted halves of the class are white-box mocks of `call`")
E = H + "TestEveryExitPathReleasesOnTheRealBinary::"
case(E + "a_navigation_mid_hold_still_releases_into_the_new_document", "bt-hold-navigation-mid-hold-releases-into-the-new-page")
case(E + "a_confirm_raised_by_the_held_key_is_unverified_dialog_and_the_key_is_named_stuck", "bt-hold-confirm-from-the-held-key")
case(E + "after_the_dialog_is_answered_the_next_verb_releases_the_key_first", "bt-hold-confirm-from-the-held-key")
R = H + "TestADialogTheReleaseRaisesIsNotAFailedRelease::"
case(R + "a_long_press_whose_click_raises_a_confirm_reads_like_a_plain_click", "bt-hold-long-press-whose-click-raises-a-confirm")
case(R + "a_held_enter_whose_keyup_raises_a_confirm_is_dialog_and_the_handler_runs_once", "bt-hold-held-enter-keyup-raises-a-confirm")
case(H + "TestACredentialFieldIsNotWeakened::a_held_character_into_a_password_field_withholds_it_like_press_does", "bt-hold-held-character-into-a-password-field",
     note="PARTLY: the test also reads each logged step's `value` from `session.live(...).steps`; the case holds that no answer carries the character")
L = H + "TestALongPress::"
case(L + "pointerdown_to_pointerup_reads_about_the_hold_and_the_click_follows", "bt-hold-long-press-pointerdown-to-pointerup")
case(L + "a_long_press_goes_through_the_landing_gate_and_the_receipt", "bt-hold-long-press-pointerdown-to-pointerup",
     note="the golden's detail carries `received_by`")
case(L + "a_confirm_on_pointerdown_is_unverified_dialog_with_the_button_named_stuck", "bt-hold-confirm-on-pointerdown")
F = H + "TestFlowBatchAndLogCarryHold::"
case(F + "a_session_step_is_logged_with_hold_and_saves_as_format_five", "bt-hold-session-step-saves-as-format-five")
case(F + "a_session_without_hold_saves_format_three_and_no_hold_key", "bt-hold-session-without-hold-saves-format-three")
case(F + "a_batch_step_holds_and_is_logged_like_a_single_act", "bt-hold-batch-step-holds-and-is-logged",
     note="the logged `hold` values are read from the saved flow, not from the session's in-memory steps")
case(F + "an_off_tree_act_holds_for_real", "bt-hold-offtree-act-holds")
case(F + "a_bad_hold_on_the_off_tree_door_is_refused_before_the_page_is_read", "bt-hold-offtree-bad-hold-is-refused")
