"""P8-10 group 19: a check burns no refs (`tests/test_checks_burn_no_refs.py`, the real-binary classes).

The test drives `observe`, `check` and `act --ref` through `cli.main`, reads `session.live(sid).refs.generation` and changes the page with a raw
evaluate. Over MCP the same story is `iris_observe` (its `generation` is the counter the test reads), `iris_check` and `iris_act ref=`. A
change the test makes with an evaluate is made by the page itself here: a button whose `onmouseover` rotates, rebuilds, removes or renames
(a hover act sends only mouse moves, never a click, and is tried on a control row first: it must not age a ref that the change does not
touch). `window.hit` is the page's own text, `HIT-<label>`. The polling checks (three seconds of polls) are dropped as timing: the answer
carries the poll count and no allowed difference covers one.
"""
from gen_boundary_cases import case, drop
from gen_security_cases import tool
from bt_lib import act, sess_case

OWNER = "P8-40"
B = "checks_burn_no_refs::"

ROTATE = ("(function(){var l=document.querySelectorAll('.label');var t=[l[0].textContent,l[1].textContent,l[2].textContent];"
          "l[0].textContent=t[2];l[1].textContent=t[0];l[2].textContent=t[1]})()")
REBUILD = "document.getElementById('list').innerHTML=document.getElementById('list').innerHTML"


def rows(tag):
    row = ("<li><%s class=label>%s</%s><button onclick=\"window.hit=this.previousSibling.textContent;"
           "document.getElementById('o').textContent='HIT-'+window.hit\">Delete</button></li>")
    return ("<!doctype html><title>Rows</title><button id=save>Save</button><ul id=list>"
            + "".join(row % (tag, n, tag) for n in ("Alpha", "Bravo", "Charlie")) + "</ul>"
            "<button onmouseover=\"%s\">Rotate</button><button onmouseover=\"%s\">Rebuild</button><button onmouseover=\"%s\">Rebuild2</button><div id=o>HIT-none</div>" % (ROTATE, REBUILD, REBUILD))


REFS = ("<!doctype html><title>Refs</title><button id=save>Save</button><button id=cancel>Cancel</button><button>Twin</button><button>Twin</button>"
        "<div id=host><button id=gone>Delete me</button></div>"
        "<button onmouseover=\"document.getElementById('gone').remove()\">Remove</button>"
        "<button onmouseover=\"document.getElementById('host').innerHTML='<button id=gone>Delete me</button>'\">Replace</button>"
        "<button onmouseover=\"document.getElementById('gone').textContent='Keep me'\">Rename</button>")


def obs(bind=None, sid="$sid"):
    return tool("iris_observe", {"session": sid}, bind=bind)


def chk(kind="visible", role="button", name="Save", sid="$sid", deadline=0, **kw):
    return tool("iris_check", dict({"session": sid, "check": kind, "role": role, "name": name, "deadline": deadline}, **kw))


def hover(name):
    return act(verb="hover", role="button", name=name)


def text_is(expected):
    return tool("iris_check", {"session": "$sid", "check": "text", "expected": expected, "deadline": 0})


def bcase(slug, pages, steps, note, **kw):
    return sess_case("bt-burn-" + slug, OWNER, "check", pages, steps, note, **kw)


def _build():
    bcase("observe-then-act", REFS, [obs(), act(ref="e1", verb="click")],
          "observe then act on its ref: the observe is `observed` and the act is `acted` with `session_verdict` `acted` (R-06)")
    bcase("visible-check-keeps-the-old-ref", REFS, [obs(), chk(), act(ref="e1", verb="click")],
          "a `visible` check between observe and act leaves the old ref good: `assert-ok`, then `acted`, verdict `acted`")
    bcase("every-locator-check-keeps-the-old-ref", REFS,
          [obs(), chk(), chk("hidden", name="Nope"), chk("text", expected="Save"), chk("attr", expected=""), chk("count", expected="1"),
           act(ref="e1", verb="click")],
          "visible, hidden, text, attr and count checks (each `assert-ok`) leave the old ref good: the act is `acted`")
    bcase("blind-check-burns-nothing", REFS, [obs(), chk(name="Twin"), act(ref="e1", verb="click")],
          "an ambiguous locator check is `unverified:assert` and names no ref token, and the old ref is still good: the act is `acted`")
    bcase("flow-of-checks-burns-nothing", REFS,
          [obs(), chk(), tool("iris_flow", {"session": "$sid", "action": "save", "path": "c.flow.json"}),
           tool("iris_flow", {"session": "$sid", "action": "run", "path": "c.flow.json"}), act(ref="e1", verb="click")],
          "a flow of a check, saved from the session and run into it, burns nothing: the act on the old ref after the run is `acted`")
    for slug, hov in (("removed", "Remove"), ("replaced-by-a-lookalike", "Replace"), ("renamed-in-place", "Rename")):
        bcase("stale-ref-element-" + slug, REFS,
              [obs({"d": "payload.nodes[4].ref"}), chk(), hover(hov), act(ref="$d", verb="click"), act(ref="e1", verb="click")],
              "observe, a visible check, the page changes itself (hover on `%s`): the old `Delete me` ref is `unverified:stale-ref` (session verdict "
              "`unverified:stale-ref`) and the untouched `Save` ref is still `acted`, so the hover itself did not age refs" % hov)
    bcase("generation-bumps-on-a-real-observe", REFS, [obs(), obs(), act(ref="e1", verb="click")],
          "a second observe makes the first one's refs stale: the generation moves (2) and the act on `e1` is `unverified:stale-ref`")
    rh = rows("h3")
    bcase("rotated-labels-then-check-then-act-is-stale", rh,
          [obs({"d": "payload.nodes[1].ref"}), hover("Rotate"), chk(), act(ref="$d", verb="click"), text_is("HIT-none")],
          "rows whose labels rotate (the Delete nodes are reused, headings are listed): observe, rotate, check, act on the old Delete ref is "
          "`unverified:stale-ref` (verdict the same) and no row was clicked (`HIT-none`)")
    bcase("same-changed-page-is-carried-once", rh,
          [obs(), hover("Rotate"), chk(), chk(), obs()],
          "a changed page is carried once: after two checks the next observe is generation 3 (observe 1, the check's single bump, observe 3)")
    bcase("fresh-observe-after-the-change-acts-on-the-right-row", rh,
          [obs(), hover("Rotate"), chk(), obs({"d": "payload.nodes[1].ref"}), act(ref="$d", verb="click"), text_is("HIT-Charlie")],
          "after the rotation a fresh observe gives a ref that acts on the first row, now Charlie: `acted` and `HIT-Charlie`")
    bcase("unchanged-page-keeps-the-old-ref", rh,
          [obs({"d": "payload.nodes[1].ref"}), chk(), act(ref="$d", verb="click"), text_is("HIT-Alpha")],
          "an unchanged page keeps the old ref: check `assert-ok`, the act on the first Delete is `acted` and the page says `HIT-Alpha`")
    bcase("check-before-any-observe-burns-no-generation", rh, [chk(), obs()],
          "a check before any observe burns no generation: the first observe is generation 1")
    bcase("check-that-never-reads-the-page-claims-no-change", rh,
          [obs(), hover("Rotate"), tool("iris_check", {"session": "$sid", "check": "count", "role": "paragraph", "name": "x", "expected": "0", "deadline": 0}),
           obs()],
          "a `count` of a role iris never reads is `unverified:assert` before any observation and claims no change: the next observe is generation 2")
    bcase("rebuilt-list-is-refused-with-or-without-a-check", rh,
          [obs({"d": "payload.nodes[1].ref"}), hover("Rebuild"), chk(), act(ref="$d", verb="click"),
           obs({"e": "payload.nodes[1].ref"}), hover("Rebuild2"), act(ref="$e", verb="click")],
          "a rebuilt list (every node replaced) is `unverified:stale-ref` with a check between and without one (a second button does the second "
          "rebuild: the mouse is already over the first, so a second hover on it fires no mouseover)")
    sp = rows("span")
    for slug, with_check in (("with-a-check-between", True), ("without-a-check-between", False)):
        bcase("reused-node-unchanged-listing-" + slug, sp,
              [obs({"d": "payload.nodes[1].ref"}), hover("Rotate")] + ([chk()] if with_check else []) +
              [act(ref="$d", verb="click"), text_is("HIT-none")],
              "plain-text labels rotate on reused Delete nodes (the listing does not change): the old ref is `unverified:stale-ref` %s and no row "
              "is clicked (`HIT-none`)" % ("after a check" if with_check else "with no check between"))


_build()

O = B + "TestObserveCheckActAgainstTheRealBinary::"
case(O + "observe_then_act_exits_zero", "bt-burn-observe-then-act")
case(O + "a_visible_check_between_observe_and_act_leaves_the_old_ref_good", "bt-burn-visible-check-keeps-the-old-ref")
case(O + "every_locator_check_leaves_the_old_ref_good", "bt-burn-every-locator-check-keeps-the-old-ref",
     note="the test also reads `refs.generation` after each check; the act on the old ref afterwards is the boundary form of that")
case(O + "a_blind_check_burns_nothing_either", "bt-burn-blind-check-burns-nothing")
drop(O + "a_polling_check_does_not_age_the_ref_out", "timing",
     "a `visible` check for an absent button polls for three seconds and answers `fail:assert` with `polls` (and a reason that names the poll count): the count is the assertion's subject (at least 3), moves with the box, and no allowed difference covers a poll count; the ref-keeping half is held by `bt-burn-every-locator-check-keeps-the-old-ref` (deadline 0)")
case(O + "a_flow_of_checks_burns_nothing", "bt-burn-flow-of-checks-burns-nothing",
     note="the flow is saved from the session (a check step) and run into it, not built as a document in process; the act on the old ref afterwards stands for the unchanged generation")
S = B + "TestAStaleRefAfterARealDomChangeIsStillRefused::"
case(S + "the_element_was_removed", "bt-burn-stale-ref-element-removed", note="the page changes itself on a hover, not through an evaluate")
case(S + "the_element_was_replaced_by_a_lookalike", "bt-burn-stale-ref-element-replaced-by-a-lookalike", note="the page changes itself on a hover, not through an evaluate")
case(S + "the_element_was_renamed_in_place", "bt-burn-stale-ref-element-renamed-in-place", note="the page changes itself on a hover, not through an evaluate")
case(S + "the_session_generation_still_bumps_on_a_real_observation", "bt-burn-generation-bumps-on-a-real-observe")
C = B + "TestACheckOnAChangedPageBumps::"
case(C + "rotated_labels_then_a_check_then_an_act_is_stale", "bt-burn-rotated-labels-then-check-then-act-is-stale")
case(C + "the_same_changed_page_is_carried_once", "bt-burn-same-changed-page-is-carried-once",
     note="the generation counter is read from the next observe (it names the generation it issued)")
case(C + "a_fresh_observe_after_the_change_gives_a_ref_that_acts_on_the_right_row", "bt-burn-fresh-observe-after-the-change-acts-on-the-right-row")
case(C + "an_unchanged_page_still_keeps_the_old_ref", "bt-burn-unchanged-page-keeps-the-old-ref")
drop(C + "a_polling_check_on_an_unchanged_page_does_not_age_the_ref_out", "timing",
     "the same three-second polling check as its twin in the first class (`polls` at least 3, the poll count in the answer): the count moves with the box and no allowed difference covers it; an unchanged page keeping its ref is held by `bt-burn-unchanged-page-keeps-the-old-ref`")
case(C + "a_check_before_any_observe_burns_no_generation", "bt-burn-check-before-any-observe-burns-no-generation")
case(C + "a_check_that_never_reads_the_page_claims_no_change", "bt-burn-check-that-never-reads-the-page-claims-no-change",
     note="PARTLY: the test reads `refs.lookup(old)` after the check (`current`); the case reads the generation the next observe issues (2, no bump)")
case(C + "a_rebuilt_list_is_refused_with_or_without_a_check", "bt-burn-rebuilt-list-is-refused-with-or-without-a-check")
R = B + "TestAReusedNodeWithAnUnchangedListingIsStale::"
case(R + "with_a_check_between", "bt-burn-reused-node-unchanged-listing-with-a-check-between")
case(R + "without_a_check_between", "bt-burn-reused-node-unchanged-listing-without-a-check-between")
