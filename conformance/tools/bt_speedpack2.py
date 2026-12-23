"""P8-10 group 12: the rest of the speed pack's browser tests (a listing past its budget, an act on an added id, a saved flow).

`tests/test_agent_speed_pack.py` reads the page's log (`document.getElementById('log')`) and the session's step list through
`session.live`; a case reads the same two facts at the boundary: the page's log through `iris_check text` (the log div's text is
`LOG:` and what the clicks appended) and the step list through the flow file `iris_flow save` writes (read back as JSON).

The overflow pages build their six hundred buttons in script (a case file is text and these were 40 KB of markup each); the
accessibility tree is the same one. The tests' own `observe --budget 20000` first-read is not repeated: the cut is the act's own
locator budget (`actions_offtree.LOCATOR_BUDGET`, 20000), and what each answer says about it (`matches N nodes`, `+65 more`, `the
listing is incomplete`) is the golden. The CLI half of a test that ran one act over BOTH faces is not at this boundary (a CLI act on a
session needs a browser that outlives the process: it is `refused:not-live-here`), so those tests map to the MCP case that holds the
shared assertion.
"""
from gen_boundary_cases import case, drop, dup
from bt_speedpack import PAGE as PAGE0, TWINS, act, click, run
from gen_security_cases import ENV_B, closed, mcp, opened, tool

OWNER = "P8-40"
PAGE = PAGE0.replace("<div id=log></div>", "<div id=log>LOG:</div>")      # the same Save/Cancel/Open page, its log div opening with LOG:
P = "agent_speed_pack::"

FLOW = {"path": "$CFG/iris/flows/%s", "kind": "json", "name": "flow"}
FLOW_RULES = {"files.flow.json.recorded_at": {"rule": "range", "min": 1000000000},
              "files.flow.json.steps[*].at": {"rule": "range", "min": 1000000000},
              "files.flow.json.header.iris_version": {"rule": "any-string"}}


def long_page(first=True, last=True, fillers=600, tail=0, late=0, twins=0):
    """`Save` (logs A), `fillers` buttons with ~55-character names, `Save` (logs B), more fillers: built in script."""
    js = ("var D=document.body;function add(t,f){var b=document.createElement('button');b.textContent=t;if(f)b.onclick=f;D.appendChild(b)}"
          "function pad(n){return ('000'+n).slice(-4)}")
    if first:
        js += "add('Save',function(){L('A')});"
    js += "for(var i=0;i<%d;i++)add('Filler button '+pad(i)+' with a label that runs on and on');" % fillers
    if late:
        js += "for(var i=0;i<%d;i++)add('Late '+pad(i)+' filler with a label that runs on and on');" % late
    if last:
        js += "add('Save',function(){L('B')});"
    if tail:
        js += "for(var i=0;i<%d;i++)add('Trailer button '+pad(i)+' with a label that runs on and on');" % tail
    if twins:
        js += "for(var i=0;i<%d;i++)(function(k){add('Save',function(){L(k+',')})})(i);" % twins
    return ("<!doctype html><title>Long</title><div id=log>LOG:</div><script>function L(c){document.getElementById('log').textContent+=c}"
            "%s</script>" % js)


CONFIRM_PAGE = ("<!doctype html><title>Confirm</title><button onclick=\"window.r=confirm('sure?')\">Ask"
                "</button><button>Next</button>")


def click_b(name, bound):
    return tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": name}, bind=bound)


def text_is(expected):
    return tool("iris_check", {"session": "$sid", "check": "text", "expected": expected, "deadline": 0})


def _build():
    # --- a listing past its budget never decides a locator -------------------------------------------------------------------
    run("bt-sp2-overflow-twins", long_page(),
        [click("Save"), tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Save", "deadline": 0}),
         text_is("LOG:A"), click("Save", nth=2), click("Save", nth=1), text_is("LOG:B"), click("Save", nth=0),
         text_is("LOG:BA")],
        "two Saves, one before and one past the cut of a 600-row listing: no `nth` is ambiguous with the count and clicks nothing "
        "(and `check visible` agrees: `unverified:assert`), `nth` 2 is a real miss with the true count, `nth` 1 clicks the second "
        "(past the cut) and `nth` 0 the first", tag="overflow")
    run("bt-sp2-overflow-one-past-the-cut", long_page(first=False),
        [click("Save"), text_is("LOG:B"), click("Nowhere"),
         tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Save"}),
         tool("iris_check", {"session": "$sid", "check": "hidden", "role": "button", "name": "Save", "deadline": 0})],
        "the only Save is past the cut: it is found and clicked (matches 1), a name that is nowhere is a real miss (not a budget "
        "reading), `check visible` finds it too and `check hidden` is a FAIL, never a pass", tag="overflow")
    run("bt-sp2-overflow-only-at-the-top", long_page(last=False), [click("Save"), text_is("LOG:A")],
        "the only Save is at the top of an overflowing listing: it is clicked and the search past the cut found no second", tag="overflow")
    run("bt-sp2-overflow-at-position-700", long_page(first=False, last=True, fillers=600, late=99), [click("Save"), text_is("LOG:B")],
        "the only Save sits at position about 700, past the cut: it is found and clicked", tag="overflow")
    run("bt-sp2-overflow-many-twins", long_page(first=False, last=False, twins=70),
        [click("Save"), text_is("LOG:0,"), click("Save", nth=10), text_is("LOG:10,"), click("Save", nth=69), click("Save", nth=70)],
        "seventy Saves past the cut, more than the search issues refs for: no `nth` is ambiguous with the TRUE count and `+65 more`, "
        "an `nth` inside the search is clicked, `nth` 69 is `unverified:locator` (the listing is incomplete, never `gone`) and "
        "clicks nothing, `nth` 70 is a real miss with `only 70 node(s)`", tag="overflow")
    # --- an act on a ref ---------------------------------------------------------------------------------------------------------
    run("bt-sp2-ref-vs-locator", PAGE,
        [tool("iris_observe", {"session": "$sid", "settle": 0}), act(verb="click", ref="e1"), click("Save"), text_is("LOG:SS")],
        "an act by ref and an act by locator on the same button give the same verdict, receipt keys and key set (both answers sit "
        "in one golden), and the log shows both clicks landed", tag="act-locators")
    run("bt-sp2-added-id-acts-at-once", PAGE,
        [click_b("Open", {"yes": "payload.refs_added[0].ref"}), act(verb="click", ref="$yes"), text_is("LOG:Y")],
        "an id the diff named (`Yes`) can be acted on AT ONCE with no observe: the click lands and the page's log says `Y`", tag="refs")
    mcp("bt-sp2-added-id-flow-saves-and-replays", OWNER,
        [opened("$FIXTURE_URL/index.html"), click_b("Open", {"yes": "payload.refs_added[0].ref"}),
         act(verb="click", ref="$yes"), tool("iris_flow", {"session": "$sid", "action": "save", "path": "added.flow.json"}),
         tool("iris_open", {"url": "$FIXTURE_URL/index.html", "ttl": 120}, bind={"sid2": "payload.session"}),
         tool("iris_flow", {"session": "$sid2", "action": "run", "path": "added.flow.json"}),
         tool("iris_check", {"session": "$sid2", "check": "text", "expected": "LOG:Y", "deadline": 0}),
         tool("iris_close", {"session": "$sid2"}), closed()],
        "an act on an added id logs the locator of the node the diff named (`Yes`, nth 0), so `flow save` keeps the step (the flow file "
        "holds Open then Yes, nothing skipped) and a replay into a SECOND session on a fresh page makes the same click (LOG:Y)",
        "refs", env=ENV_B, session_rules=True, needs=["browser"], fixture={"files": {"index.html": PAGE}},
        files={"must": [dict(FLOW, path=FLOW["path"] % "added.flow.json")]}, expect=FLOW_RULES, timeout_s=150)
    adds_twins = ("<!doctype html><title>AddTwins</title><div id=log>LOG:</div><button id=a onclick=\"for(var i=1;i<3;i++){"
                  "var b=document.createElement('button');b.textContent='Item';b.setAttribute('data-i',i);"
                  "b.onclick=function(){document.getElementById('log').textContent+=this.getAttribute('data-i')};"
                  "document.body.appendChild(b)}\">Add</button>")
    mcp("bt-sp2-added-twin-keeps-its-position", OWNER,
        [opened("$FIXTURE_URL/index.html"), click_b("Add", {"second": "payload.refs_added[1].ref"}),
         act(verb="click", ref="$second"), tool("iris_flow", {"session": "$sid", "action": "save", "path": "twin.flow.json"}),
         tool("iris_open", {"url": "$FIXTURE_URL/index.html", "ttl": 120}, bind={"sid2": "payload.session"}),
         tool("iris_flow", {"session": "$sid2", "action": "run", "path": "twin.flow.json"}),
         tool("iris_check", {"session": "$sid2", "check": "text", "expected": "LOG:2", "deadline": 0}),
         tool("iris_close", {"session": "$sid2"}), closed()],
        "two added buttons with the same name: the second one's saved locator is `nth` 1, and a replay into a second session clicks "
        "the SECOND Item (LOG:2) and not the first", "refs", env=ENV_B, session_rules=True, needs=["browser"],
        fixture={"files": {"index.html": adds_twins}}, files={"must": [dict(FLOW, path=FLOW["path"] % "twin.flow.json")]},
        expect=FLOW_RULES, timeout_s=150)
    mcp("bt-sp2-locator-flow-save", OWNER,
        [opened("$FIXTURE_URL/index.html"), act(steps=[{"verb": "click", "role": "button", "name": "Save"},
                                                       {"verb": "click", "role": "button", "name": "Cancel"}]),
         tool("iris_flow", {"session": "$sid", "action": "save", "path": "loc.flow.json"}), closed()],
        "a locator act is logged WITH its locator so a flow can be saved from it, and each executed step of a batch is logged like a "
        "single act: the flow file holds Save then Cancel and skips nothing", "act-steps", env=ENV_B, session_rules=True,
        needs=["browser"], fixture={"files": {"index.html": PAGE}}, files={"must": [dict(FLOW, path=FLOW["path"] % "loc.flow.json")]},
        expect=FLOW_RULES, timeout_s=120)
    run("bt-sp2-batch-of-refs", PAGE,
        [tool("iris_observe", {"session": "$sid", "settle": 0}), act(steps=[{"verb": "click", "ref": "e3"}])],
        "a batch of REFS works too, and the diff (Yes, No added) is on that row", tag="act-steps")
    run("bt-sp2-other-doors-carry-the-keys", PAGE, [act(verb="click", offtree="span.nothing"), act(verb="click", at="5,5")],
        "the off-tree and pixel doors of an act carry the four diff keys too (`refs_added`, `refs_removed`, `ref_generation`, "
        "`refs_reason`): empty lists and a null reason here, never absent keys", tag="refs")
    run("bt-sp2-batch-after-confirm", CONFIRM_PAGE,
        [act(steps=[{"verb": "click", "role": "button", "name": "Ask"}, {"verb": "click", "role": "button", "name": "Next"}]),
         act(verb="dialog", value="dismiss")],
        "the second step of a batch after a confirm is `refused:dialog-open` and says no diff was taken (`refs_added` null, the reason "
        "says refused, the generation unchanged); a `dialog` act then dismisses the confirm", tag="refs")
    menu = ("<!doctype html><title>Menu</title><button id=t onclick=\"var m=document.getElementById('m');"
            "if(m){m.remove()}else{m=document.createElement('div');m.id='m';for(var i=0;i<30;i++){var b="
            "document.createElement('button');b.textContent='Entry number '+i;m.appendChild(b)}"
            "document.body.appendChild(m)}\">Toggle</button>")
    run("bt-sp2-twenty-step-batch-over-mcp", menu, [act(steps=[{"verb": "click", "role": "button", "name": "Toggle"}] * 20)],
        "a twenty-step batch over MCP is not cut down: every row, the stop (null) and the session verdict arrive, with the answer "
        "under thirty thousand characters and a step listing at most ten ids with the total beside it", tag="act-steps")


_build()

# --- the rest of the batch runner: `batch.run` with a stand-in performer, and the shapes the boundary cases above already hold ---
for name, target in (("every_step_acted_is_acted", "bt-sp-batch-all-acted"),
                     ("each_row_is_stamped_with_its_arm", "bt-sp-batch-all-acted"),
                     ("a_batch_inside_its_budget_is_not_stopped", "bt-sp-batch-all-acted"),
                     ("it_stops_at_the_first_step_that_is_not_acted", "bt-sp-batch-stops-at-first"),
                     ("a_first_step_that_stops_it_leaves_all_the_rest_not_attempted", "bt-sp-batch-stops-at-first"),
                     ("the_batch_is_never_acted_unless_every_step_is", "bt-sp-batch-stops-at-first")):
    dup(P + "TestTheBatchRunner::" + name, target, note="`batch.run` over a stand-in performer: the same assertion at the boundary is "
        "the live-session case, which drives the real performer")
case(P + "TestALocatorActNeedsNoObserve::the_locator_is_logged_so_a_flow_can_be_saved_from_it", "bt-sp2-locator-flow-save")
case(P + "TestALocatorActNeedsNoObserve::a_locator_act_and_a_ref_act_give_the_same_verdict_and_the_same_receipt", "bt-sp2-ref-vs-locator")
dup(P + "TestRefsAddedAndRemoved::an_added_ref_is_fingerprinted_exactly_as_a_listed_one_would_be", "bt-sp2-added-id-acts-at-once",
    note="the fingerprint is `Ref.fp`, a Python attribute with no boundary form; what it BUYS, an added id the caller can act on "
         "at once and a reused node refused, is the case")
dup(P + "TestRefsAddedAndRemoved::the_target_of_a_locator_act_is_fingerprinted_too", "bt-sp2-ref-vs-locator",
    note="`Ref.fp` has no boundary form; a locator act's resolved ref is the one the second act in the case reuses")
case(P + "TestRefsAddedAndRemoved::an_added_id_can_be_acted_on_at_once_with_no_observe", "bt-sp2-added-id-acts-at-once")
case(P + "TestRefsAddedAndRemoved::every_other_door_carries_the_keys_too", "bt-sp2-other-doors-carry-the-keys")
dup(P + "TestTheFacesAgreeOnAmbiguity::ambiguity_and_a_miss_read_the_same_over_both_faces", "bt-sp-ambiguity-refused", "bt-sp-near-miss-not-retargeted",
    note="the MCP half is those cases; a CLI act on a session needs a browser that outlives the process")
case(P + "TestABatchAgainstALiveSession::each_executed_step_is_logged_like_a_single_act_and_saves_as_a_flow", "bt-sp2-locator-flow-save")
dup(P + "TestABatchAgainstALiveSession::the_rows_are_compact_and_every_row_is_stamped", "bt-sp-batch-stops-at-first",
    note="every row is stamped (the golden's `arm` on each, including `not-attempted`); the 12000-character bound is a Python-side "
         "assertion on the row builder, and the twenty-step case holds the 30000 bound at the boundary")
case(P + "TestABatchAgainstALiveSession::a_batch_of_refs_works_too_and_the_diff_is_on_each_row", "bt-sp2-batch-of-refs")
dup(P + "TestTheTwoFacesAgree::a_locator_act_reads_the_same_over_both_faces", "bt-sp-locator-click",
    note="the MCP half; the CLI face has no live session across a process")
dup(P + "TestTheTwoFacesAgree::a_batch_reads_the_same_over_both_faces", "bt-sp-batch-stops-at-first", note="the MCP half, see above")
dup(P + "TestTheTwoFacesAgree::a_refused_batch_reads_the_same_over_both_faces", "bt-sp-batch-bad-step-refuses-whole", note="the MCP half, see above")
dup(P + "TestTheTwoFacesAgree::the_mixed_forms_are_refused_the_same_over_both_faces", "bt-sp-batch-mixed-forms", note="the MCP half, see above")
dup(P + "TestTheTwoFacesAgree::hostile_role_and_name_are_escaped_over_mcp", "bt-sp-hostile-name")
case(P + "TestAnOverflowingListingNeverDecidesAnAmbiguousLocator::*", "bt-sp2-overflow-twins")
case(P + "TestAnOverflowingListingStillFindsTheOneMatchAnywhere::*", "bt-sp2-overflow-one-past-the-cut")
case(P + "TestAnOverflowingListingWithTheOnlyMatchAtTheTop::*", "bt-sp2-overflow-only-at-the-top")
case(P + "TestAnOverflowingListingWithTheMatchAtPositionSevenHundred::*", "bt-sp2-overflow-at-position-700")
case(P + "TestAManyTwinsPastTheCut::*", "bt-sp2-overflow-many-twins")
case(P + "TestAnActOnAnAddedIdSavesAndReplaysAsAFlow::*", "bt-sp2-added-id-flow-saves-and-replays")
case(P + "TestAnAddedTwinKeepsItsPositionInTheSavedFlow::*", "bt-sp2-added-twin-keeps-its-position")
case(P + "TestADialogOpenRefusalCarriesTheDiffKeys::*", "bt-sp2-batch-after-confirm")
case(P + "TestATwentyStepBatchOverMcpIsNotCutDown::*", "bt-sp2-twenty-step-batch-over-mcp")
