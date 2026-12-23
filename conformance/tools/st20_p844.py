"""P8-44 stage 6: the MCP face of the hand. `iris_act` with `humanize: true` is a humanised act over the session's own pointer, RECORDED from the frozen Python.

Until this row the Rust MCP server answered `refused:not-native` to every such call, because the glide is the recorder's (`pointer.glide`, ported here). The cases hold what the
frozen `mcp_server.py` does with the flag, through `cli._act_once`:

  * a click, a hover and a drag with `humanize: true` on a ref, a locator and a point (a `type` and a `press` say `humanize: true` and glide nowhere: a key verb has no hand): the answer carries `humanize: true`, `glide_seconds` and `glide_adjusted`, and the
    page is shown to have seen a real stream of `mousemove` events (a `few` before the hand has travelled and `many` after), where an act with no hand dispatches one;
  * THE FIRST HUMANISED ACT OF A SESSION HAS NO ORIGIN TO GLIDE FROM, and its `glide_seconds` is null (the pointer is seeded 0 and its position starts unset): a second session of the same
    server is a first act again, so the pointer is the SESSION's and not the server's;
  * `speed`: a point reads `speed or DEFAULT_SPEED` (a zero is the default), a ref or a locator the number as it is;
  * a hand that makes the page move: a glide that crosses a strip whose `mouseover` opens a cover over the target is `unverified:moved-under-cursor` with nothing dispatched, never a click on the cover;
  * the refusals the hand raises or does not: `humanize` beside `steps`, a verb that is not one, a `dialog` answer (which has no pointer), an offtree node (already a case of P8-40).

`glide_seconds` is MEASURED (the seconds the hand actually took, never the plan), so where a case's answer carries one it is a RANGE and its first, null, reading is exact. The path itself is not in
an answer: the differential of `glide` against the frozen `pointer.py` (`rust/crates/iris-ritual/tests/glide_differential.rs`) holds it float for float, and the cases hold what the page saw.
"""
import json

import gen_security_cases as gsc
from bt_lib import act, check_text, sess_case
from gen_security_cases import ENV_B, tool

OWNER = "P8-44"
TAG = "record"

HEAD = "<!doctype html><meta charset=utf-8><title>Hand</title><body style='margin:0'>"
#: a witness for the stream of `mousemove` events: `few` until twelve have arrived, then `many` (a glide dispatches dozens, the single event of an act with no hand dispatches one)
WITNESS = ("<p id=w style='position:absolute;left:40px;top:560px'>moves: few</p>"
           "<script>var n=0;document.addEventListener('mousemove',function(){n++;if(n>=12){w.textContent='moves: many'}});</script>")
MAIN = (HEAD + "<button id=a style='position:absolute;left:40px;top:40px;width:120px;height:40px'>Save</button>"
        "<button id=b style='position:absolute;left:520px;top:300px;width:120px;height:40px'>Cancel</button>"
        "<input id=q aria-label=Search style='position:absolute;left:300px;top:60px;width:200px'>" + WITNESS)
#: the source carries a role and a name (`observe` hands out refs for addressable nodes only); the bin accepts a drop only where `dragover` is cancelled
DRAG = (HEAD + "<button id=a style='position:absolute;left:40px;top:540px;width:120px;height:40px'>Save</button>"
        "<div id=src draggable=true role=button tabindex=0 aria-label='Card' style='position:absolute;left:60px;top:60px;width:140px;height:60px;background:#8cf'>Card</div>"
        "<div id=dst style='position:absolute;left:500px;top:300px;width:220px;height:140px;background:#eee'>Bin</div>"
        "<script>for (const e of ['dragenter','dragover']) dst.addEventListener(e,function(ev){ev.preventDefault()});"
        "dst.addEventListener('drop',function(ev){ev.preventDefault();dst.textContent='Dropped'});</script>")
#: a strip across the page whose `mouseover` opens a cover over the target: a hand that travels from Save to Buy crosses it, whatever bend the path takes
MENU = (HEAD + "<button id=a style='position:absolute;left:40px;top:20px;width:120px;height:40px'>Save</button>"
        "<div id=strip style='position:absolute;left:0;top:150px;width:100%;height:120px;background:#eef'>Menu</div>"
        "<button id=buy style='position:absolute;left:400px;top:420px;width:140px;height:44px'>Buy now</button>"
        "<div id=cover style='display:none;position:absolute;left:380px;top:400px;width:200px;height:90px;background:#f88'>Cover</div>"
        "<script>strip.addEventListener('mouseover',function(){cover.style.display='block'});buy.addEventListener('click',function(){buy.textContent='Bought'});</script>")

#: the seconds the hand took: at least 0 and under the glide's own cap (three seconds, plus the clock's slack on a loaded box)
GLIDE = {"rule": "range", "min": 0, "max": 15}


def call(name, **args):
    return tool(name, dict({"session": "$sid"}, **args))


def ctext(expected):
    return check_text(expected, deadline=1)


def rules(*indexes):
    """The range of `glide_seconds` at each message index in `indexes` (a message the hand did not move is null, exact, and is left off)."""
    return {"messages[%d].payload.glide_seconds" % i: dict(GLIDE) for i in indexes}


def build():
    build_unload()
    # message 0 is `initialize`, 1 and 2 the two opens, then one message per step
    sess_case("st-mcp-humanize-click-hover-and-the-hand-a-session-keeps", OWNER, TAG, {"index.html": MAIN},
              [act(role="button", name="Save", verb="click", humanize=True),
               ctext("moves: few"),
               act(role="button", name="Cancel", verb="click", humanize=True, speed=2),
               ctext("moves: many"),
               act(role="button", name="Save", verb="hover", humanize=True),
               tool("iris_act", {"session": "$sid2", "role": "button", "name": "Save", "verb": "click", "humanize": True}),
               act(role="button", name="Save", verb="click"),
               act(role="button", name="Save", verb="click", humanize=False)],
              "a humanised click on a locator is an `acted` answer with `humanize: true` and a null `glide_seconds` (the first act of a session has no origin to glide from, and the page saw a "
              "single `mousemove`), a second one glides from where the hand was (`glide_seconds` a measured number, `speed` 2 given, the page saw a stream of `mousemove`), a hover glides too, "
              "the FIRST humanised act of a second session on the same server is a first act again (the pointer is the session's), and an act with `humanize` absent or false answers `humanize: false`",
              sessions=(("$sid", {}), ("$sid2", {})), expect=rules(5, 7))
    sess_case("st-mcp-humanize-a-ref-and-a-point-and-what-speed-means", OWNER, TAG, {"index.html": MAIN},
              [tool("iris_observe", {"session": "$sid", "settle": 0}, bind={"save": "payload.nodes[0].ref", "cancel": "payload.nodes[1].ref"}),
               act(ref="$save", verb="click", humanize=True),
               act(ref="$cancel", verb="click", humanize=True),
               act(at="100,500", verb="click", humanize=True, speed=0),
               act(at="700,500", verb="click", humanize=True, speed=3),
               act(at="9999,9999", verb="click", humanize=True),
               act(at="nowhere", verb="click", humanize=True),
               ctext("moves: many")],
              "a humanised click by ref is a first act (null `glide_seconds`) and the next glides from it; a humanised pixel click glides to the point (a `speed` of 0 is the default speed and "
              "`speed` 3 a faster hand), a point outside the viewport is `unverified:offscreen` and a point that is not a point is `unverified:no-target`, each refused before the hand moves",
              expect=rules(4, 5, 6))
    sess_case("st-mcp-humanize-a-drag-and-a-type-and-a-press", OWNER, TAG, {"index.html": DRAG},
              [act(role="button", name="Save", verb="click", humanize=True),
               act(role="button", name="Card", verb="drag", to="610,370", humanize=True),
               ctext("Dropped")],
              "a humanised drag glides to the source (from where the click left the hand), then the press, the paced drag to the destination and the release run, and the page received the drop "
              "(`Dropped`)", expect=rules(3))
    sess_case("st-mcp-humanize-type-and-press-on-a-field", OWNER, TAG, {"index.html": MAIN},
              [act(role="textbox", name="Search", verb="click", humanize=True),
               act(role="textbox", name="Search", verb="type", value="hello", humanize=True),
               act(role="textbox", name="Search", verb="type", value="again", humanize=True, cadence=0.02),
               act(role="textbox", name="Search", verb="press", value="Enter", humanize=True),
               act(role="textbox", name="Search", verb="type", value="fast", humanize=True, fast=True)],
              "a humanised click on a field is a first act, and the `type`, `press` and `fast` type that follow it (at a cadence, or with a key name) say `humanize: true` and glide NOWHERE: a key "
              "verb has no hand, so its `glide_seconds` stays null even with an origin to glide from")
    sess_case("st-mcp-humanize-onto-a-page-that-moves-under-the-hand", OWNER, TAG, {"index.html": MENU},
              [act(role="button", name="Save", verb="click", humanize=True),
               act(role="button", name="Buy now", verb="click", humanize=True),
               act(role="button", name="Buy now", verb="click")],
              "a hand that travels from Save to Buy crosses a strip whose `mouseover` opens a cover over Buy: the gate re-taken after the hand arrives is `unverified:moved-under-cursor`, nothing "
              "is dispatched, and the glide's seconds are on the answer; the same click with no hand is then read as the cover being in the way (never a click on the cover)",
              expect=rules(3))
    sess_case("st-mcp-humanize-refusals-and-the-verbs-with-no-hand", OWNER, TAG, {"index.html": MAIN},
              [act(steps=[{"verb": "click", "role": "button", "name": "Save"}], humanize=True),
               act(role="button", name="Save", verb="teleport", humanize=True),
               act(verb="dialog", value="accept", humanize=True),
               act(role="button", name="Nothing at all", verb="click", humanize=True),
               act(verb="click", humanize=True),
               act(ref="e99", verb="click", humanize=True)],
              "`humanize` beside `steps` is `refused:steps` (a batch is the whole act and each step carries its own hand), a verb iris does not have is a tool error naming the closed vocabulary, a "
              "`dialog` answer when none is open takes no pointer and is `unverified:no-dialog`, a locator that names nothing is `fail:locator`, a call with no target is `unverified:no-target` and a "
              "ref the table never issued is `unverified:stale-ref`, each refused before the hand moves (`humanize: false` on the answer)")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the dismiss browser accepts EVERY `beforeunload` (the second half of this row's owed lines)
#
# `Browser._note_dialog` answers `accept = kind == "beforeunload" and (dialog_mode == "dismiss" or own_navigation)`: in the mode a one-shot, a take and a rehearsal run in (`dismiss`) a `beforeunload`
# is ACCEPTED whoever raised it, so a page that navigates itself (a click that sets `location.href`, a link) leaves its page; only a held session (`hold`) dismisses a page's own and so cancels it.
# A `record --rehearse` click on such a page therefore reaches the next document in the frozen Python. The cases below are the three shapes: the page's navigation from a script, from a link, and
# (the control) iris's own `navigate` step from a page with the same handler.
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

BEFORE_UNLOAD = "<script>window.addEventListener('beforeunload',function(e){e.preventDefault();e.returnValue='';});</script>"
LEAVING = ("<!doctype html><meta charset=utf-8><title>Leaving</title><body style='margin:0;font:16px system-ui'>"
           "<button id=go style='font-size:18px;margin:10px' onclick=\"location.href='/next.html'\">Leave now</button>"
           "<button id=mark style='font-size:18px;margin:10px' onclick=\"out.textContent='marked'\">Mark</button>"
           "<a id=lnk href='/next.html' style='margin:10px'>Next page</a><div id=out>start</div>" + BEFORE_UNLOAD)
ARRIVED = "<!doctype html><meta charset=utf-8><title>Arrived</title><button id=here style='font-size:18px;margin:10px'>Arrived</button>"
UNLOAD_RULES = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout.steps[*].elapsed": {"rule": "range", "min": 0, "max": 30},
                "stdout.steps[*].polls": {"rule": "range", "min": 1, "max": 101}, "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000},
                "stdout.steps[*].dialogs[*].at": {"rule": "range", "min": 1000000000}}


def _screenplay(steps):
    return {"files": {"$TMP/sp.json": {"json": {"format": 3, "header": {"record": {"width": 640, "height": 400}, "route": "/index.html"}, "steps": steps}}}}


def _rehearse(slug, steps, note):
    gsc.cli("st-cli-record-rehearse-" + slug, OWNER, ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--rehearse"], note, "rehearse", env=ENV_B,
            needs=["browser"], timeout_s=180, fixture={"files": {"index.html": LEAVING, "next.html": ARRIVED}}, state=_screenplay(steps), expect=dict(UNLOAD_RULES))


def build_unload():
    here = {"kind": "wait", "locator": {"role": "button", "name": "Arrived"}, "until": "visible", "timeout": 3}
    _rehearse("a-script-navigation-past-a-beforeunload",
              [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Leave now"}}, dict(here)],
              "a click whose handler sets `location.href`, on a page with a `beforeunload` handler, in a rehearsal (the `dismiss` browser): the page's own `beforeunload` is ACCEPTED by the frozen "
              "browser, the navigation commits and the wait finds the next page's button (`dialogs` records the accepted `beforeunload`, `own_navigation` false)")
    _rehearse("a-link-past-a-beforeunload",
              [{"kind": "act", "verb": "click", "locator": {"role": "link", "name": "Next page"}}, dict(here)],
              "a click on a link, on a page with a `beforeunload` handler, in a rehearsal: the link's `beforeunload` is accepted and the navigation commits, as the same page's script does")
    _rehearse("iris-navigates-past-a-beforeunload",
              [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Mark"}}, {"kind": "navigate", "url": "/next.html"}, dict(here)],
              "the control: a click that only marks the page (it is the user activation Chrome wants before it raises a `beforeunload`), then iris's own `navigate` step off a page with the handler: "
              "iris's own navigation is accepted in both modes and the wait finds the next page")
