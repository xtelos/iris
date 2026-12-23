"""C-10 (2026-12-03, T-13): the contract cases of the reach, readback, wait, re-identification and page-world fixes (the fourth Python change under the freeze).

THE DEFECTS, each a page with NO script of the page's own that a real tree answered falsely (a recording is only ever made from the FIXED frozen Python):

  reach (observe's clickable sweep) `<form><input type=hidden name=parentElement><div onclick=...>Clickable div</div></form>`: the sweep stepped from the div into
    the control, took it for the thing the div sits inside, and read ZERO clickable nodes; `observe` said `observed` (complete) and `check hidden` on the div was
    `assert-ok`. The fixed answer is `observed-partial` (one off-tree clickable) and `unverified:assert`. Named `assignedSlot` the same.
  a page's own `class Element {}` (review round 1, a defect the first fix of THIS branch introduced and the base never had): the page-world handler pass built its
    helpers from the page's globals, entered no open shadow root and still counted itself complete: `observed`, `assert-ok`. The base and the fix read
    `observed-partial` and `unverified:assert` (the open root holds a clickable the sweep names).
  a control named `onclick` (`onmousedown`): `form.onclick` is the input, the form counted as a handler holder, its children were dropped from the sweep: `observed`
    and `assert-ok` over two clickable cards. Fixed: `observed-partial`, `unverified:assert`.
  a form with a REAL `onclick` and a named member that shadows it (review round 2: `<img name=onclick>` or `<output name=onclick>` inside it, `<input form=f name=onclick>`
    outside it): `form.onclick` is the member, `typeof` is `object`, and the fixed pass of round 1 counted NO handler, so `observe` read `observed` (complete) and `check hidden`
    passed over a form that holds a click handler. Fixed: a truthy value that is not a function is a FAILED read, the hand-off reads short, `observed-partial` and
    `unverified:assert` (as on the base and on round 1's tree, which counted the object as a handler).
  readback `<form role=checkbox aria-checked=false><input type=hidden name=checked>` read `checked: true` through `this.checked`: `check` answered `acted` (already
    ticked, nothing clicked) over a box that was not. Fixed: `unverified:effect`, as its control.
  wait `<form role=button><input type=hidden name=disabled>` made `wait until disabled` MET over an enabled button. Fixed: not met, `enabled`.
  re-identification a row's form with a control named `getAttribute` left the fingerprint unread; after the rows swapped, a stale ref was clicked on the WRONG row
    (`acted`). Fixed: `unverified:stale-ref`, no click.
  overflow an XHTML document whose ROOT is a `<form>` with a control named `scrollWidth` read a NaN overflow, JSON null, and `pass`ed 2000px too wide. Fixed:
    `unverified:overflow` (no settle budget), as its control.

THE CASES AND THEIR OWNERS (C-16: the first row at which everything a case exercises is native). The one-shot `observe` of the reach pages is P8-35 and `shoot` of the XHTML
page is P8-29; the held-session sequence (`iris_open`, `iris_observe`, `iris_check`, `iris_act`, `iris_wait`) is the MCP face, P8-40; `record --rehearse` is the CLI face of the
act verbs, P8-36 (a rehearse dispatches the same verb, stops at the first unresolved step and never films). Every defect has its control beside it (the same page with a harmless
name), recorded the same way.
"""
import gen_security_cases as gsc
from bt_lib import act, sess_case
from gen_security_cases import ENV_B, PNG_MIN_BYTES, tool

SHOOT_RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
               "stdout.elapsed": {"rule": "range", "min": 0},
               "stdout**.watched": {"rule": "range", "min": 0, "max": 30}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}}

OBSERVE_RULES = dict(SHOOT_RULES, **{"stdout.artifact_dir": {"rule": "bind", "name": "dir"}, "stdout.pid": {"rule": "bind", "name": "pid"},
                                     "stdout.session": {"rule": "bind", "name": "session"}})


def control(name):
    return "<input type=hidden name=%s>" % name


# ---------------------------------------------------------------------------------------------------------------- the pages

def reach_page(name):
    """A clickable div inside a form holding a control with `name` (the control is `zzz`)."""
    return ("<!doctype html><meta charset=utf-8><title>r</title><h1>Orders</h1><button>Real</button><form>%s"
            "<div id=ocl onclick='x=1' style='cursor:pointer;width:200px;height:40px'>Clickable div</div></form>" % control(name))


def globals_page(script):
    """An open shadow root holding a clickable div, then `script` (the page's own top-level code)."""
    return ("<!doctype html><meta charset=utf-8><title>o</title><h1>Orders</h1><button>Real</button><div id=h></div>"
            "<script>(function(){var r=document.getElementById('h').attachShadow({mode:'open'});r.innerHTML='<div>Delete everything</div>';"
            "r.firstChild.onclick=function(){window.hit=1}})()</script><script>%s</script>" % script)


def handler_page(name):
    return ("<!doctype html><meta charset=utf-8><title>o</title><h1>Orders</h1><button>Real</button><form style='cursor:pointer'>%s"
            "<div>Card A</div><div>Card B</div></form>" % control(name))


def shadowed_page(shape, name):
    """A form with a real `onclick` and a member named `name` that shadows it: inside it (`img`, `output`) or outside it, tied by `form=f` (`outside`)."""
    inside = {"img": "<img name=%s alt='' src='data:,'>" % name, "output": "<output name=%s></output>" % name, "outside": ""}[shape]
    outside = "<input type=hidden form=f name=%s>" % name if shape == "outside" else ""
    return ("<!doctype html><meta charset=utf-8><title>o</title><h1>Orders</h1><button>Real</button>"
            "<form id=f onclick='window.hit=1'>Delete everything%s</form>%s" % (inside, outside))


SHADOWED = (("img", "onclick"), ("output", "onclick"), ("outside", "onclick"), ("img", "zzz"), ("output", "zzz"), ("outside", "zzz"))


def shadowed_slug(shape, name):
    return "shadowed-%s-%s" % (shape, "control" if name == "zzz" else name)


def shadowed_what(shape, name):
    where = {"img": "an `<img name=%s>` inside it", "output": "an `<output name=%s>` inside it", "outside": "an `<input form=f name=%s>` outside it"}[shape] % name
    if name == "zzz":
        return "the CONTROL: a form with a real `onclick` and %s, a harmless name: `observed-partial`" % where
    return ("a form with a real `onclick` and %s: `form.onclick` is that member, not a function, and the head before this fix (d9a92791) counted no handler and read `observed` (complete) "
            "with `check hidden` `assert-ok`; the base and round 1 read `observed-partial`, and so does the fix" % where)


def checkbox_page(name):
    return ("<!doctype html><meta charset=utf-8><title>c</title><form role=checkbox tabindex=0 aria-checked=false aria-label=Agree "
            "style='display:block;width:200px;height:40px' onclick=\"this.setAttribute('aria-checked', this.getAttribute('aria-checked') === 'true' ? 'false' : 'true')\">"
            "%s Agree</form>" % control(name))


def pay_page(name):
    return ("<!doctype html><meta charset=utf-8><title>p</title><h1>Checkout</h1><form role=button tabindex=0 aria-label=Pay "
            "style='display:block;width:200px;height:40px'>%s Pay</form>" % control(name))


def rows_page(name):
    row = ("<li><form>%s<span class=nm>Invoice %s</span> <button type=button onclick=\"document.getElementById('o').textContent='HIT-clicked'\">Delete</button></form></li>")
    swap = ("var s=document.querySelectorAll('.nm');var t=s[0].firstChild.data;s[0].firstChild.data=s[1].firstChild.data;s[1].firstChild.data=t")
    return ("<!doctype html><meta charset=utf-8><title>Rows</title><h1>Invoices</h1><ul id=list>%s</ul><button onmouseover=\"%s\">Swap</button><div id=o>HIT-none</div>"
            % ("".join(row % (control(name), w) for w in ("Alpha", "Beta", "Gamma")), swap))


def xhtml_root(name):
    # XML: the control is SELF-CLOSED (an unclosed `<input>` would swallow the bar as its child and nothing would overflow)
    return ("<?xml version='1.0'?><form xmlns='http://www.w3.org/1999/xhtml' style='display:block'><input type='hidden' name='%s'/><p>Real content that renders every time.</p>"
            "<div style='width:3000px;height:10px;background:#eee'></div></form>" % name)


# ---------------------------------------------------------------------------------------------------------------- the cases

def _one_shot(cid, owner, tag, verb_argv, page, note, rules, **kw):
    note = "C-10 (T-13, 2026-12-03): " + note
    return gsc.cli(cid, owner, verb_argv, note, tag, env=ENV_B, needs=["browser"], fixture={"files": {"page.html": page}}, expect=dict(rules),
                   timeout_s=180, **kw)


def build():
    # P8-29: the XHTML page whose root is a form
    for slug, name, what in (("control", "zzz", "the CONTROL: an XHTML document whose root is a `<form>` with a harmless control, and a 3000px bar"),
                             ("scrollwidth", "scrollWidth", "the root's own `scrollWidth` is the control: the overflow was NaN, null, and the page passed"),
                             ("clientwidth", "clientWidth", "the root's own `clientWidth` is the control: the same")):
        cid = "st-vt-formcontrol-xhtml-root-" + slug
        note = ("C-10 (T-13, 2026-12-03): " + what + ". The golden is the REAL verdict, `unverified:overflow` (no settle budget), recorded from the fixed frozen Python; the unfixed one read `pass`. "
                "Owner P8-29: the overflow reading and its arm.")
        gsc.cli(cid, "P8-29", ["shoot", "$FIXTURE_URL/page.xhtml", "--json"], note, "checks", env=ENV_B, needs=["browser"],
                fixture={"routes": {"/page.xhtml": {"body": xhtml_root(name), "content_type": "application/xhtml+xml; charset=utf-8"}}},
                expect=dict(SHOOT_RULES), timeout_s=180)

    # P8-35: observe --url, the one-shot sweep (CLI twin of the MCP cases below)
    # `--settle 0`: an `observed-partial` listing ends in the seconds the page held still, which only the `observed` state masks (the sec-hostile cases do the same)
    observe = ["observe", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--json"]
    for slug, page, what in (
            ("control", reach_page("zzz"), "the CONTROL: a clickable div in a form with a harmless control is one off-tree clickable, `observed-partial`"),
            ("parentelement", reach_page("parentElement"), "a control named `parentElement`: the sweep stepped into it and read ZERO clickables (`observed`); it is `observed-partial`"),
            ("assignedslot", reach_page("assignedSlot"), "a control named `assignedSlot`: the same"),
            ("onclick", handler_page("onclick"), "a control named `onclick` made the form a handler holder and dropped its two cards (`observed`); it is `observed-partial`"),
            ("handler-control", handler_page("zzz"), "the CONTROL of the page above: two clickable cards in a form, `observed-partial`"),
            ("globals-control", globals_page("var zzz = 1"), "the CONTROL: an open shadow root holding a clickable div, no page script of note: `observed-partial`"),
            ("class-element", globals_page("class Element{constructor(x){this.x=x}}"),
             "the page's own `class Element {}`: the first fix of this branch entered no open root and read `observed`; the sweep names the root's clickable, `observed-partial`"),
            ("class-node", globals_page("function Node(v){this.v=v}"),
             "the page's own `function Node(){}`: the first fix read the sweep UNREAD; it names the clickable, `observed-partial`")):
        _one_shot("st-fc-observe-" + slug, "P8-35", "observe", observe, page, what + ". Recorded from the fixed frozen Python.", OBSERVE_RULES)

    for shape, name in SHADOWED:
        _one_shot("st-fc-observe-" + shadowed_slug(shape, name), "P8-35", "observe", observe, shadowed_page(shape, name),
                  shadowed_what(shape, name) + ". Recorded from the fixed frozen Python.", OBSERVE_RULES)

    # P8-36: the CLI face of the value-verb readback, a rehearse of a `check` step
    for slug, name, what in (("control", "zzz", "the CONTROL: `check` on `form role=checkbox`, which has no native `checked`, is `unverified:effect`"),
                             ("checked", "checked", "a control named `checked`: `this.checked` was the input, truthy, the box read already ticked and `check` answered `acted` over an unticked box; it is `unverified:effect`")):
        sp = ('{"format": 2, "header": {"route": "$FIXTURE_URL/page.html", "record": {"width": 640, "height": 400}}, "steps": '
              '[{"kind": "act", "verb": "check", "locator": {"role": "checkbox", "name": "Agree"}}]}')
        gsc.cli("st-fc-act-" + slug, "P8-44", ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/page.html", "--json", "--rehearse"],
                "C-10 (T-13, 2026-12-03): " + what + ". Recorded from the fixed frozen Python (a rehearse dispatches the verb and films nothing).", "rehearse", env=ENV_B,
                needs=["browser"], fixture={"files": {"page.html": checkbox_page(name)}}, state={"files": {"$TMP/sp.json": sp}},
                expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=180)

    # P8-40: the held-session face
    obs = tool("iris_observe", {"session": "$sid", "settle": 0})

    def hidden(name):
        return tool("iris_check", {"session": "$sid", "check": "hidden", "role": "button", "name": name, "deadline": 0})

    def mcp_case(slug, tag, page, steps, what):
        sess_case("st-fc-mcp-" + slug, "P8-40", tag, page, steps, "C-10 (T-13, 2026-12-03): " + what + ". Recorded from the fixed frozen Python.")

    for slug, page, name, what in (
            ("reach-control", reach_page("zzz"), "Clickable div", "the CONTROL: observe is `observed-partial` and `check hidden` on the clickable div is `unverified:assert`, never a pass"),
            ("reach-parentelement", reach_page("parentElement"), "Clickable div", "a control named `parentElement`: observe was `observed` and `check hidden` was `assert-ok`"),
            ("reach-assignedslot", reach_page("assignedSlot"), "Clickable div", "a control named `assignedSlot`: the same"),
            ("reach-onclick", handler_page("onclick"), "Card A", "a control named `onclick`: observe was `observed` and `check hidden` on a card was `assert-ok`"),
            ("reach-handler-control", handler_page("zzz"), "Card A", "the CONTROL of the page above: `observed-partial`, `unverified:assert`"),
            ("reach-class-element", globals_page("class Element{constructor(x){this.x=x}}"), "Delete everything",
             "the page's own `class Element {}`: the first fix of this branch read `observed` and `assert-ok` over an open root's clickable"),
            ("reach-class-node", globals_page("function Node(v){this.v=v}"), "Delete everything",
             "the page's own `function Node(){}`: the first fix read the sweep unread (`unverified:assert` for the wrong reason)"),
            ("reach-globals-control", globals_page("var zzz = 1"), "Delete everything", "the CONTROL of the two pages above: `observed-partial`, `unverified:assert`")):
        mcp_case(slug, "observe", page, [obs, hidden(name)], what)

    for shape, name in SHADOWED:
        mcp_case("reach-" + shadowed_slug(shape, name), "observe", shadowed_page(shape, name), [obs, hidden("Delete everything")], shadowed_what(shape, name))

    for slug, name, what in (("control", "zzz", "the CONTROL: `iris_act check` on `form role=checkbox` is `unverified:effect`"),
                             ("checked", "checked", "a control named `checked`: `acted` over an unticked box (already ticked, nothing clicked); it is `unverified:effect`")):
        mcp_case("check-" + slug, "act", checkbox_page(name), [act(role="checkbox", name="Agree", verb="check")], what)

    for slug, name, what in (("control", "zzz", "the CONTROL: `wait until disabled` on an enabled `form role=button` is not met"),
                             ("disabled", "disabled", "a control named `disabled`: `el.disabled` was the input, truthy, and the wait was MET over an enabled button; it is not met")):
        mcp_case("wait-" + slug, "wait", pay_page(name),
                 [tool("iris_wait", {"session": "$sid", "until": "disabled", "role": "button", "name": "Pay", "timeout": 0})], what)

    swap = tool("iris_act", {"session": "$sid", "role": "button", "name": "Swap", "verb": "hover"})
    for slug, name, what in (("control", "zzz", "the CONTROL: observe a row list, the rows swap, the old Delete ref is `unverified:stale-ref` and no row is clicked (`HIT-none`)"),
                             ("getattribute", "getAttribute", "a control named `getAttribute` in each row's form: the fingerprint reader threw, the ref was unfingerprinted and the stale ref was clicked on the wrong row (`acted`)")):
        mcp_case("stale-" + slug, "reidentify", rows_page(name),
                 [tool("iris_observe", {"session": "$sid"}, bind={"d": "payload.nodes[0].ref"}), swap,
                  tool("iris_act", {"session": "$sid", "ref": "$d", "verb": "click"}),
                  tool("iris_check", {"session": "$sid", "check": "text", "expected": "HIT-none", "deadline": 0})], what)
