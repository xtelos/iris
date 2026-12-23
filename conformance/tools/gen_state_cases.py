#!/usr/bin/env python3
"""P8-12: write the arm-pair, settle-twin, planted-page and withdrawal cases (`st-*`), and hold the table of the 31 adjacent pairs.

    python3 conformance/tools/gen_state_cases.py            # (re)write every `st-` case
    python3 conformance/tools/gen_state_cases.py --check    # exit 1 if a file on disk differs from what this writes

`PAIRS` is the list of the 31 adjacent pairs of the 32-entry `ARM_ORDER` (`conformance/contract/arms.json`), in order, each with the case that
plants BOTH defects on one page (the higher arm must win), the case that plants the LOWER defect alone (the control: it proves the lower arm
is real on that very kind of page), or the written reason the pair cannot be planted at the boundary. `tests/test_conformance_harness.py`
holds the table to the contract (31 rows, in order, the right arms) and to the case files, and `coverage_report.py` renders it.

THE PAGES are language-neutral HTML (served on 127.0.0.1 by the P8-08 fixture server; the case file carries the bytes). A page that must
SETTLE paints its content 300 ms after load (`late`): iris's watch needs one change before it can end, and a page that never changes reads
`unverified:unsettled` however clean it is (measured while building this row), which is why `iris/planted/` mounts after 300 ms too.

Every case is a CLI `shoot` on a real browser, owned by P8-30 (the row that flips `shoot`; the checks it runs are native by then).
It records no golden: `python3 -m conformance.harness record --id <ids>` does, and each golden is read (`conformance/REVIEW-P8-12.md`).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CASES = os.path.join(ROOT, "conformance", "cases")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import gen_security_cases as gsc  # noqa: E402
from gen_security_cases import ENV_B, PNG_MIN_BYTES  # noqa: E402
import neutral  # noqa: E402

OWNER = "P8-30"
PLANTED_DIR = os.path.join(ROOT, "iris", "planted")
RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
         "stdout.elapsed": {"rule": "range", "min": 0},
         "stdout**.watched": {"rule": "range", "min": 0, "max": 30}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}}

HEAD = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style>"
DATA_FRAME = "data:text/html,%3Cp%3Einside%20the%20frame%3C%2Fp%3E"


def late(body, head_text="<h1>Dashboard</h1>"):
    """A page that paints `body` 300 ms after load (the settle watch needs one change before it can end)."""
    return (HEAD + head_text + "<div id=r></div><script>setTimeout(function(){document.getElementById('r').innerHTML=%s},300)</script>"
            % json.dumps(body))


WIDE = "<div style='width:1800px;background:#fdd'>wide</div>"
IMG = "<img src='/bad.png' width=100 height=100 alt='Logo'>"
IMG0 = "<img src='/bad.png' width=100 height=100 alt='Logo' style='opacity:0'>"
COVER = ("<button style='position:absolute;left:20px;top:100px;width:120px;height:40px'>Pay now</button>"
         "<div style='position:absolute;left:0;top:90px;width:300px;height:80px;background:rgba(0,0,0,.5)'>cover</div>")
NONAME = "<button style='position:absolute;left:400px;top:300px;width:120px;height:40px;background:#369'></button><p>Loaded content</p>"
LOW = "<p style='color:#ccc'>Terms apply, see the page</p>"
FRAME = "<iframe src=\"%s\" style=\"width:1200px;height:600px;border:0\"></iframe>" % DATA_FRAME
INVIS_HEAD = HEAD + "<body style='background:#fff;color:#fff'><h1>Dashboard</h1>"


def invisible(body):
    return INVIS_HEAD + "<div id=r></div><script>setTimeout(function(){document.getElementById('r').innerHTML=%s},300)</script>" % json.dumps(body)


#: The three pages of pairs 28 and 29 (review round 1). A page that animates ONLY on its first mount (a `sessionStorage` flag set by that mount): with `--bounce` the first
#: mount never holds still within the settle budget and the second (the remount) changes once, at 300 ms, and settles. The first mount's text, margin and background change at
#: random every 45 to 75 ms, so no run of it can read as still; what the remount paints is fixed. `nb.html` has readable text (the lower arm alone, `unverified:no-baseline`),
#: `nb28.html` puts its text inside `opacity:.5` (an opted-in `--contrast` check measures nothing: `unverified:unmeasured`), and `nb29.html` is the `st-vt-hover-aim-05` page (a
#: reveal broken for good beside one visible at rest: `unverifiable:hover`) with the same first-mount animation; `nb29.html#plain` skips it, so the hover arm stands alone.
NB_SCRIPT = ("<script>var r=document.getElementById('r');if(%s!sessionStorage.getItem('seen')){sessionStorage.setItem('seen','1');var n=0;setInterval(function(){n++;var s='';"
             "for(var i=0;i<(n%%37)+Math.floor(Math.random()*40)+5;i++)s+=String.fromCharCode(65+Math.floor(Math.random()*26));r.textContent=s;"
             "r.style.marginLeft=(Math.random()*300|0)+'px';%s},45+Math.floor(Math.random()*30))}else{setTimeout(function(){r.textContent=%s},300)}</script>")
NB_PAGES = {
    "nb.html": "<!doctype html><meta charset=utf-8><title>t</title><body><h1>Dashboard</h1><div id=r>loading</div>"
               + NB_SCRIPT % ("", "document.body.style.background='rgb('+(Math.random()*255|0)+',200,200)';", "'Loaded content'"),
    "nb28.html": "<!doctype html><meta charset=utf-8><title>t</title><body><div style='opacity:.5'><p id=r>Faded text, nothing measurable.</p></div>"
                 + NB_SCRIPT % ("", "", "'Faded text, nothing measurable at all.'"),
    "nb29.html": "<!doctype html><meta charset=utf-8><title>hover</title><style>body{margin:0;font:16px sans-serif}p{margin:0;padding:8px}.row{width:320px;height:40px;margin:8px;background:#e8eef8}"
                 "</style><style>.row .act{opacity:0}.row.sel .act{opacity:1}\n.row:hover .act{opacity:1}.r2 .act{opacity:0 !important}</style>\n"
                 "<p id=r>Row one shows its action at rest, row two's reveal is broken for good.</p>\n<div class=\"row sel\">Row one <span class=act>Edit</span></div>\n"
                 "<div class=\"row r2\">Row two <span class=act>Edit</span></div>"
                 + NB_SCRIPT % ("location.hash!=='#plain'&&", "", "'Row one shows its action at rest, row two is broken.'"),
}
BOUNCE = ["--bounce", "--settle", "2"]

PAGES = {
    "plain.html": late("<p>Real content that renders every time.</p>"),
    "console.html": late("<p>Hello there</p>") .replace("</script>", ";throw new Error('boom')</script>"),
    # a page that does not change after load: with a settle budget nothing moves, and iris cannot tell a page that had already finished from
    # one showing a loading state (`unverified:unsettled`), however clean it is (measured while building this row)
    "static.html": HEAD + "<h1>Dashboard</h1><p>Real content that renders every time.</p>",
    "console-static.html": HEAD + "<h1>Dashboard</h1><p>Real content</p><script>throw new Error('boom')</script>",
    "invisible.html": invisible("hidden"),
    "invisible-static.html": INVIS_HEAD + "<p>hidden</p>",
    "invisible-images.html": invisible(IMG0),
    "images.html": late(IMG0 + "<p>Loaded content</p>"),
    "images-overflow.html": late(IMG + WIDE),
    "overflow.html": late(WIDE),
    "overflow-occluded.html": late(WIDE + COVER),
    "occluded.html": late(COVER),
    "occluded-unlabeled.html": late(COVER + NONAME),
    "unlabeled.html": late(NONAME),
    "unlabeled-contrast.html": late(NONAME + LOW),
    "contrast.html": late(LOW),
    "contrast-frame.html": late(LOW + FRAME),
    "frame-only.html": HEAD + "<div id=r></div><script>setTimeout(function(){document.getElementById('r').innerHTML=%s},300)</script>" % json.dumps(FRAME),
    "dialog.html": HEAD + "<h1>Dashboard</h1><script>alert('hello')</script><p>text</p>",
    # batch 3: a page whose own data request answers 500 (the route is in `ROUTES`), and the same page with an alert
    "network.html": late("<p>Real content that renders every time.</p>").replace("</script>", ";fetch('/api/data')</script>"),
    "dialog-after.html": HEAD + "<h1>Dashboard</h1><script>alert('hello')</script><p>text</p>",
    "network-after.html": late("<p>Real content that renders every time.</p>").replace("</script>", ";fetch('/api/data')</script>"),
}
PAGES.update(NB_PAGES)
ROUTES = {"network.html": {"/api/data": {"status": 500, "body": "server error"}}, "network-after.html": {"/api/data": {"status": 500, "body": "server error"}}}
#: a flow that opens no state (a pause only): `--after noop` is refused, `unverified:after`
AFTER_FLOW = {"$CFG/iris/flows/noop": {"json": {"format": 3, "header": {"iris_version": "0.3.0.dev0", "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None,
                                                                         "network_policy": "target", "swiftshader": None, "device": None},
                                                "steps": [{"kind": "pause", "seconds": 0.1}]}}}
AFTER = ["--after", "noop"]
#: a 200 that is not a picture: the page's own image "finished loading and produced nothing" (`fail:images`)
ASSETS = {"bad.png": "this is not a png"}

#: the flags that make a check SPEAK on a settled page (`checks.REGISTRY`: images, overflow and occluded want a settle; unlabeled and
#: contrast are opt-in), and the same flags with the settle left out (what R6 measured: the failing arm only fires on a watched layout)
SETTLE = ["--settle", "2"]
READY = ["--ready-text", "never appears on this page", "--ready-timeout", "2"]


def _page_files(*names):
    out = {n: PAGES[n] for n in names}
    out.update(ASSETS)
    return out


def shoot(cid, pages, route, flags, note, tag, **kw):
    fixture = kw.pop("fixture", None) or {"files": _page_files(*pages)}
    if route in ROUTES and "routes" not in fixture:
        fixture = dict(fixture, routes=ROUTES[route])
    argv = ["shoot", "$FIXTURE_URL/%s" % route, "--json"] + list(flags)
    owner = OWNER
    if "--after" in flags:      # `--after` is a flag of `verify`, which names a profile: a seeded local one whose port is this case's fixture
        # C-16: not a `shoot` at all, and its flow is a file under `$CFG/iris/flows`: the first row that reads a flow is P8-39, so the case is that row's (`flow-run`)
        owner, tag = "P8-39", "flow-run"
        ppath = "$CFG/iris/profiles/stfix.json"
        argv = ["verify", "stfix", "/%s" % route, "--json"] + list(flags)
        kw["state"] = {"files": dict(AFTER_FLOW, **{ppath: json.dumps({"format": 1, "name": "stfix", "port": "@@PORT@@", "routes": ["/" + route]}).replace('"@@PORT@@"', "$FIXTURE_PORT")}),
                       "modes": {ppath: "600"}}
    rules = dict(RULES)
    if "--ready-text" in flags:      # how long the readiness wait waited is this run's clock against the 2 s timeout the flags give (entry `range-run-clock`)
        rules["stdout.ready.waited_s"] = {"rule": "range", "min": 0, "max": 30}
    if route.startswith("dialog"):
        rules["stdout.dialogs[*].at"] = {"rule": "range", "min": 1000000000}      # entry `range-dialog-clock`
    return gsc.cli(cid, owner, argv, note, tag, env=ENV_B, needs=["browser"],
                   fixture=fixture, expect=rules, timeout_s=180, **kw)


# ---- the single-defect controls (the twins, each page with and without a settle budget) --------------------------------------------------------------
TWINS = [
    # (id suffix, page, flags, the arm it must read, what it shows)
    ("console", "console.html", SETTLE, "fail:console", "a page that throws on mount"),
    ("unsettled", "static.html", SETTLE, "unverified:unsettled", "a page that changes nothing during the settle budget"),
    ("invisible-settled", "invisible.html", SETTLE, "fail:invisible", "a page whose DOM has content and paints none, watched"),
    ("invisible-unwatched", "invisible.html", [], "unverified:invisible", "the same page with no settle budget: the blindness twin"),
    ("images", "images.html", SETTLE, "fail:images", "a page's own image that finished loading and decoded to nothing"),
    ("overflow-settled", "overflow.html", SETTLE, "fail:overflow", "a page that pans sideways, watched"),
    ("overflow-unwatched", "overflow.html", [], "unverified:overflow", "the same page with no settle budget"),
    ("occluded-settled", "occluded.html", SETTLE, "fail:occluded", "a button no scroll position can reach, watched"),
    ("occluded-unwatched", "occluded.html", [], "unverified:occluded", "the same page with no settle budget"),
    ("unlabeled-settled", "unlabeled.html", ["--a11y"] + SETTLE, "fail:unlabeled", "a button with no accessible name, `--a11y`, watched"),
    ("unlabeled-unwatched", "unlabeled.html", ["--a11y"], "unverified:unlabeled", "the same page with no settle budget"),
    ("contrast", "contrast.html", ["--contrast"] + SETTLE, "fail:contrast", "text at 1.61:1, `--contrast`"),
    ("unread", "frame-only.html", SETTLE, "unverified:unread", "a page whose only content is a cross-origin frame iris does not read"),
    ("dialog", "dialog.html", [], "unverified:dialog", "a page that opens an alert on load"),
    ("not-ready", "plain.html", READY, "unverified:not-ready", "a readiness condition that is never met"),
    ("network", "network.html", [], "fail:network", "a page whose own data request answers 500"),
    ("after", "plain.html", AFTER, "unverified:after", "a `--after` flow that can open no state (a pause only)"),
    ("no-baseline", "nb.html", BOUNCE + ["--contrast"], "unverified:no-baseline", "a page that animates only on its first mount, `--bounce`: the first mount never held still, so there is no baseline to compare the remount against"),
    ("hover-plain", "nb29.html#plain", BOUNCE + ["--window", "900x700"], "unverifiable:hover", "the hover page with its first-mount animation off, `--bounce`: a reveal broken for good beside one visible at rest"),
]
TWIN_ID = {t[0]: "st-twin-" + t[0] for t in TWINS}

# ---- the pairs: both defects on ONE page, and the higher arm wins ------------------------------------------------------------------------------------
#: (pair index, page, flags, the winning arm, the control that shows the lower defect alone, a note)
PLANTED_PAIRS = [
    (6, "network-after.html", AFTER, "fail:network", "after", "a page whose data request answers 500 AND a `--after` flow that opens no state: the failure the page showed outranks iris's refusal of the flow"),
    (7, "dialog-after.html", AFTER, "unverified:after", "dialog", "a page that raises an alert on load AND a `--after` flow that opens no state: the flow's refusal is stated before the dialog"),
    (8, "dialog-not-ready.html", READY, "unverified:dialog", "not-ready", "the page raises an alert on load AND the readiness condition is never met: iris answered the dialog, so the dialog is the cause it states"),
    (15, "console-static.html", SETTLE, "fail:console", "unsettled", "the page throws on load AND changes nothing during the settle budget: the observed failure outranks iris's own blindness"),
    (18, "invisible-images.html", [], "unverified:invisible", "images", "a blank page that holds a broken image of its own, no settle budget: the blank page is stated first"),
    (19, "images-overflow.html", SETTLE, "fail:images", "overflow-settled", "a broken image AND a sideways pan, watched: the missing content outranks the misplaced"),
    (25, "unlabeled-contrast.html", ["--a11y", "--contrast"], "unverified:unlabeled", "contrast", "a nameless button AND low-contrast text, both opted in, no settle budget"),
    (26, "contrast-frame.html", ["--contrast"] + SETTLE, "fail:contrast", "unread", "low-contrast text AND a cross-origin frame covering 70% of the viewport: the observed failure outranks the frame iris did not read"),
    (28, "nb28.html", BOUNCE + ["--contrast"], "unverified:unmeasured", "no-baseline", "a page that animates only on its first mount, `--bounce`, whose only text sits inside `opacity:.5` and `--contrast` asked: the check that measured nothing is stated before the missing baseline"),
    (29, "nb29.html", BOUNCE + ["--window", "900x700"], "unverified:no-baseline", "hover-plain", "the hover page with a first-mount animation, `--bounce`: the missing baseline is stated before the hover reveal iris cannot judge"),
]

#: Pairs that CANNOT be planted although a case sits beside them (review round 1): the two arms are read from opposite sides of `ev.settled` in the judge
#: (`iris/ritual_judge.py`, the line numbers in each reason in `NOT_PLANTED`), so no page makes both fire. Each kept case shows the pair's higher arm over the arm TWO below
#: it, which is another pair, and is held to its golden: (pair index, page, flags, the arm the page reads, the arm two below, that arm's index, the twin that reads it alone).
EXCLUSIVE_PAIRS = [
    (16, "invisible-static.html", SETTLE, "unverified:unsettled", "unverified:invisible", 18, "invisible-unwatched"),
    (21, "overflow-occluded.html", [], "unverified:overflow", "unverified:occluded", 23, "occluded-unwatched"),
    (23, "occluded-unlabeled.html", ["--a11y"], "unverified:occluded", "unverified:unlabeled", 25, "unlabeled-unwatched"),
]
EXCLUSIVE_CASE = {idx: "st-pair-%02d-%s" % (idx, win.split(":")[-1]) for idx, _p, _f, win, _l, _n, _c in EXCLUSIVE_PAIRS}
PAGES["dialog-not-ready.html"] = PAGES["dialog.html"]

# the twin pairs: the SAME defect, with and without a settle budget; the higher (a `fail:`) wins when iris watched
TWIN_PAIRS = [
    (17, "invisible-settled", "invisible-unwatched"),
    (20, "overflow-settled", "overflow-unwatched"),
    (22, "occluded-settled", "occluded-unwatched"),
    (24, "unlabeled-settled", "unlabeled-unwatched"),
]

ARM_ORDER = ["unreachable", "fail:status", "unverified:no-document", "unverified:elsewhere", "unverified:moved", "unverified:login",
             "fail:network", "unverified:after", "unverified:dialog", "unverified:not-ready", "unverified:no-capture", "fail:remount",
             "unverified:no-console", "fail:blank", "unverified:network", "fail:console", "unverified:unsettled", "fail:invisible",
             "unverified:invisible", "fail:images", "fail:overflow", "unverified:overflow", "fail:occluded", "unverified:occluded",
             "fail:unlabeled", "unverified:unlabeled", "fail:contrast", "unverified:unread", "unverified:unmeasured",
             "unverified:no-baseline", "unverifiable:hover", "pass"]

#: Why a pair is not planted. `cannot` = no page can hold both defects at the boundary; `deferred` = it can, and the case waits for batch 2
#: (the reason names what it needs). Each reason was checked against the iris source, not guessed; the evidence is in the row.
NOT_PLANTED = {
    0: ("cannot", "`unreachable` is the answer when nothing answered at all, and `fail:status` needs an answer: both read the one preflight, so a page cannot hold both (the judge's `unreachable` and `fail:status` branches read the same field, and `tests/test_ritual.py` records the pair as non-co-occurring)."),
    4: ("cannot", "`unverified:login` is stated only for a profile that DECLARES a sign-in (`profiles.Profile.login`), and a local profile FILE has no such key (`localprofiles.DATA_KEYS`: no `login`, and an exec or credential key is refused): the one kind of profile with a login is a remote profile FILE (`remote-demo`), which iris never starts and needs the remote host and the `remote-demo-dev` credential (which this suite does not have). The `moved` side is a case (`st-cli-verify-a-stay-route-that-moves`)."),
    5: ("cannot", "`unverified:login` needs a profile that declares a sign-in, which only a remote profile file does and which needs the remote host and a credential (see pair 4); a local profile file cannot hold the key. The `fail:network` side is a case (`st-twin-network`)."),
    9: ("cannot", "`unverified:no-capture` is the answer when Chrome produced no picture at all: a PAGE cannot make the capture fail while its readiness condition is read. The stand-in's `error-reply` fault was TRIED on `Page.captureScreenshot` (`st-si-shoot-capture-refused`) and reads `unverified:not-looked`, not the arm: the verb refuses before the judge runs, so no page and no fault of the closed vocabulary was found that reaches it; the order is pinned by `tests/test_ritual.py` and the unit tests of the arm."),
    10: ("cannot", "`unverified:no-capture` needs a failed capture and `fail:remount` needs a bounce whose second mount broke; a page cannot fail the capture and be bounced. The stand-in can fail the capture (`si-` cases) but not hold a real bounce."),
    11: ("cannot", "`fail:remount` needs a clean first mount and a broken second one (`--bounce`), and `unverified:no-console` needs console collection that never ran: collection runs on every page, so only a browser fault can stop it, and the stand-in's `error-reply` on `Runtime.enable` (`st-si-shoot-console-refused`) reads `unverified:not-looked`, not the arm."),
    12: ("cannot", "`unverified:no-console` needs console collection that never ran, which no page can do; a stand-in transcript could, but then `fail:blank` needs a real DOM reading the transcript cannot hold."),
    16: ("cannot", "`unverified:unsettled` is the answer when the settle watch ended UNSETTLED (`ev.settled is False`, `iris/ritual_judge.py:886`), and `fail:invisible` is stated only when it ended settled "
                   "(`ev.settled is True`, `:932`; the comment at `:918-920` says `settled False` never reaches that branch). The two arms are read from opposite sides of one reading, so no page holds both. "
                   "`st-pair-16-unsettled` is kept: it shows `unverified:unsettled` over `unverified:invisible` (16 over 18, the blindness twin of the lower arm), which is another pair."),
    21: ("cannot", "no page was found that holds both `unverified:overflow` and `fail:occluded`: `fail:occluded` needs `ev.settled is True` "
                   "(`iris/ritual_judge.py:1012`), and `unverified:overflow` is the `else` of `if ev.settled is True` (`:978-988`, settled None or False) OR the `elif` of an overflow reading that could not be taken "
                   "(`:994`, C-10), which answers it whatever the watch said. So the arms are no longer exclusive by construction: a page that holds both needs the layout probe to FAIL (a call past its 15 s "
                   "timeout, a world that cannot be made, or an answer that is no number) while the occlusion probe and the settle watch succeed, and none was found (the form-control and XHTML-root pages that "
                   "once made it fail are fixed). `st-pair-21-overflow` is kept: with no settle budget its occlusion half can only read `unverified:occluded`, so it shows `unverified:overflow` over `unverified:occluded` (21 over 23), "
                   "which is another pair."),
    23: ("cannot", "`unverified:occluded` is the `else` of `if ev.settled is True` (`iris/ritual_judge.py:1012-1018`) and `fail:unlabeled` needs `ev.settled is True` (`:1031`): no page makes the watch both settled and not. "
                   "`st-pair-23-occluded` is kept: it shows `unverified:occluded` over `unverified:unlabeled` (23 over 25), which is another pair."),
    30: ("cannot", "`pass` is nothing a page can hold: it is the answer when no defect is planted, so there is no second defect to plant under `unverifiable:hover`. The row lists it, and every `pass` case in the suite is the other half."),
}


#: Pairs planted by a case that is not a `shoot` of a page of `PAGES` (batch 3: a download route, a redirect to another origin, a seeded `stay` profile): index -> (cases, controls, winner, control reads, note)
EXTRA_PAIRS = {
    1: (["st-pair-01-status"], ["st-cli-shoot-an-attachment"], "fail:status", "unverified:no-document",
        "a route that answers 404 AND is an attachment: the server's own refusal is stated before the missing document"),
    2: (["st-pair-02-no-document"], ["st-cli-shoot-a-redirect-to-another-origin"], "unverified:no-document", "unverified:elsewhere",
        "a url that redirects to another origin (`localhost` for `127.0.0.1`, allowed) AND that origin answers a download: no document is stated before the origin"),
    13: (["st-pair-13-blank"], ["si-event-flood-shoot"], "fail:blank", "unverified:network",
         "the real browser's exchange for a blank page, replayed by the stand-in with an `event-flood` after the navigation: the blank page is stated before the dropped events"),
    14: (["st-pair-14-network"], ["st-cli-shoot-a-page-that-throws"], "unverified:network", "fail:console",
         "the real browser's exchange for a page that throws on mount, replayed with an `event-flood`: the dropped events are stated before the console line"),
    27: (["st-pair-27-unread"], ["st-cli-shoot-the-a11y-read-is-refused"], "unverified:unread", "unverified:unmeasured",
         "a cross-origin frame iris does not read AND an opted-in `--a11y` check whose read a source seam made fail: the unread frame is stated before the check that measured nothing (a SEAM pair: the "
         "browser fault is a command Chrome has no name for in the install copy)"),
    3: (["st-cli-verify-a-stay-route-that-leaves-the-origin"], ["st-cli-verify-a-stay-route-that-moves"], "unverified:elsewhere", "unverified:moved",
        "a `stay` profile route that redirects to another origin (the path moved AND the origin changed): the origin is stated, not the path change"),
}

#: WHY a `cannot` pair cannot, as a class the report checks (`coverage_report.problems`), never a free claim:
#:   structural  one arm is `pass` or the bare `unreachable` (the Done-when's own wording)
#:   unreached   an arm of the pair is a state NO golden in the suite reaches (`coverage_reasons.STATE_GROUPS`); the report fails when a golden does reach it
#:               (that is how pair 29's old reason, a hover reveal "needs a device", was found false: `st-vt-hover-aim-05` reaches `unverifiable:hover` with none)
#:   exclusive   the two arms are read from opposite sides of `ev.settled`; each cited line of `iris/ritual_judge.py` must hold `ev.settled`
#:   unplanted   no page was found that holds both (an arm has a second way in that does not depend on `ev.settled`); the ONE cited line of `iris/ritual_judge.py` is that
#:               second way in: it must not read `ev.settled`, and the pair's HIGHER arm must be what it returns within the next 12 lines
NOT_PLANTED_CLASS = {0: ("structural", []), 30: ("structural", []),
                     4: ("unreached", ["unverified:login"]), 5: ("unreached", ["unverified:login"]),
                     9: ("unreached", ["unverified:no-capture"]), 10: ("unreached", ["unverified:no-capture"]),
                     11: ("unreached", ["unverified:no-console"]), 12: ("unreached", ["unverified:no-console"]),
                     16: ("exclusive", [886, 932]), 21: ("unplanted", [994]), 23: ("exclusive", [1012, 1031])}


def build_pair_table():
    rows = []
    for i in range(len(ARM_ORDER) - 1):
        rows.append({"index": i, "higher": ARM_ORDER[i], "lower": ARM_ORDER[i + 1]})
    by_index = {r["index"]: r for r in rows}
    for idx, page, flags, win, control, note in PLANTED_PAIRS:
        by_index[idx].update(status="planted", cases=["st-pair-%02d-%s" % (idx, win.split(":")[-1])], controls=[TWIN_ID[control]], note=note,
                             winner=win, control_reads=ARM_ORDER[idx + 1])
    for idx, fail_twin, blind_twin in TWIN_PAIRS:
        by_index[idx].update(status="planted", cases=[TWIN_ID[fail_twin]], controls=[TWIN_ID[blind_twin]], winner=ARM_ORDER[idx],
                             control_reads=ARM_ORDER[idx + 1],
                             note="the SAME defect with and without a settle budget: watched it is the `fail:` arm, unwatched its blindness twin")
    for idx, (cases, controls, win, reads, note) in EXTRA_PAIRS.items():
        by_index[idx].update(status="planted", cases=list(cases), controls=list(controls), winner=win, control_reads=reads, note=note)
    for idx, (kind, reason) in NOT_PLANTED.items():
        by_index[idx].update(status="unplantable" if kind == "cannot" else "deferred", cases=[], controls=[], note=reason, evidence=[],
                             cls=NOT_PLANTED_CLASS.get(idx, (None, []))[0], cls_args=NOT_PLANTED_CLASS.get(idx, (None, []))[1])
    for idx, _page, _flags, win, shown, shown_idx, twin in EXCLUSIVE_PAIRS:     # the kept cases: what each shows, held to its golden
        by_index[idx]["evidence"] = [{"case": EXCLUSIVE_CASE[idx], "reads": win, "over": shown, "over_index": shown_idx, "control": TWIN_ID[twin]}]
    return rows


def planted_cases():
    """The 11 pages of `iris/planted/`, shot with and without a settle budget (R6: the flags change the verdict, and occluded without
    a settle answers `unverified:occluded`). Their bytes are the files, read here; a test holds the case to the file."""
    out = []
    flags = {"images": [], "overflow": [], "occluded": [], "unlabeled": ["--a11y"], "contrast": ["--contrast"]}
    for name in sorted(os.listdir(PLANTED_DIR)):
        if not name.endswith(".html"):
            continue
        kind = name.split(".")[0]
        with open(os.path.join(PLANTED_DIR, name), encoding="utf-8") as fh:
            body = fh.read()
        fixture = {"files": {name: body, "broken.png": "this is not a png"}}
        slug = name[:-len(".html")].replace(".", "-")
        for label, extra in (("settled", ["--settle", "3"]), ("unwatched", [])):
            out.append((slug, label, name, flags[kind] + extra, fixture))
    return out


def build():
    for suffix, page, flags, arm, what in TWINS:
        shoot("st-twin-" + suffix, [page.split("#")[0]], page, flags, "%s: `%s` (the control of the arm-pair table: the arm is real on this kind of page)" % (what, arm), "settle-twins")
    for idx, page, flags, win, control, note in PLANTED_PAIRS:
        shoot("st-pair-%02d-%s" % (idx, win.split(":")[-1]), [page], page, flags,
              "pair %d, %s over %s: %s. The lower defect alone is `%s`" % (idx, ARM_ORDER[idx], ARM_ORDER[idx + 1], note, TWIN_ID[control]), "arm-pairs")
    for idx, page, flags, win, shown, shown_idx, twin in EXCLUSIVE_PAIRS:
        shoot(EXCLUSIVE_CASE[idx], [page], page, flags,
              "NOT pair %d (`%s` over `%s` cannot be planted: the two arms are read from opposite sides of `ev.settled`, see the table of the coverage report): this page shows `%s` over `%s` "
              "(pair %d). The lower arm alone is `%s`" % (idx, ARM_ORDER[idx], ARM_ORDER[idx + 1], win, shown, shown_idx, TWIN_ID[twin]), "arm-pairs")
    for slug, label, name, flags, fixture in planted_cases():
        shoot("st-planted-%s-%s" % (slug, label), [], name, flags,
              "iris/planted/%s %s (%s): the planted page as it is, %s" % (name, "with a settle budget of 3 s" if label == "settled" else "with NO settle budget", " ".join(flags) or "no flag",
                                                                         "the verdict R6 measured to depend on the flags"), "planted-pages", fixture=fixture)
    # the withdrawal rule: the install tree is COPIED and a planted file removed; the real iris/planted/ is never touched
    withdrawals = [
        ("images", "images.html", SETTLE, "iris/planted/images.must-fail.html", "fail:images"),
        ("overflow", "overflow.html", SETTLE, "iris/planted/overflow.must-fail.html", "fail:overflow"),
        ("occluded", "occluded.html", SETTLE, "iris/planted/occluded.must-fail.html", "fail:occluded"),
        ("unlabeled", "unlabeled.html", ["--a11y"] + SETTLE, "iris/planted/unlabeled.field.must-fail.html", "fail:unlabeled"),
        ("contrast", "contrast.html", ["--contrast"] + SETTLE, "iris/planted/contrast.must-fail.html", "fail:contrast"),
    ]
    for kind, page, flags, remove, arm in withdrawals:
        shoot("st-withdraw-%s-fixture-removed" % kind, [page], page, flags,
              "the withdrawal rule: the install copy has %s removed, so `%s` may not be asserted and the answer is `unverified:unproven-check` (the control `st-withdraw-%s-control` is the same shot on the whole tree)" % (remove, arm, kind),
              "withdrawal", install={"remove": [remove]})
        shoot("st-withdraw-%s-control" % kind, [page], page, flags,
              "the control of the withdrawal case: the same shot on the whole install tree is `%s`" % arm, "withdrawal")
    shoot("st-withdraw-occluded-twin-removed", ["occluded.html"], "occluded.html", SETTLE,
          "the withdrawal rule also holds when the must-PASS twin is the missing file: a check proven on one page of the pair only is not proven",
          "withdrawal", install={"remove": ["iris/planted/occluded.must-pass.html"]})


#: States reachable by a CLI call that needs no browser and no fixture (found by probing `bin/iris`, 2026-11-17): each is a refusal decided before
#: anything is launched. (id suffix, owner, tag, argv, the state it reads, what it shows)
CLI_CASES = [
    ("no-session", "P8-39", "flow-run", ["flow", "run", "x.json", "--json"], "unverified:no-session", "`flow run` with no `--session`: only `validate` runs without one"),
    ("snapshot-not-built", "P8-35", "measure", ["measure", "--url", "http://127.0.0.1:9/", "--snapshot", "--json"], "refused:snapshot-not-built",
     "the whole-document snapshot form of `measure` is refused by name before any browser starts"),
    ("no-state", "P8-41", "prove-state", ["prove", "--repo", "demo", "--state", "nope", "--json"], "refused:no-state", "`prove --state` names a state the profile file `demo` does not declare", "local"),
    ("remote", "P8-32", "serve", ["serve", "remote-demo", "--json"], "refused:remote", "`serve` on a profile file whose server is another box's", "remote"),
    ("no-repo", "P8-32", "serve", ["serve", "demo-serve", "--json"], "refused:no-repo", "`serve` on a profile file that starts a server whose checkout is not on this box (the private HOME holds none)", "serve"),
    ("cut-take", "P8-47", "cut", ["cut", "--aspect", "16:9", "--out", "$TMP/out/cut.mp4", "$TMP/nothing.mp4", "--json"], "refused:take", "`cut` of a take that is not there"),
    ("cut-gif-audio", "P8-47", "cut-gif", ["cut", "--aspect", "16:9", "--gif", "--audio", "$TMP/x.wav", "--out", "$TMP/out/cut.gif", "$TMP/nothing.mp4", "--json"], "refused:gif-audio",
     "a GIF has no sound: `--gif` with `--audio`"),
    ("cut-gif-fps", "P8-47", "cut-gif", ["cut", "--aspect", "16:9", "--gif", "--gif-fps", "15", "--out", "$TMP/out/cut.gif", "$TMP/nothing.mp4", "--json"], "refused:gif-fps",
     "a GIF frame rate that is not one of 5, 8, 10, 20, 25, 50"),
    ("cut-gif-width", "P8-47", "cut-gif", ["cut", "--aspect", "16:9", "--gif", "--gif-width", "100", "--out", "$TMP/out/cut.gif", "$TMP/nothing.mp4", "--json"], "refused:gif-width",
     "a GIF width outside 240 to 800"),
    ("cut-gif-extension", "P8-47", "cut-gif", ["cut", "--aspect", "16:9", "--gif", "--out", "$TMP/out/cut.mp4", "$TMP/nothing.mp4", "--json"], "refused:out-extension",
     "`--gif` with an `--out` that is not a .gif"),
]


#: the batch-2 group modules beside this file (`st_cli`: no-browser CLI states and the stub ffmpeg)
#: Nine group modules of this list (`st_cut`, `st3_cut`, `st4_seam`, `st4_mcp`, `st32_p847_cut`, `st33_p847_cut_gif`, `st34_p847_cut_audio`, `st35_p848_media`,
#: `st_p848c_size`) were deleted at the cutover: each built its cases from a test module of the frozen Python (`tests/`), which no longer exists. Their cases are
#: committed under `conformance/cases/` and replay as before; this list now names only the groups that can still be imported.
BATCH2_GROUPS = ["st_cli", "st_mcp", "st3_cli", "st3_prof", "st3_mcp", "st4_si", "st5_rec", "st5_verbs", "st6_profile_files", "st6_verb_pending", "st7_c10", "st8_formshadow", "st9_c32", "st9_formcontrol", "st10_p833", "st11_p834", "st12_p835", "st13_surrogate", "st14_p836", "st15_p837", "st16_p838", "st17_p840", "st13_p841", "st18_p842", "st19_p843", "st20_p844", "st21_p844_shield", "st22_p844_start", "st23_p844_chunked", "st24_p844_mcp", "st25_p845_timeline", "st26_p845_captions", "st27_p845_timeline", "st28_p845_stills", "st29_p845_ledger", "st30_p845_cards", "st31_p845_vtt", "st_p848c_pinned", "st_p848c_odd"]


def cli_cases():
    for row in CLI_CASES:
        suffix, owner, tag, argv, state, what = row[:6]
        seed = row[6] if len(row) > 6 else None
        gsc.cli("st-cli-" + suffix, owner, argv, "%s: `%s` (no browser, decided before anything is launched)" % (what, state), tag,
                **({"state": {"local": neutral.with_local, "remote": neutral.with_remote, "serve": neutral.with_serve}[seed]()} if seed else {}))


def write_all(check=False):
    import gen_security_cases as g
    changed = []
    for cid, case in sorted(g._ALL.items()):
        if not cid.startswith("st-"):
            continue
        path = os.path.join(CASES, case["owner"], cid + ".json")
        text = json.dumps(case, indent=1, sort_keys=True) + "\n"
        have = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                have = fh.read()
        if have != text:
            changed.append(path)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
    # a case the table no longer lists is deleted, never left to be replayed
    for kind in ("cases", "goldens"):
        for d, _dirs, names in os.walk(os.path.join(ROOT, "conformance", kind)):
            for n in names:
                if n.startswith("st-") and n.endswith(".json") and n[:-5] not in g._ALL:
                    changed.append(os.path.join(d, n))
                    if not check:
                        os.unlink(os.path.join(d, n))
    return changed


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    sys.modules.setdefault("gen_security_cases", gsc)
    build()
    cli_cases()
    for group in BATCH2_GROUPS:                 # batch 2: one module per group of states, each with a `build()`
        __import__(group).build()
    changed = write_all(check="--check" in argv)
    if "--check" in argv:
        for p in changed:
            print("differs: %s" % os.path.relpath(p, ROOT))
        print("state cases: %s" % ("ok" if not changed else "FAIL"))
        return 1 if changed else 0
    print("state cases: %d in the table, %d files written" % (len([c for c in gsc._ALL if c.startswith("st-")]), len(changed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
