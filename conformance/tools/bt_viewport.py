"""P8-10 group 17: a per-call viewport and device pixel ratio in a session (`tests/test_viewport_real.py`).

The test file drives `snap --session` and `baseline --session` through `cli.main` in one process and reads the browser's own window with
a raw evaluate. A CLI verb on a live session cannot be a case (a session does not outlive one CLI process), so the cases are the MCP
half: `iris_snap` and `iris_baseline` on a session, and a one-shot `iris_baseline` on a url. What the test reads through `session.live`
(`inner()`, `b.window`, `b._viewport_stale`) is held at the boundary by the PNG a later snap writes (its size and dominant colour, read
by the harness as `files.must` kind `png`) and, for a device, by a page that writes its own `navigator`/`matchMedia` facts into the
document. The pages are the fixture server's (`conformance/servers/device_fixture.py`), written inline: a case file is text and the pages are small.
A baseline lands at `$TMP/baselines/<name>.png|.json` (beside the sessions file), read back as the stamp.
"""
from gen_boundary_cases import case, drop, dup, partial
from gen_security_cases import ENV_B, closed, mcp, opened, tool

OWNER = "P8-40"
V = "viewport_real::"

_TEXT = "<p style='margin:80px 8px 0'>Real text, so the capture clears the blank floor.</p>"
PLAIN = ("<!doctype html><html><head><meta charset=utf-8><title>plain</title><style>body{margin:0;font:16px sans-serif}"
         "#red{position:absolute;left:0;top:0;width:100px;height:100px;background:#f00}"
         "#b{position:absolute;left:20px;top:300px;width:120px;height:60px;background:#06c}</style></head><body><div id=red></div>"
         "<div id=b></div>" + _TEXT + "</body></html>")
RESIZEASK = ("<!doctype html><meta charset=utf-8><title>resizeask</title>" + _TEXT +
             "<script>window.__asked=null;addEventListener('resize',function(){"
             "if(window.__asked===null){window.__asked='asking';window.__asked=confirm('resized?')}})</script>"
             "<button id=go onclick=\"document.getElementById('o').textContent='W'+innerWidth\">go</button><div id=o>none</div>")
_COLOURS = ("<!doctype html><meta charset=utf-8><title>%s</title><style>html,body{margin:0}#c{position:fixed;left:0;top:0;right:0;bottom:0}"
            "</style><div id=c></div>" + _TEXT + "<script>%s</script>")


def reactive(ms):
    return _COLOURS % ("reactive", "var c=document.getElementById('c');function paint(){c.style.background=innerWidth<500?'#f00':'#0a0'}"
                       "paint();addEventListener('resize',function(){setTimeout(paint,%d)})" % ms)


LOADONLY = _COLOURS % ("loadonly", "var c=document.getElementById('c');c.style.background=innerWidth<=400?'#f00':'#0a0'")
RESPONSIVE = ("<!doctype html><html><head><meta charset=utf-8><title>responsive</title>"
              "<meta name=viewport content='width=device-width, initial-scale=1'><style>body{margin:0;font:16px sans-serif}"
              ".b{position:absolute;top:0;width:60px;height:60px}#mq{left:0;background:#f00}#touch{left:60px;background:#888}"
              "@media (max-width:600px){#mq{background:#0ff}}@media (hover:none) and (pointer:coarse){#touch{background:#f0f}}</style></head><body>"
              "<div class=b id=mq></div><div class=b id=touch></div><p id=facts style='margin:80px 8px 0'>facts</p>" + _TEXT +
              "<script>function f(){document.getElementById('facts').textContent=['FACTS',navigator.userAgent.indexOf('iPhone')>=0,"
              "matchMedia('(pointer: coarse)').matches,screen.width,devicePixelRatio,navigator.maxTouchPoints].join(' ')}"
              "f();addEventListener('resize',f)</script></body></html>")

LOOKS = {"messages[*].payload.viewport.settle.looks": {"rule": "range", "min": 8, "max": 400}}
BASE_RULES = {}


def snap(out, sid="$sid", **kw):
    return tool("iris_snap", dict({"session": sid, "out": out}, **kw))


def pngs(*names):
    return {"must": [{"path": "$TMP/artifacts/%s.png" % n, "kind": "png", "min_size": 200, "name": n} for n in names]}


def stamp(*names, files=None):
    return [{"path": "$TMP/baselines/%s.json" % n, "kind": "json", "name": "stamp-" + n} for n in names]


def baseline(action, name, sid="$sid", **kw):
    args = dict({"action": action, "name": name}, **kw)
    if sid:
        args["session"] = sid
    return tool("iris_baseline", args)


def vcase(slug, pages, steps, note, png_names=(), stamps=(), images=(), sessions=(("$sid", {}),), **kw):
    """Open each (bind name, open args) on `index.html` (or the page the args name), run `steps`, close each, read the files."""
    script = []
    for bind, args in sessions:
        args = dict(args)
        page = args.pop("page", "index.html")
        step = opened("$FIXTURE_URL/" + page, **args)
        step["bind"] = {bind[1:]: "payload.session"}
        script.append(step)
    script += list(steps)
    script += [closed(b) for b, _a in sessions]
    must = list(pngs(*png_names)["must"]) + stamp(*stamps) + [
        {"path": "$TMP/baselines/%s.png" % n, "kind": "png", "min_size": 200, "name": "img-" + n} for n in images]
    files = {"must": must} if must else None
    extra = {"files": files} if files else {}
    rules = dict(BASE_RULES) if stamps else {}
    rules.update(LOOKS)
    if kw.pop("unwatched", False):        # a dialog stands: the page is never watched (0 looks), which is the answer
        rules["messages[*].payload.viewport.settle.looks"] = {"rule": "range", "min": 0, "max": 400}
    rules.update(kw.pop("expect", {}))
    return mcp("bt-vp-" + slug, OWNER, script, note, "snap", env=ENV_B, session_rules=True, needs=["browser"],
               fixture={"files": pages if isinstance(pages, dict) else {"index.html": pages}}, timeout_s=180, expect=rules, **extra, **kw)


def _build():
    vcase("done-when", PLAIN, [snap("a.png"), snap("b.png", width=390), snap("c.png")],
          "the Done-when: a plain snap is 1280x800, `snap width 390` is 390x800 (asked, read back, restored, capture 390x800) and the next plain "
          "snap is 1280x800 again with no `viewport` block (the override did not leak)", png_names=("a", "b", "c"))
    vcase("session-ratio-kept", PLAIN, [snap("a.png"), snap("b.png", width=390), snap("c.png", width=390, dpr=1), snap("d.png")],
          "a session opened at dpr 2 snaps 2560x1600, keeps its ratio when only a width is asked (780x1600, asked dpr 2), an explicit dpr 1 beats "
          "it (390x800) and the next plain snap is 2560x1600 again", sessions=(("$sid", {"dpr": 2}),), png_names=("a", "b", "c", "d"))
    vcase("refusals-touch-nothing", PLAIN, [snap("a.png", width=100), snap("b.png", dpr=9), snap("c.png")],
          "a width of 100 and a ratio of 9 are each `refused:viewport` (nothing photographed) and a plain snap after them is still 1280x800",
          png_names=("c",))
    vcase("baseline-stamp-is-the-override", PLAIN,
          [baseline("record", "vp-a", width=390), baseline("compare", "vp-a", width=390), baseline("compare", "vp-a"),
           baseline("compare", "vp-a", width=500)],
          "a baseline recorded at width 390 is stamped viewport [390, 800] dpr 1 (no device); a compare at 390 is `visual-match`, a compare with no "
          "override or at 500 is `unverified:baseline-env` naming `viewport`", stamps=("vp-a",))
    vcase("baseline-ratio-in-the-stamp", PLAIN,
          [baseline("record", "vp-d", dpr=2), baseline("compare", "vp-d", dpr=1), baseline("compare", "vp-d", dpr=2)],
          "a `dpr` alone on a session opened at 640x400 takes the SESSION's own size and stamps it: viewport [640, 400], dpr 2 (the mapped "
          "test's claim, at a quarter of its 1280 x 800); a compare at dpr 1 is `unverified:baseline-env` naming only `dpr`, at dpr 2 "
          "`visual-match`. The session is 640x400 because the product's paint budget (3.0 s, `emulation.VIEWPORT_PAINT_BUDGET`) has no "
          "flag on `baseline` or `iris_baseline`, and 8 agreeing 2560 x 1600 looks did not fit it on a loaded box",
          stamps=("vp-d",), sessions=(("$sid", {"window": "640x400"}),))
    vcase("baseline-plain-is-not-an-override", PLAIN,
          [baseline("record", "vp-e"), baseline("compare", "vp-e", width=390), baseline("compare", "vp-e", width=1280)],
          "a baseline taken plain does not match an override, not even at the session's own pixels: width 390 and width 1280 are each "
          "`unverified:baseline-env` (the second names only `applied`)", stamps=("vp-e",))
    vcase("oneshot-size-and-launch-ratio", PLAIN,
          [baseline("record", "vp-f", sid=None, url="$FIXTURE_URL/index.html", width=390, dpr=2),
           baseline("compare", "vp-f", sid=None, url="$FIXTURE_URL/index.html", width=390, dpr=2)],
          "a one-shot baseline takes the size and keeps its launch ratio (stamp viewport [390, 800], dpr 2) and compares `visual-match` at the same",
          sessions=(), stamps=("vp-f",))
    vcase("oneshot-dpr-alone-is-a-launch-ratio", PLAIN,
          [baseline("record", "vp-g", sid=None, url="$FIXTURE_URL/index.html", dpr=2)],
          "a one-shot dpr alone is a launch ratio and not an override: the answer has no `viewport` block, the stamp is [1280, 800] at dpr 2",
          sessions=(), stamps=("vp-g",))
    ask = {"resizeask.html": RESIZEASK}
    vcase("dialog-defers-the-clear", ask,
          [snap("a.png", width=390), snap("b.png"), tool("iris_act", {"session": "$sid", "verb": "dialog", "value": "accept"}), snap("c.png")],
          "a page that asks (`confirm`) when its window changes: the snap is not a picture and not restored (`will_retry`, a restore error naming the "
          "dialog), a second snap while it stands is `refused:dialog-open`, answering it clears the override (`cleared before the next step`) and the "
          "next snap is 1280x800", unwatched=True, sessions=(("$sid", {"page": "resizeask.html"}),), png_names=("c",))
    vcase("batch-answer-then-click-at-session-size", ask,
          [snap("a.png", width=390),
           tool("iris_act", {"session": "$sid", "steps": [{"verb": "dialog", "value": "accept"}, {"verb": "click", "role": "button", "name": "go"}]}),
           tool("iris_check", {"session": "$sid", "check": "text", "expected": "W1280", "deadline": 2})],
          "a batch that leads with the dialog answer runs its click at the session size: the page writes `innerWidth` on the click and the text is "
          "`W1280`, never `W390`", unwatched=True, sessions=(("$sid", {"page": "resizeask.html"}),))
    vcase("close-with-a-stale-override", ask, [snap("a.png", width=390)],
          "a session closed while the override is stale (the dialog stands) closes cleanly: the case ends in `iris_close` and the files tree holds "
          "no picture", unwatched=True, sessions=(("$sid", {"page": "resizeask.html"}),))
    vcase("device-comes-back", {"responsive.html": RESPONSIVE},
          [snap("a.png"), snap("b.png", width=500, dpr=2), snap("c.png"),
           tool("iris_check", {"session": "$sid", "check": "text", "expected": "FACTS true true 393 3 5", "deadline": 3})],
          "a session opened as an iphone-15 snaps 1179x2556, `snap width 500 dpr 2` keeps the kind (1000x1704, `mobile` true), and the next snap is "
          "the device again (1179x2556) with the page's own facts back (iPhone UA, coarse pointer, screen 393, ratio 3, 5 touch points)",
          sessions=(("$sid", {"page": "responsive.html", "device": "iphone-15"}),), png_names=("a", "b", "c"))
    vcase("pixel-phone-comes-back-with-its-ratio", {"responsive.html": RESPONSIVE},
          [snap("a.png", width=300), snap("b.png")],
          "a pixel-8 session (ratio 2.625) snapped at width 300 comes back at 1082 pixels wide", png_names=("b",),
          sessions=(("$sid", {"page": "responsive.html", "device": "pixel-8"}),))
    rx = {"reactive.html": reactive(150)}
    vcase("reactive-150ms-is-settled", dict(rx), [
        snap("born.png"),
        snap("before.png", sid="$wide"),
        snap("got1.png", sid="$wide", width=390), snap("got2.png", sid="$wide", width=390), snap("got3.png", sid="$wide", width=390)],
        "a page that answers a resize after 150 ms is photographed as a session opened at that size is: the narrow-born session is red, the wide "
        "one green, and three `snap width 390` on the wide one are `snapped`, `settled` and red (the pictures' sizes and dominant colours; "
        "the test's byte equality with the born picture is not a case)",
        sessions=(("$sid", {"page": "reactive.html", "window": "390x800"}), ("$wide", {"page": "reactive.html"})),
        png_names=("born", "before", "got1", "got2", "got3"))
    vcase("reactive-600ms-is-inside-the-window", {"reactive.html": reactive(600)}, [snap("a.png", width=390)],
          "a page that answers after 600 ms is still inside the settle window: `snap width 390` is `snapped` and red", png_names=("a",),
          sessions=(("$sid", {"page": "reactive.html"}),))
    vcase("baseline-settled", dict(rx),
          [baseline("record", "settled-a", width=390), baseline("compare", "settled-a", width=390)],
          "a baseline recorded and compared under a width compares the settled picture: the stored baseline is red and the compare is `visual-match`, "
          "`settled`", images=("settled-a",), stamps=("settled-a",), sessions=(("$sid", {"page": "reactive.html"}),))
    lo = {"loadonly.html": LOADONLY}
    vcase("oneshot-loads-at-the-size", dict(lo),
          [snap("born.png"), baseline("record", "oneshot-a", sid=None, url="$FIXTURE_URL/loadonly.html", width=390),
           baseline("compare", "oneshot-a", sid=None, url="$FIXTURE_URL/loadonly.html", width=390)],
          "a page that decides at load: a one-shot `baseline record --width 390` is born at that size (red, like a session opened at 390), is "
          "stamped `applied: launch` and compares `visual-match`", sessions=(("$sid", {"page": "loadonly.html", "window": "390x800"}),),
          png_names=("born",), images=("oneshot-a",), stamps=("oneshot-a",))
    vcase("oneshot-says-launched-and-read-back", PLAIN, [baseline("record", "oneshot-d", sid=None, url="$FIXTURE_URL/index.html", width=500)],
          "a one-shot record at width 500 says `reached: launch`, `read_back` true, read 500x800 at 1, and carries no `settled` (a loaded page is "
          "not watched here)", sessions=())
    vcase("oneshot-and-resized-baselines-are-not-compared", dict(lo),
          [baseline("record", "oneshot-b", sid=None, url="$FIXTURE_URL/loadonly.html", width=390),
           baseline("compare", "oneshot-b", sid="$wide", width=390),
           baseline("record", "oneshot-c", sid="$wide", width=390),
           baseline("compare", "oneshot-c", sid="$born")],
          "a launched baseline compared in a resized session, and a resized baseline compared in a session born at that size, are each "
          "`unverified:baseline-env` naming `applied` (launch against resize, resize against launch)",
          sessions=(("$wide", {"page": "loadonly.html"}), ("$born", {"page": "loadonly.html", "window": "390x800"})),
          stamps=("oneshot-b", "oneshot-c"))


_build()

case(V + "TestTheDoneWhen::snap_at_390_is_390_times_the_ratio_wide_and_the_next_snap_is_1280", "bt-vp-done-when",
     note="the MCP half (a CLI verb on a live session cannot be a case); the test's `inner()` read is the later snap's size")
case(V + "TestTheDoneWhen::a_session_opened_at_a_ratio_keeps_it_when_only_a_width_is_asked", "bt-vp-session-ratio-kept")
case(V + "TestTheDoneWhen::the_refusals_are_named_and_touch_nothing", "bt-vp-refusals-touch-nothing",
     note="PARTLY: the CLI's `nan` and `True` spellings are the parser's, held by `sec-num-mcp-snap` over MCP")
case(V + "TestTheBaselineStampIsTheOverride::the_stamp_equals_the_override_and_a_compare_at_another_is_a_named_mismatch",
     "bt-vp-baseline-stamp-is-the-override", note="PARTLY: the test also compares the stamp with `visual.environment` of a browser under the same override (an in-process call)")
case(V + "TestTheBaselineStampIsTheOverride::a_ratio_is_in_the_stamp_and_a_mismatch_there_is_named", "bt-vp-baseline-ratio-in-the-stamp")
case(V + "TestTheBaselineStampIsTheOverride::a_baseline_taken_plain_does_not_match_an_override_not_even_at_the_same_pixels",
     "bt-vp-baseline-plain-is-not-an-override")
case(V + "TestTheBaselineStampIsTheOverride::a_one_shot_takes_the_size_and_keeps_its_launch_ratio", "bt-vp-oneshot-size-and-launch-ratio")
case(V + "TestTheBaselineStampIsTheOverride::a_one_shot_dpr_alone_is_a_launch_ratio_not_an_override", "bt-vp-oneshot-dpr-alone-is-a-launch-ratio")
case(V + "TestEveryWayOutRestoresOnTheRealBinary::a_dialog_the_resize_raised_defers_the_clear_and_the_next_call_makes_it", "bt-vp-dialog-defers-the-clear")
case(V + "TestEveryWayOutRestoresOnTheRealBinary::a_batch_that_leads_with_the_answer_runs_its_other_steps_at_the_session_size",
     "bt-vp-batch-answer-then-click-at-session-size", note="the MCP `steps` for the CLI's `--steps`; the page's `innerWidth` is read through a written text, not an evaluate")
case(V + "TestEveryWayOutRestoresOnTheRealBinary::an_override_whose_reply_trails_the_dialog_it_raised_is_still_taken_back",
     "st-mcp-seam-viewport-reply-trails-the-dialog-it-raised",
     note="C-10. PARTLY: the case is a FORCED seam (the same hold of the reply, in an install copy over MCP) and says the snap's `viewport` block, the batch's "
          "`cleared before the next step` and a 1280 plain snap; the test's `_viewport_stale` and `b.window` are Python objects, and its `window.__w` is the click's "
          "effect, which the case holds as the batch's `dom_changed` and the last picture's width")
case(V + "TestEveryWayOutRestoresOnTheRealBinary::the_same_when_the_dialog_is_read_before_the_override_s_reply",
     "st-mcp-seam-viewport-reply-trails-the-dialog-it-raised",
     note="C-10. PARTLY: the sibling's assertions on a deferred clear (`will_retry`, a restore error naming the dialog, the second snap refused, the answer clearing "
          "the override, a 1280 snap) are the case's, held as forced; `b.window` and `b.dpr` at the override while the record is stale are Python objects")
partial(V + "TestEveryWayOutRestoresOnTheRealBinary::the_answer_itself_takes_the_override_out_whichever_door_it_came_through",
        "bt-vp-dialog-defers-the-clear", "bt-vp-batch-answer-then-click-at-session-size", kind="needs-fixture",
        uncovered="a flow's `dialog` step (`iris_flow run` of a saved flow whose step answers the dialog the resize raised) is not a case: it "
                  "needs a flow file seeded with a dialog step and a snap at a width in the same script, and the viewport cases that hold a dialog "
                  "are quarantined for the settle sampler under load (`bt-vp-dialog-defers-the-clear`), so a third door would carry the same flake",
        note="the act-verb door is the dialog case and the batch door is the batch case")
case(V + "TestEveryWayOutRestoresOnTheRealBinary::a_session_close_with_a_stale_override_leaves_a_handle_that_does_not_claim_it",
     "bt-vp-close-with-a-stale-override", note="PARTLY: the handle's `window`/`dpr` after the close is a Python object; the case holds that the close is clean")
case(V + "TestASessionOpenedAsADeviceIsPutBackToThatDevice::the_override_keeps_the_kind_and_the_device_comes_back", "bt-vp-device-comes-back",
     note="the page's own facts stand for the test's `evaluate`; `b.device` is the object")
case(V + "TestASessionOpenedAsADeviceIsPutBackToThatDevice::a_pixel_phone_comes_back_with_its_ratio", "bt-vp-pixel-phone-comes-back-with-its-ratio")
case(V + "TestThePageHasReactedBeforeThePictureIsTaken::a_page_that_answers_a_resize_after_150ms_is_photographed_as_a_session_opened_at_that_size_is",
     "bt-vp-reactive-150ms-is-settled")
case(V + "TestThePageHasReactedBeforeThePictureIsTaken::a_page_that_answers_after_600ms_is_still_inside_the_window", "bt-vp-reactive-600ms-is-inside-the-window")
case(V + "TestThePageHasReactedBeforeThePictureIsTaken::a_baseline_recorded_and_compared_under_a_width_compares_the_settled_picture", "bt-vp-baseline-settled")
case(V + "TestAOneShotLoadsAtTheSize::a_page_that_decides_at_load_is_what_a_session_opened_at_that_size_holds", "bt-vp-oneshot-loads-at-the-size",
     note="PARTLY: the test's byte equality of the baseline picture with the born snap is not expressible across two files; the case holds both are red")
case(V + "TestAOneShotLoadsAtTheSize::the_result_says_it_was_launched_and_read_back", "bt-vp-oneshot-says-launched-and-read-back")
case(V + "TestAOneShotLoadsAtTheSize::a_resized_session_baseline_and_a_launched_one_are_not_compared", "bt-vp-oneshot-and-resized-baselines-are-not-compared")
