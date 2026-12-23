"""P8-45 stage 2: the drawing half of direction (a placed caption, a zoom, `rect_of` by locator and by text), RECORDED from the frozen Python.

Every case is a take with a film: the caption, the zoom and the regions reach the timeline's rows, the `direction` report, the ledger and the `.vtt` beside the film. What a recording measures
(the clock readings) is ranged by the entries the earlier rows already hold, plus `timeline.steps[*].regions[*].t`, the instant a region was read (the same class as `target.t`); a zoom's asked
`seconds` is declared Exact FIRST, because the generic `**.seconds` range would otherwise hide it, and every other key of every timeline row stays exact (Q-10).
"""
import json

import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "captions"
PAGE = ("<!doctype html><meta charset=utf-8><title>Cap</title><style>body{margin:0;font:20px sans-serif}button{font-size:20px;margin:8px}p{margin:8px}#narrow{width:150px;font-size:18px}</style>"
        "<h1>Dashboard</h1><p>Welcome back, <b id=who>Ada</b>. Status: <span id=st>ready</span></p>"
        "<p id=narrow>The quick brown fox jumps over the lazy dog again and again</p><p>steady ready steady ready</p>"
        "<button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button><button id=more>More</button>")
LATE = ("<!doctype html><meta charset=utf-8><title>Late</title><style>body{margin:0;font:20px sans-serif}button{font-size:20px;margin:8px}</style>"
        "<h1>Dashboard</h1><button id=go onclick=\"var b=document.createElement('button');b.textContent='Late';document.body.appendChild(b)\">Go</button>")
WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}
GO = {"role": "button", "name": "Go"}
MORE = {"role": "button", "name": "More"}
LATE_BTN = {"role": "button", "name": "Late"}
SCROLLER = '<!doctype html><title>scroller</title>\n<style>\nhtml,body{margin:0;height:3000px;font:16px monospace}\n.abs{position:absolute;margin:0}\n#panel{left:100px;top:200px;width:300px;height:100px;overflow:auto;background:#223}\n#panel p{margin:0;height:20px}\n#hid{left:500px;top:200px;width:200px;height:50px;overflow:hidden}\n#clip{left:500px;top:300px;width:200px;height:50px;overflow:clip}\n#cont{left:500px;top:400px;width:200px;height:50px;contain:paint}\n#esc{left:100px;top:400px;width:200px;height:50px;overflow:hidden}\n#esc .fx{position:fixed;left:700px;top:600px}\n#static{left:100px;top:500px;width:200px;height:30px;overflow:hidden}\n#static .ab{position:absolute;left:0;top:200px}\n</style>\n<div id=panel class=abs>\n  <p>Visiblerow text</p>\n  <div style="height:300px"></div>\n  <p>Hiddenrow text</p>\n  <p id=btnrow><button id=deep>Deep button</button></p>\n</div>\n<div id=hid class=abs><div style="height:300px"></div><p>Hiddenbox text</p></div>\n<div id=clip class=abs><div style="height:300px"></div><p>Clipbox text</p></div>\n<div id=cont class=abs><div style="height:300px"></div><p>Containbox text</p></div>\n<div style="overflow:hidden;height:20px;width:100px"><span style="position:absolute;left:650px;top:650px">Staticescape text</span></div>\n<div id=esc class=abs><span class=fx>Fixedescapes text</span></div>\n<div id=static class=abs><span class=ab>Absoluteescapes text</span></div>\n<div id=half class=abs style="left:100px;top:600px;width:300px;height:30px;overflow:hidden">\n  <div style="height:20px"></div><p style="margin:0;height:20px">Halfcut text</p></div>\n<div class=abs style="left:500px;top:640px;width:200px;height:30px;overflow:hidden">\n  <div style="height:15px"></div><button id=halfb style="height:24px">Halfbtn</button></div>\n<button id=bordered class=abs style="left:700px;top:500px;width:120px;height:40px;border:5px solid red;overflow:hidden;box-sizing:border-box">Bordered</button>\n<div class=abs style="left:800px;top:300px;width:100px;height:40px;overflow:hidden;transform:rotate(10deg)">\n  <span>Rotatedclip text</span></div>\n<div class=abs style="left:800px;top:400px;width:100px;height:40px;clip-path:circle(50%)">\n  <span>Circleclip text</span></div>\n<div id=host class=abs style="left:100px;top:660px"></div>\n<script>\nvar r = document.getElementById(\'host\').attachShadow({mode: \'open\'});\nr.innerHTML = \'<div style="width:100px;height:20px;overflow:hidden"><div style="height:60px"></div>\' +\n              \'<span>Shadowhidden text</span></div>\';\n</script>'
WIDE_BTN = {"role": "button", "name": "Wide"}
WIDE = PAGE + "<button id=wide style=\"width:600px\">Wide</button>"
#: asked values are Exact (the generic `**.seconds` range would cover them), declared first so they win; the instant a region was read is a clock reading
EXACT_FIRST = {"stdout.direction.zooms[*].seconds": {"rule": "exact"}, "stdout.timeline.steps[*].zoom.seconds": {"rule": "exact"}}
REGION_CLOCK = {"stdout.timeline.steps[*].regions[*].t": {"rule": "range", "min": 0, "max": 840}}


def _take(cid, why, steps, argv_extra=(), record_extra=None, fixture=PAGE, expect=None, tag=TAG, tree=("film.mp4", "film.mp4.json")):
    head = {"record": dict({"width": 640, "height": 400}, **(record_extra or {}))}
    sp = {"format": 3, "header": head, "steps": steps}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--out", "film.mp4"] + list(argv_extra)
    rules = dict(EXACT_FIRST)
    rules.update(_ranges())
    rules.update(REGION_CLOCK)
    rules.update(expect or {})
    gsc.cli(cid, OWNER, argv, why, tag, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=240, fixture={"files": {"index.html": fixture}},
            state={"files": {"$TMP/sp.json": {"json": sp}}}, expect=rules,
            files={"tree": ["$TMP/artifacts"], "must": [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "name": "film", "colours": [WHITE]}]})


def build():
    # ---- captions
    _take("st-cli-record-caption-a-click-and-a-pause", "a caption on an act and on a pause: the band goes up, the timeline row carries its own start and end, a `.vtt` stands beside the film", [
        {"kind": "act", "verb": "click", "locator": GO, "caption": "Press Go"},
        {"kind": "pause", "seconds": 0.5, "caption": "Wait for it"}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-places-top-bottom-auto", "`caption.place` top, bottom and auto is the cut's ask: the timeline row carries it, `direction.caption_place_asked` counts the three, the live band never moves", [
        {"kind": "pause", "seconds": 0.5, "caption": {"text": "At the top", "place": "top"}},
        {"kind": "pause", "seconds": 0.5, "caption": {"text": "At the bottom", "place": "bottom"}},
        {"kind": "pause", "seconds": 0.5, "caption": {"text": "Placed for me", "place": "auto"}},
        {"kind": "pause", "seconds": 0.5, "caption": "No place asked"}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-cleared-by-a-plain-step", "a step with no caption clears the band: step 2 has no caption row, step 3 raises a new one, and the `.vtt` holds two cues", [
        {"kind": "pause", "seconds": 0.5, "caption": "First"},
        {"kind": "pause", "seconds": 0.5},
        {"kind": "pause", "seconds": 0.5, "caption": "Third"}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-flattens-controls-and-markup", "a caption is flattened to one line (a newline, a tab and a control become a space) and its markup is drawn as the text it is: the timeline text is the film's, the `.vtt` escapes it", [
        {"kind": "pause", "seconds": 0.5, "caption": "line one\nline two\ttabbed \u0007 bell <b>bold</b> & more"}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-long-text-wraps-and-the-vtt-cuts-it", "a caption of 700 characters: the band wraps it, the timeline keeps it whole, and the `.vtt` cue is cut at 500 with the cut said", [
        {"kind": "pause", "seconds": 0.5, "caption": " ".join(["word%03d" % i for i in range(100)])}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-on-a-failed-step", "a caption on a step whose locator resolves nothing: the band goes up, the step reads `fail:locator`, the take stops there and the caption row is kept", [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Nowhere"}, "caption": "This will not resolve"}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-caption-with-no-direction", "`--no-direction` draws nothing: `direction.on` is false, no caption is counted, the `place` ask is still counted for the cut, the rows are null and no `.vtt` is written", [
        {"kind": "act", "verb": "click", "locator": GO, "caption": {"text": "Never drawn", "place": "top"}}], argv_extra=["--no-direction"])
    # ---- zoom
    _take("st-cli-record-zoom-on-the-acted-control", "a zoom on the control the step acts on: the crop is square in fraction space, the shot is stamped, and the rect is read after the step", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": GO, "factor": 2, "seconds": 0.4}}])
    _take("st-cli-record-zoom-on-another-observed-control", "a zoom on a control the step does not act on, one the take's own reading already listed (no fresh observe)", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": MORE, "factor": 3, "seconds": 0.3}},
        {"kind": "act", "verb": "click", "locator": MORE}])
    _take("st-cli-record-zoom-on-a-control-nothing-has-listed", "a zoom on a control only a later step reaches and the page has not yet made: refused with the sentence that names what was listed, no fresh read of the page", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": LATE_BTN, "factor": 2, "seconds": 0.3}},
        {"kind": "act", "verb": "click", "locator": LATE_BTN}], fixture=LATE)
    _take("st-cli-record-zoom-on-the-changed-region", "a `changed` zoom: the compositor compares the frame before the step with the one after and the crop is framed on the difference", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": "changed", "factor": 2, "seconds": 0.4}}])
    _take("st-cli-record-zoom-changed-on-a-pause-finds-nothing", "a `changed` zoom on a step that changes nothing: refused, `nothing on the page changed measurably`, never a shot of something iris has no reason to believe is interesting", [
        {"kind": "pause", "seconds": 0.5, "zoom": {"on": "changed", "factor": 2, "seconds": 0.3}}])
    _take("st-cli-record-zoom-on-a-target-that-fills-the-frame", "a zoom on a control nearly as wide as the frame: a target that does not fit the shot asked for is refused with its own sentence (`spans 94% of the frame`)", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": WIDE_BTN, "factor": 2, "seconds": 0.3}},
        {"kind": "act", "verb": "click", "locator": WIDE_BTN}], fixture=WIDE)
    _take("st-cli-record-zoom-factor-one-is-not-a-zoom", "a factor of 1 is a refusal that says it is not a zoom, with the rect and the asked factor beside it", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": GO, "factor": 1, "seconds": 0.3}}])
    _take("st-cli-record-zoom-at-the-bounds-of-factor-and-seconds", "the largest factor (8) and an instant move (0 seconds) are allowed and drawn as asked: the crop is the eighth of the frame and the row carries the asked numbers", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": GO, "factor": 8, "seconds": 0}}])
    # ---- rect_of
    _take("st-cli-record-rect-of-by-locator-and-by-text", "`rect_of` names a control the take observed and a text range: each reads one rect after the dwell, in the page's own isolated world", [
        {"kind": "act", "verb": "click", "locator": GO, "rect_of": {"go": GO, "who": {"text": "Ada"}}}])
    _take("st-cli-record-rect-of-text-nth-ambiguous-and-missing", "a text that matches several places needs an `nth` (several without one, one past the end and no match are each a named refusal with the count the scan saw)", [
        {"kind": "pause", "seconds": 0.5, "rect_of": {"one": {"text": "ready", "nth": 1}, "many": {"text": "ready"}, "far": {"text": "ready", "nth": 9}, "gone": {"text": "not on this page"}}}])
    _take("st-cli-record-rect-of-a-wrapped-text-range", "a text range that wraps over lines carries `lines` and one rect per line, each cut to the viewport", [
        {"kind": "pause", "seconds": 0.5, "rect_of": {"fox": {"text": "quick brown fox jumps"}}}])
    _take("st-cli-record-rect-of-a-control-nothing-has-listed", "a region naming a control no reading has listed is `unresolved` and says how many controls of that role the take has seen, naming nothing the page called anything", [
        {"kind": "act", "verb": "click", "locator": GO, "rect_of": {"late": LATE_BTN}},
        {"kind": "act", "verb": "click", "locator": LATE_BTN}], fixture=LATE)
    _take("st-cli-record-rect-of-while-zoomed-keeps-the-crop", "a region read while the film is zoomed carries the crop beside its fractions, which are of the viewport and not of the cropped frame", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": GO, "factor": 2, "seconds": 0.4}, "rect_of": {"go": GO}}])
    _take("st-cli-record-rect-of-with-no-direction-still-reads", "`--no-direction` draws nothing but the timeline's reads still happen: the regions are read, the zoom is not", [
        {"kind": "act", "verb": "click", "locator": GO, "zoom": {"on": GO, "factor": 2, "seconds": 0.3}, "rect_of": {"go": GO, "who": {"text": "Ada"}}}], argv_extra=["--no-direction"])
    _take("st-cli-record-caption-zoom-and-regions-on-one-step", "a caption, a zoom and two regions on one step: all three ride the same stamps and the ledger is the one a rehearsal produces", [
        {"kind": "act", "verb": "click", "locator": GO, "caption": {"text": "Everything at once", "place": "auto"}, "zoom": {"on": GO, "factor": 2, "seconds": 0.4},
         "rect_of": {"go": GO, "status": {"text": "done"}}}], tree=("film.mp4", "film.mp4.json", "film.vtt"))
    # ---- the three tests of `tests/test_regions_page.py` that read a control's rect through `regions.read_node` (owed to this row by the verb ledger): a region over a control cut by what clips it
    big = {"width": 1000, "height": 700}
    BORDERED = {"role": "button", "name": "Bordered"}
    _take("st-cli-record-rect-of-a-control-half-inside-a-clipper", "a region over a control half inside an `overflow:hidden` box: the rect is cut to what shows and says so (`clipped`, with the uncut box beside it)", [
        {"kind": "act", "verb": "click", "locator": BORDERED},
        {"kind": "pause", "seconds": 0.5, "rect_of": {"half": {"role": "button", "name": "Halfbtn"}}}], record_extra=big, fixture=SCROLLER)
    _take("st-cli-record-rect-of-own-overflow-keeps-the-border-box", "a button with `overflow:hidden` clips its CONTENT, not its own border box: the region is the whole box and is not called clipped", [
        {"kind": "act", "verb": "click", "locator": BORDERED, "rect_of": {"border": BORDERED}}], record_extra=big, fixture=SCROLLER)
    _take("st-cli-record-rect-of-a-control-scrolled-out-of-its-scroller", "a region over a control scrolled out of its scroller is refused (`clipped away by a container that scrolls`), never a ring on empty page", [
        {"kind": "act", "verb": "click", "locator": BORDERED},
        {"kind": "pause", "seconds": 0.5, "rect_of": {"deep": {"role": "button", "name": "Deep button"}}}], record_extra=big, fixture=SCROLLER)
