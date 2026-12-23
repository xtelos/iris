"""P8-45 stage 3: the `timeline` cases (a mark that is seen at the install, one that appears during a step, one that tracks, one that is unresolved), RECORDED from the frozen Python.

A `mark` asks WHEN something first shows inside a step: an observer iris installs in the page's isolated world before the step's act and reads once after its dwell, the answer a row of
`timeline.marks`. Every case is a take with a film. What a recording measures is ranged by the entries the earlier rows already hold (`range-take-timeline-clock`) plus the mark clock readings of
this module, each a reading of this run's clock (the instants the observer was installed, saw the thing, last did not and was read), declared PER CASE where the case always has a number there; every
other key of every row stays exact (Q-10), and the sentences a row carries are exact too.

WHAT THE CASES CHOOSE NOT TO PIN, and why. A mark that is NEVER seen has a reason that quotes the observer's own looks and the film seconds it watched for (`could not see it in any of its 6
looks, from 0.083 s to 1.483 s`), numbers of this run, and no allowed difference masks a sentence of a timeline row (Q-10). And the number of looks an observer took (`checks`) is a count of its timer's
ticks: it is exactly 1 where the mark was seen at the install (every case here), and a count of this run's ticks where it was not (a text that appears 400 ms into a step, a mark that is tracked
for half a second). Ranging it would relax an Exact timeline key (RULES 4, Q-10), which is the owner's to allow, so no case here depends on it: the two shapes it would need (a mark that appears during
a step, a track) are held by the recorded corpus of `marks.rows` (`tests/marks_port.py`, `marks_differential.rs`) and by a real take that Rust films and BOTH validators read
(`film_take_real.rs`, `a_take_with_marks_...`), and the question is in the stage 3 progress note of `docs/phase8/SESSION-MAP.md`.
"""
import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "timeline"

PAGE = ("<!doctype html><meta charset=utf-8><title>Marks</title><style>body{margin:0;font:20px sans-serif}button{font-size:20px;margin:8px}p{margin:8px}#slider{position:relative;left:40px;width:60px;height:20px;background:#36c}</style>"
        "<h1>Dashboard</h1><p>Welcome back, <b id=who>Ada</b>. Status: <span id=st>ready</span></p><p>steady ready steady ready</p>"
        "<button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button><button id=more>More</button><div id=slider></div>")
#: a control a later step reaches and the page has not yet made
LATE = ("<!doctype html><meta charset=utf-8><title>Late</title><style>body{margin:0;font:20px sans-serif}button{font-size:20px;margin:8px}p{margin:8px}</style>"
        "<h1>Dashboard</h1><button id=go onclick=\"setTimeout(function(){var p=document.createElement('p');p.id='loaded';p.textContent='Report loaded';document.body.appendChild(p)},400)\">Go</button>")
WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}
GO = {"role": "button", "name": "Go"}
MORE = {"role": "button", "name": "More"}
LATE_BTN = {"role": "button", "name": "Late"}
#: the film clock readings of a mark row, each declared where the case's rows always carry a number (a range never covers `null`)
CLOCK = ("t_installed", "t_stamped", "t_first_visible", "t_watched_until")


def _clock(*names, track=False):
    out = {}
    for name in names:
        out["stdout.timeline.marks[*].%s" % name] = {"rule": "range", "min": 0, "max": 840}
    if track:
        out["stdout.timeline.marks[*].track.samples[*][0]"] = {"rule": "range", "min": 0, "max": 840}
    return out


def _take(cid, why, steps, expect=None, argv_extra=(), fixture=PAGE, tree=("film.mp4", "film.mp4.json")):
    sp = {"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": steps}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--out", "film.mp4"] + list(argv_extra)
    rules = dict(_ranges())
    rules.update(expect or {})
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=240, fixture={"files": {"index.html": fixture}},
            state={"files": {"$TMP/sp.json": {"json": sp}}}, expect=rules,
            files={"tree": ["$TMP/artifacts"], "must": [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "name": "film", "colours": [WHITE]}]})


def build():
    _take("st-cli-record-mark-text-already-showing", "a `mark` on a text that is already on the page when the observer is installed: one look sees it, the row says `visible_at_install`, carries the rect it was seen at and the rect at the read, "
          "and the observer stops (one look, so `checks` is exact)", [
              {"kind": "pause", "seconds": 0.5, "mark": {"who": {"text": "Ada"}}}],
          expect=_clock(*CLOCK))
    _take("st-cli-record-mark-locator-on-the-acted-control", "a `mark` on a control the take already observed (the one the step clicks): the node is handed to the observer, seen at the install, and the row says it was a locator", [
        {"kind": "act", "verb": "click", "locator": GO, "mark": {"go": GO}}],
          expect=_clock(*CLOCK))
    _take("st-cli-record-mark-text-with-several-matches-and-no-nth", "a `mark` on a text that more than one rendered place holds, with no `nth`: the row is seen, says the rect is the first one in document order, and `matches` is the count "
          "the observer stopped at", [
              {"kind": "pause", "seconds": 0.5, "mark": {"ready": {"text": "ready"}}}],
          expect=_clock(*CLOCK))
    _take("st-cli-record-mark-text-with-an-nth", "a `mark` on the second place a text is rendered (`nth` 1): the row is seen at that place and does not say the rect is ambiguous", [
        {"kind": "pause", "seconds": 0.5, "mark": {"second": {"text": "ready", "nth": 1}}}],
          expect=_clock(*CLOCK))
    _take("st-cli-record-mark-names-a-control-nothing-has-listed", "a `mark` on a control no earlier reading of the take listed: unresolved, the row says how many controls of that role the take has seen and names nothing the page called "
          "anything (a mark reads no fresh copy of the page under test, V-05), and the observer is never installed", [
              {"kind": "act", "verb": "click", "locator": GO, "mark": {"late": LATE_BTN}}],
          expect=_clock("t_stamped"))
    _take("st-cli-record-mark-on-a-step-that-resolves-nothing", "a `mark` on a step whose locator resolves nothing: the step fails `fail:locator`, the take stops there, the observer was never installed and the row says so "
          "(`never reached the point where its marks are installed`)", [
              {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Nowhere"}, "mark": {"who": {"text": "Ada"}}}])
    _take("st-cli-record-mark-with-no-direction", "`--no-direction` draws nothing but a mark is not drawing: the observer is installed and read, and the rows are the ones a directed take writes", [
        {"kind": "pause", "seconds": 0.5, "mark": {"who": {"text": "Ada"}}}], argv_extra=["--no-direction"],
          expect=_clock(*CLOCK))
    _take("st-cli-record-mark-two-on-one-step-and-a-second-step", "two marks on one step (a text and a control) and a second step with its own mark: the rows keep authored order, step by step, and each step has its own observer", [
        {"kind": "act", "verb": "click", "locator": GO, "mark": {"go": GO, "who": {"text": "Ada"}}},
        {"kind": "pause", "seconds": 0.5, "mark": {"status": {"text": "done"}}}],
          expect=_clock(*CLOCK))
