"""P8-45 stage 3 close-out: the ledger of a take on a page that has a clock of its own (the owed P8-30 tests `test_timeline_take` x4), RECORDED from the frozen Python.

The page is the control fixture of `tests/test_film_not_lost.py` (`TestTheControlSeesDirectionMoveTheLedgerThroughThePagesClock.PAGE`, the one `tests/test_timeline_take.py` reuses for its V-05
class): a `Confirm` button exists for 5 s after `Open` is clicked, then the page replaces it. Two steps, each with a caption and a `rect_of` of two regions (a control and a text), then a check. If the
camera's reads (the acted element's rect after each act, the regions after each dwell, the caption pushes) took the PAGE'S time, the second click would arrive after the window closed and the step
would read `fail:locator`. So each case below says the same fact through the door `record` has: the ledger of the take is `acted`, `acted`, `assert-ok`, and the take's reads are in the timeline.

THREE RUNS OF ONE SCREENPLAY, one case each: the take with a camera and direction (`--out ""`: it films and keeps nothing, `unverified:no-file`, the timeline is still built), the take with
`--no-direction`, and the rehearsal (`--rehearse`: no camera, no timeline). The three ledgers are the same list in the three goldens (`tests.test_conformance_harness`
`TestTheLedgerOfATakeIsTheRehearsals` reads them), which is the property `test_the_ledger_is_the_rehearsals_with_a_camera_and_without` names. Every key of every timeline row stays exact (Q-10)
apart from the run-clock readings already ranged (`target.t`, `regions[*].t`).
"""
import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "timeline"

#: `TestTheControlSeesDirectionMoveTheLedgerThroughThePagesClock.PAGE` with its 5000 ms window filled in
PAGE = """<!doctype html><title>Window</title>
<style>body{margin:0;font:16px system-ui;background:#0d1117;color:#e6edf3}
button{font-size:18px;padding:10px 20px;margin:8px;background:#238636;color:#fff;border:0}
#slot{padding:18px;min-height:60px}#out{padding:18px;font-size:20px;color:#7ee787}</style>
<div><button id=open>Open</button></div><div id=slot></div><div id=out>waiting</div>
<script>
document.getElementById('open').onclick=function(){
  var slot=document.getElementById('slot');
  slot.innerHTML='<button id=confirm>Confirm</button>';
  document.getElementById('confirm').onclick=function(){
    document.getElementById('out').textContent='confirmed';};
  setTimeout(function(){slot.innerHTML='<p>the window closed</p>';}, 5000);
};
</script>"""
OPEN = {"role": "button", "name": "Open"}
CONFIRM = {"role": "button", "name": "Confirm"}
STEPS = [
    {"kind": "act", "verb": "click", "dwell": 0, "locator": OPEN, "caption": "open the window", "rect_of": {"open": OPEN, "words": {"text": "waiting"}}},
    {"kind": "act", "verb": "click", "dwell": 0, "locator": CONFIRM, "caption": "confirm in time", "rect_of": {"confirm": CONFIRM, "out": {"text": "waiting"}}},
    {"kind": "check", "check": "text", "expected": "confirmed"},
]
REGION_CLOCK = {"stdout.timeline.steps[*].regions[*].t": {"rule": "range", "min": 0, "max": 840}}


def _case(cid, why, argv_extra, rules):
    sp = {"format": 3, "header": {"record": {"width": 960, "height": 600}}, "steps": STEPS}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json"] + list(argv_extra)
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=240, fixture={"files": {"index.html": PAGE}},
            state={"files": {"$TMP/sp.json": {"json": sp}}}, expect=rules, files={"tree": ["$TMP/artifacts"], "must": []})


def build():
    rules = dict(_ranges())
    rules.update(REGION_CLOCK)
    _case("st-cli-record-clock-page-ledger-with-a-camera",
          "a take with a camera and direction (`--out \"\"`, so it films and keeps nothing: `unverified:no-file`) on a page whose `Confirm` exists 5 s after `Open`: the two acts read `acted` "
          "and the check `assert-ok`, so none of the camera's reads took the page's time, and the timeline still carries the rects it read (the acted element and both regions of the first step)",
          ["--out", ""], rules)
    _case("st-cli-record-clock-page-ledger-no-direction",
          "the same screenplay with `--no-direction` (and `--out \"\"`): direction draws nothing, the reads still happen, and the ledger is the same three states",
          ["--out", "", "--no-direction"], rules)
    _case("st-cli-record-clock-page-ledger-rehearsed",
          "the same screenplay rehearsed (`--rehearse`, no camera, no timeline): the ledger a take with a camera must equal, state for state",
          ["--rehearse"], dict(_ranges()))
