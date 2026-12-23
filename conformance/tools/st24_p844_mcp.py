"""P8-44 stage 7: `iris_record` as ONE MCP tool call, RECORDED from the frozen Python.

The frozen `mcp_server._record` builds the argv of `iris record --json PATH`, sets `bitrate` on the parsed namespace AFTER the parse (the raw JSON value, never `--bitrate`), runs `cmd_record` in
process and returns `digest.carry_timeline` of the answer. Until this stage the Rust MCP server answered every `iris_record` with `refused:not-native`. The cases hold what a caller sees:

  * a rehearsal (`rehearse: true`): `rehearsed`, `filmed: false`, the `verdict` kept, never a pass, the app's state changed, nothing written;
  * a take with a camera (`out`): the film and its sidecar, the step ledger, the timeline carried whole; an EMPTY `out` is a real request (film and write nothing, `unverified:no-file`), never dropped;
  * the early answers that come before a browser: a rehearsal beside a film output (`out`, and `bitrate`, which is not in the argv), `repo` beside `url`, a path that reads as a flag, a `reduced_motion`
    that is not a boolean (a tool error that names the type), a screenplay that is not there;
  * `bitrate` is the RAW JSON value: a text is "not a finite number" with a note in `adjusted` and the recorder's default, a number too big is clamped to the ceiling and said;
  * a long timeline is a SUMMARY that says it was cut and names the sidecar (`digest.carry_timeline`, 12000 characters);
  * a take that asks for a caption (direction's drawing half) was the frozen Python's WHOLE until P8-45, when captions became native: the two cases that carry one moved forward by name to P8-45
    (C-16, tag `captions`), and the one whose id said "is the pythons" is now `st-mcp-record-a-captioned-take-carries-its-caption` (the old id is in `conformance/census.json` under `retired`).

The measures of a take (seconds, frame and byte counts) are ranges documented by the recorder's own ceilings, as the CLI cases of this row declare them.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, mcp, tool
from st5_rec import RECORDER_ASK_BPS

OWNER = "P8-44"
TAG = "record"
BR = dict(env=ENV_B, needs=["browser"], timeout_s=240)

PAGE = ("<!doctype html><meta charset=utf-8><title>Go</title><style>body{margin:0;font:16px sans-serif}button{font-size:18px;padding:10px;margin:8px}</style><h1>Dashboard</h1>"
        "<button id=go>Go</button><div id=out>ready</div><script>document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';};</script>")


def _sp(steps, record=None):
    return {"files": {"$TMP/sp.json": {"json": {"format": 2, "header": {"route": "$FIXTURE_URL/index.html", "record": record or {"width": 640, "height": 400}}, "steps": steps}}}}


CLICK = [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}}, {"kind": "check", "check": "text", "expected": "went"}]
PAUSE = [{"kind": "pause", "seconds": 0.5}]


def _mcp(rules):
    """The rules of a CLI case, on the MCP answer: `stdout` is `messages[*].payload` (a file rule has no place here)."""
    out = {}
    for key, rule in rules.items():
        if key.startswith("stdout**"):
            out["messages[*].payload**" + key[len("stdout**"):]] = rule
        elif key.startswith("stdout."):
            out["messages[*].payload." + key[len("stdout."):]] = rule
    return out


def _light():
    """What an answer that is not a film needs: the preflight's port is the fixture's, and a dialog's `at` is the clock's."""
    return _mcp({"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000},
                 "stdout.steps[*].dialogs[*].at": {"rule": "range", "min": 1000000000}, "stdout.steps[*].elapsed": {"rule": "range", "min": 0, "max": 30},
                 "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30}})


def _ranges(*, quality_cap=None):
    """The measures of a scripted take that was FILMED (entries `range-record-take`, `range-take-measures`, `range-take-timeline-clock`, `range-achieved-bitrate`), on the MCP answer: the rules the
    CLI cases of this row declare (`st21_p844_shield._ranges`), each from the recorder's own bound, never from one recording."""
    from st21_p844_shield import _ranges as shield
    rules = dict(_light())
    rules.update(_mcp({k: v for k, v in shield().items() if not k.startswith("files.") and not k.startswith("stdout.pid") and k not in ("stdout.session", "stdout.artifact_dir")}))
    if quality_cap is not None:
        rules["messages[*].payload.quality.achieved_bits_per_second"] = {"rule": "range", "min": 0, "max": quality_cap}
    return rules


def _record(**kw):
    return tool("iris_record", dict({"path": "$TMP/sp.json", "url": "$FIXTURE_URL/index.html"}, **kw))


def _case(cid, note, calls, steps=None, expect=None, files=None, page=PAGE, owner=OWNER, tag=TAG):
    extra = dict(BR)
    if files:
        extra["files"] = files
    return mcp(cid, owner, calls, note, tag, fixture={"files": {"index.html": page}}, state=_sp(steps or PAUSE), expect=expect or {}, **extra)


def _early(cid, note, calls, steps=None):
    """A case that never reaches a browser: no `needs`, no real chrome."""
    return mcp(cid, OWNER, calls, note, TAG, env=gsc.ENV_NB, fixture={"files": {"index.html": PAGE}}, state=_sp(steps or PAUSE))


#: a take of 40 pauses: a timeline of about 600 characters a step is far over the 12000 the answer spends on it
LONG = [{"kind": "pause", "seconds": 0.05} for _ in range(40)]
#: a step that asks for a caption: direction's drawing half is P8-45's (native since its stage 2; before it a native `record` handed the whole take to the frozen Python)
CAPTIONED = [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "caption": "Press Go"}]


def build():
    _case("st-mcp-record-a-rehearsal-dispatches-and-is-no-pass",
          "`iris_record` with `rehearse: true`: the click DISPATCHES (the check reads `went`), the answer is `rehearsed` with `filmed: false` and the `verdict` kept (`acted`), never a pass word, and nothing "
          "is written (the artifact directory stays empty); a second call with `rehearse: \"false\"` (text, not the boolean) is a take, because the flag is read with `is True`",
          [_record(rehearse=True), _record(rehearse="false", out="")], steps=CLICK, expect=_ranges(), files={"tree": ["$TMP/artifacts"]})
    _case("st-mcp-record-a-take-writes-a-film-and-a-sidecar",
          "`iris_record` with an `out`: a take with a camera writes a film Chrome encoded (`MediaRecorder`, parsed by the container reader) and a JSON sidecar beside it, over a click the page received; the "
          "answer is `recorded` and carries the step ledger and the timeline whole",
          [_record(out="film.mp4")], steps=CLICK, expect=_ranges(quality_cap=RECORDER_ASK_BPS), files={"tree": ["$TMP/artifacts"]})
    _case("st-mcp-record-an-empty-out-films-and-keeps-nothing",
          "`iris_record` with `out: \"\"`: an EMPTY path is a real request (film, write nothing), forwarded on `is not None` and never dropped, so the take is `unverified:no-file`, never `recorded`; a second "
          "call with no `out` keeps its film under the artifact directory",
          [_record(out=""), _record()], expect=_ranges(quality_cap=RECORDER_ASK_BPS), files={"tree": ["$TMP/artifacts"]})
    _case("st-mcp-record-bitrate-is-the-raw-value",
          "`bitrate` is NOT in the argv: the server sets it on the namespace after the parse, as the JSON value the caller sent, so the recorder alone decides. A text is not a finite number (a note in "
          "`adjusted`, the recorder's default) and a number past the ceiling is clamped and said, in both cases with no file kept (`out: \"\"`)",
          [_record(out="", bitrate="fast"), _record(out="", bitrate=999999999), _record(out="", bitrate=True), _record(out="", bitrate=3000000)],
          expect=_ranges(quality_cap=16000000))
    _case("st-mcp-record-a-long-timeline-is-a-summary",
          "a take of 40 pauses has a timeline far over the 12000 characters an `iris_record` answer spends on it: `digest.carry_timeline` replaces it with a summary (`truncated`, the step count, the size, "
          "the sidecar's path), so `out`, `sidecar` and the ledger stay structured rather than falling into the guard's preview; the full timeline is in the sidecar",
          [_record(out="long.mp4")], steps=LONG,
          expect=dict(_ranges(quality_cap=RECORDER_ASK_BPS), **{"messages[*].payload.timeline.chars": {"rule": "range", "min": 12001, "max": 1000000},
                                                                   "messages[*].payload.steps[*].held_seconds": {"rule": "range", "min": 0.05, "max": 600}}), files={"tree": ["$TMP/artifacts"]})
    # P8-44 review F2: a take that goes to the frozen Python as a child could only carry `bitrate` as `--bitrate=<text>`, which the CLI's `type=float` read as a NUMBER: a text "6000000" was filmed at 6 Mbps and
    # said nothing, where the frozen server hands the raw value to `recorder.record`, which films the default look and says `bitrate '6000000' is not a finite number` in `adjusted`.
    # C-16 (P8-45 review 1, F4): a captioned take is answered natively since P8-45, so this case and the next moved forward by name from P8-44 (tag `record`) to P8-45 (tag `captions`)
    _case("st-mcp-record-a-captioned-take-reads-bitrate-as-the-raw-value",
          "`iris_record` of a CAPTIONED take (answered natively since P8-45, stamped `rust`; the case was written when the frozen Python answered it whole) with a `bitrate` that is not a number: a numeric TEXT (`\"6000000\"`, which a float parser would read), a bool, a list and "
          "an integer of 400 digits (which `float()` makes `inf`) each film the recorder's default and say `bitrate X is not a finite number` in `adjusted` with the VALUE the caller sent, never a bitrate "
          "of 6 Mbps; a number past the ceiling is clamped and the note prints the integer the caller sent (999999999, not 999999999.0); no file is kept (`out: \"\"`)",
          [_record(out="", bitrate="6000000"), _record(out="", bitrate=True), _record(out="", bitrate=[1, 2]), _record(out="", bitrate=int("9" * 400)),
           _record(out="", bitrate=999999999), _record(out="", bitrate=3000000)],
          steps=CAPTIONED, expect=_ranges(quality_cap=16000000), owner="P8-45", tag="captions")
    # it was `st-mcp-record-a-captioned-take-is-the-pythons` and said the shipped table hands the take to the frozen Python, stamped `python`: untrue since P8-45 made captions native (the stage 2 flip
    # already answered `rust`). Its id said what it held, so it is renamed and the old id retired in `census.json`
    _case("st-mcp-record-a-captioned-take-carries-its-caption",
          "`iris_record` of a take whose step asks for a `caption` (direction's drawing half, native since P8-45): the Rust server answers it in process, stamped `rust`, `recorded`, with the caption in the "
          "timeline. The frozen Python's server answers the same, which is what the golden records",
          [_record(out="captioned.mp4")], steps=CAPTIONED, expect=_ranges(quality_cap=RECORDER_ASK_BPS), files={"tree": ["$TMP/artifacts"]}, owner="P8-45", tag="captions")
    _early("st-mcp-record-a-rehearsal-beside-a-film-output",
           "a rehearsal films nothing and writes nothing, so a request for a film output contradicts it and is `refused:screenplay` BEFORE anything opens: `out`, an `fps`, and a `bitrate` (which is not in the "
           "argv, so the contradiction reads it from the namespace as the frozen server sets it)",
           [_record(rehearse=True, out="film.mp4"), _record(rehearse=True, fps=24), _record(rehearse=True, bitrate=6000000), _record(rehearse=True, chunked=True),
            _record(rehearse=True, color_scheme="dark")])
    _early("st-mcp-record-the-early-refusals-and-tool-errors",
           "what `iris_record` answers before a browser: `repo` beside `url` (`refused:screenplay`), a `route` with no `repo`, a screenplay that is not there, a path that reads as a flag and a `reduced_motion` "
           "that is not a boolean (each a tool error naming what was wrong), an unknown `color_scheme` (the parser's choices) and a width that is text (the parser's own error)",
           [_record(repo="remote-demo"), _record(route="/x"), tool("iris_record", {"path": "$TMP/nothing.json", "url": "$FIXTURE_URL/index.html"}), tool("iris_record", {"path": "--rehearse"}),
            _record(reduced_motion="false"), _record(reduced_motion=1), _record(color_scheme="sepia"), _record(width="wide")])
