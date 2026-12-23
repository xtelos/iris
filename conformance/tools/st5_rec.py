"""P8-12 batch 5, group I: the states of `iris record` and of the live take that need a take to END badly, and the one plain word that needs a cut-short download.
"""
import json

import gen_security_cases as gsc
from bt_lib import sess_case
from gen_security_cases import tool
from sec_cred import take_rules
from gen_security_cases import ENV_B

GO = "<!doctype html><meta charset=utf-8><title>Go</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><button>Go</button><p>Real content that renders every time.</p>"
BIND = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout.pid": {"rule": "bind", "name": "pid"}, "stdout.session": {"rule": "bind", "name": "session"},
        "stdout.artifact_dir": {"rule": "bind", "name": "dir"}}
BR = dict(env=ENV_B, needs=["browser"], timeout_s=240)


def edit(path, old, new, kind):
    return {"edit": {path: [[old, new]]}, "kind": kind}


SP = json.dumps({"format": 2, "header": {"route": "$FIXTURE_URL/index.html", "record": {"width": 640, "height": 400}},
                 "steps": [{"kind": "pause", "seconds": 0.5}]})


STOP_OLD = "    if not isinstance(res, dict) or res.get(\"error\"):"
THROW_OLD = "res = comp.evaluate(_STOP, await_promise=True,"
BLOB_OLD = "            blob = base64.b64decode(b64)\n            if not blob:"


#: the measures of a scripted take (entries `range-take-measures` and `range-record-take`): a floor of 0 and a cap that holds for ANY take, from the
#: documented ceiling `recorder.TAKE_CEILING_SECONDS` (840 s) for the seconds and a loose upper bound for the counts
#: THE CAPS OF `achieved_bits_per_second` (entry `range-achieved-bitrate`): the kept file's bytes over the film's seconds, each derived from what the case keeps, never from one recording.
#: A real film is capped at the recorder's own ask, `MediaRecorder.videoBitsPerSecond` read back (2,500,000 with no ask, `recorder._quality`: "the recorder's own default"), which the same answer holds
#: Exact as `quality.video_bits_per_second`: a plain page is "below the ask" (`_quality`'s note; 37088 and 39361 measured). The forced blob case keeps TEN bytes (80 bits) over a film of at least the
#: pause (0.5 s) plus `recorder.TAIL_SECONDS` (1.0 s) after it, so at most 80 / 1.5 = 53.3 bits a second, cap 54: a port that reads the ENCODER's bytes (37088 in the real film) is far over it.
RECORDER_ASK_BPS = 2500000
BLOB_MAX_BPS = 54
SECONDS = ("seconds", "start", "end", "t0", "t1", "film_seconds", "recorder_span_s", "stamp_jitter_s")
COUNTS = ("frames", "forwarded", "dropped_frames", "frames_decoded", "frames_relayed")


def ranges(*also_bytes):
    r = {}
    for leaf in SECONDS:
        r["stdout**.%s" % leaf] = {"rule": "range", "min": 0, "max": 840}
    for leaf in COUNTS:
        r["stdout**.%s" % leaf] = {"rule": "range", "min": 0, "max": 100000}
    r["stdout.steps[*].held_seconds"] = {"rule": "range", "min": 0.5, "max": 600}     # a pause holds at least the seconds asked (0.5) and at most the take's bound
    for leaf in also_bytes:
        r["stdout**.%s" % leaf] = {"rule": "range", "min": 0, "max": 10 ** 9}
    return r


def take(cid, why, argv_extra, install=None, note_tag="record", files=True, measured=(), extra_expect=None):
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json"] + argv_extra
    kw = dict(BR)
    if install:
        kw["install"] = install
    if files:
        kw["files"] = {"tree": ["$TMP/artifacts"]}
    gsc.cli(cid, "P8-44", argv, why, note_tag, fixture={"files": {"index.html": GO}}, state={"files": {"$TMP/sp.json": SP}}, expect=dict(BIND, **dict(ranges(*measured), **(extra_expect or {}))), **kw)


def build():
    live_build()
    download_build()
    recurrence_build()
    take("st-cli-record-no-out-keeps-no-file", "a one-pause take with no `--out`: the take runs and is filmed, nothing is kept, and it reads `unverified:no-file` (exit 1), never `recorded`: `recorded` says a film exists. The step ledger and the timeline ride on the answer, and the artifact directory holds nothing", [], measured=("bytes",))
    take("st-cli-record-the-recorder-does-not-stop", "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause take with `--out` and the check on the recorder's stop answer swapped, in the install copy, for one that always fires: the recorder did not stop cleanly, `unverified:encoder`, no film produced and none written; the step ledger is kept beside it in a `.lost.json`", ["--out", "film.mp4"], install=edit("iris/recorder.py", STOP_OLD, "    if True:", "forced"))
    take("st-cli-record-the-write-out-bound-runs-out", "SEAM. A one-pause take with `--out` and `recorder.MAX_WRITE_SECONDS` (120 s, the write-out's own bound, no flag sets it) swapped, in the install copy, for 0: the take runs and is filmed, the bound is already gone when the film is pulled out of the browser, so no chunk is read, the film is truncated at chunk 0, `unverified:encoder`, and nothing is written", ["--out", "film.mp4"], install=edit("iris/recorder.py", "MAX_WRITE_SECONDS = 120.0", "MAX_WRITE_SECONDS = 0.0", "constant"))
    take("st-cli-record-the-screencast-is-refused", "SEAM. A one-pause take with `--out` and the `Page.startScreencast` command the take starts its film with named something Chrome has no command for: Chrome's own error reply "
         "ends the take before a step runs, `unverified:record` (\"the browser went away during the take\"), no film and no file", ["--out", "film.mp4"],
         install=edit("iris/recorder.py", 'b.call("Page.startScreencast",\n                   {"format": "jpeg", "quality": 80, "everyNthFrame": 1},', 'b.call("Page.startScreencastNo",\n                   {"format": "jpeg", "quality": 80, "everyNthFrame": 1},', "cdp-rename"))
    take("st-cli-record-the-box-tree-nests-deeper-than-allowed", "SEAM. A one-pause take with `--out` and `mp4.MAX_DEPTH` (64, how deep a box may nest before the reader stops) swapped, in the install copy, for 1: the film Chrome "
         "really encoded is read against a bound it exceeds, so its box tree does not hold together, `unverified:container`, never `recorded` on a byte count", ["--out", "film.mp4"],
         install=edit("iris/mp4.py", "MAX_DEPTH = 64", "MAX_DEPTH = 1", "constant"), measured=("bytes", "movie_duration_s", "size_bytes"),
         extra_expect={"stdout.timeline.film.sha256": {"rule": "any-string"}, "stdout.quality.achieved_bits_per_second": {"rule": "range", "min": 0, "max": RECORDER_ASK_BPS}})
    take("st-cli-record-the-browser-stops-answering-at-stop","FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause take with `--out` and the script that stops the recorder swapped, in the install copy, for one that throws: the browser could not be stopped, `unverified:record` (the film is lost, the step ledger is whole and rides on the answer), no film kept", ["--out", "film.mp4"], install=edit("iris/recorder.py", THROW_OLD, "res = comp.evaluate(\"throw new Error('seam')\", await_promise=True,", "forced"))
    take("st-cli-record-the-film-does-not-parse", "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause take with `--out` and the chunk read back from the browser swapped, in the install copy, for ten bytes that are no mp4: a file was written and its box tree does not hold together, `unverified:container`, never `recorded` on a byte count", ["--out", "film.mp4"], install=edit("iris/recorder.py", BLOB_OLD, "            blob = b'not an mp4'\n            if not blob:", "forced"),
         extra_expect={"stdout.quality.achieved_bits_per_second": {"rule": "range", "min": 0, "max": BLOB_MAX_BPS}})


# --- the live take over MCP (owner P8-46): a take that ends in a state other than `recorded` --------------------------------------------------------------
ENV_LIVE = dict(gsc.ENV_B, IRIS_LIVE_RECORDING="1")
TAKE_PAGE = "<!doctype html><title>Take</title><style>body{margin:0;font:20px sans-serif}</style><h1>Filmed</h1><button id=ok>Ok</button>"


def call(name, **args):
    return tool(name, dict({"session": "$sid"}, **args))


def live(cid, note, steps, install, extra=None):
    rules = dict(take_rules(), **{"messages[*].payload.film.frames.relayed": {"rule": "range", "min": 0, "max": 100000},
                                  "messages[*].payload**.movie_duration_s": {"rule": "range", "min": 0, "max": 1800},
                                  "messages[*].payload.pump.frames.after_stop": {"rule": "range", "min": 0, "max": 100000},
                                  "messages[*].payload.pump.deferral.high_water_bytes": {"rule": "range", "min": 0, "max": 4 << 20}})
    rules.update(extra or {})
    sess_case(cid, "P8-46", "live-take", {"index.html": TAKE_PAGE}, steps, note, env=ENV_LIVE, expect=rules, install=install)


def live_build():
    live("st-mcp-live-take-the-log-cannot-be-built-at-close", "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A live take left running when its session is closed, with the line that reads the finished log's step total swapped, in the "
         "install copy, for a read of a key the log does not have: the close result's `live_take` is `unverified:live-take-lost`, a fixed block that names the cause and claims no film",
         [call("iris_record_start", out="film.mp4"), call("iris_pause", seconds=1.2)],
         edit("iris/live_take.py", 'steps_total = block["steps_total"]', 'steps_total = block["steps_total_no"]', "forced"))
    live("st-mcp-live-take-the-camera-fails-while-finishing", "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A live take stopped with the call that finishes the camera's film renamed, in the install copy, to one the camera does not have: "
         "the stop's answer is `unverified:live-take-failed` with `filmed: false` and no film, a fixed reason that names the exception type only",
         [call("iris_record_start", out="film.mp4"), call("iris_pause", seconds=1.2), call("iris_record_stop")],
         edit("iris/live_take.py", "self.film_result = cam.finish(cause)", "self.film_result = cam.finish_no(cause)", "forced"))
    live("st-mcp-live-take-the-finish-bound-runs-out", "SEAM. A live take stopped with the camera's finish bound for an explicit stop (20 s, no argument sets it) swapped for none, in the install copy: "
         "the chunks spooled while the take ran are kept as a `.partial` prefix and the stop's answer is `unverified:live-take-partial`, never `recorded`. The take is eight pauses long (9.6 s) on purpose: "
         "with three (3.6 s) about one replay in ten under 24 CPU burners found no chunk spooled when the bound ran out and read `unverified:live-take-failed` instead (the kept prefix decides the state, "
         "and the spool engages on the take's own clock)",
         [call("iris_record_start", out="film.mp4")] + [call("iris_pause", seconds=1.2)] * 8 + [call("iris_record_stop")],
         edit("iris/live_film.py", 'FINISH_BOUND_S = {"stop": 20.0,', 'FINISH_BOUND_S = {"stop": 0.0,', "constant"))


# --- a page that comes back to a frame it showed (owner P8-31): `recurred` -------------------------------------------------------------------------------------
CYCLE = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}#r{width:200px;height:100px}</style><h1>Dashboard</h1><div id=r></div>"
         "<p id=p></p><script>setTimeout(function(){document.getElementById('p').textContent='Real content that renders every time.'},300);var on=false;setInterval(function(){on=!on;document.getElementById('r').style.background=on?'#c00':'#00c'},120)</script>")


def recurrence_build():
    gsc.cli("st-cli-shoot-recurrence-finds-a-return", "P8-31", ["shoot", "$FIXTURE_URL/a.html", "--settle", "3", "--recurrence", "--json", "--out", "$TMP/artifacts/shot.png"],
            "a page that paints 300 ms after load and then flips one block between two colours every 120 ms, which the settle watch does not see as change: the film finds the page back at a "
            "frame it had shown, `recurrence.state` `recurred`, and the verdict is `unverified` (a page that comes back to a picture has not finished), never a pass",
            "recurrence", fixture={"files": {"a.html": CYCLE}},
            expect=dict(BIND, **{"stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
                                 "stdout.elapsed": {"rule": "range", "min": 0}, "stdout.png_bytes": {"rule": "range", "min": 1000},
                                 "stdout.recurrence.film_seconds": {"rule": "range", "min": 0, "max": 60}, "stdout.recurrence.seconds_apart": {"rule": "range", "min": 0, "max": 60}, "stdout.recurrence.fps": {"rule": "range", "min": 1, "max": 120},
                                 "stdout.recurrence.frames": {"rule": "range", "min": 0, "max": 1000}, "stdout.recurrence.compares": {"rule": "range", "min": 0, "max": 450},
                                 "stdout.recurrence.swept_max_lag": {"rule": "range", "min": 0, "max": 150}}), **BR)
    # P8-31: the one `--film` case that composes a contact sheet. A settled page sends exactly ONE frame, so the film's rows are a list of one (list lengths are always
    # compared exactly, which is why a MOVING page, whose frame count is the box's, cannot be a case); the sheet is a PNG file the case checks by decoding.
    gsc.cli("st-cli-shoot-film-a-settled-page-is-one-frame", "P8-31", ["shoot", "$FIXTURE_URL/a.html", "--json", "--film", "$TMP/artifacts/sheet.png", "--film-seconds", "1"],
            "`shoot --film` of a page that settles at once: a settled page still sends ONE frame, so the film is `filmed` with one row (`changed` and `changed_from` null: nothing to compare it against), "
            "one tile on a sheet that is a real PNG, and the verdict is the page's own `pass`; the film is taken after it was decided",
            "film", fixture={"files": {"a.html": GO}},
            files={"must": [{"kind": "png", "name": "sheet", "path": "$TMP/artifacts/sheet.png", "min_size": 200}]}, expect=dict(BIND), **BR)
    repeat_early_build()
    # P8-31 round 1: a bounce hop that produces no document is a `no_document` answer, and `cli._run_browser` reads the film key off ANY result that carries `navigation`:
    # the film says `unverified:filmstrip`, not `null` (null elsewhere means nobody asked). The route is a page the first browser request gets and a 204 every request after it.
    gsc.cli("st-cli-shoot-film-a-bounce-hop-with-no-document-says-so", "P8-31", ["shoot", "$FIXTURE_URL/index.html", "--json", "--bounce", "--settle", "1", "--film", "$TMP/artifacts/sheet.png"],
            "`shoot --bounce --film` of a page that loads once and answers every later request with a 204: the first load is a document, the bounce's reload produces none, so the answer is "
            "`unverified:no-document` and the film key says `unverified:filmstrip` (no film was taken) and writes no sheet, as it does for a first navigation that produced none",
            "film", fixture={"routes": {"/index.html": {"status": 204, "body": "", "first_browser": {"status": 200, "body": GO}}}},
            files={"tree": ["$TMP/artifacts"]},
            expect={"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
                    "stdout.elapsed": {"rule": "range", "min": 0}}, **BR)


def repeat_early_build():
    """P8-31 round 1: a refusal that comes BEFORE a browser is never repeated (`cmd_shoot` emits and returns before `_repeat`): `stability` null, the plain reason,
    exit 1, however many runs were asked for. Each of these is a refusal `cmd_shoot` makes before `_repeat` is reached, with the Rust asked for `--repeat 2` or 3."""
    why = "`--repeat %d` over a refusal that comes before any browser starts: `cmd_shoot` answers it once and returns before `_repeat`, so `stability` is null and the reason carries no run count"
    gsc.cli("st-cli-shoot-repeat-a-refused-scheme-is-not-repeated", "P8-31", ["shoot", "ftp://example.com/x", "--repeat", "2", "--json"], why % 2, "repeat")
    gsc.cli("st-cli-shoot-repeat-a-bad-window-is-not-repeated", "P8-31", ["shoot", "http://localhost:1", "--repeat", "2", "--window", "bogus", "--json"], why % 2, "repeat")
    gsc.cli("st-cli-shoot-repeat-a-bad-ready-condition-is-not-repeated", "P8-31", ["shoot", "http://localhost:1", "--repeat", "2", "--ready-role", "button", "--json"], why % 2, "repeat")
    gsc.cli("st-cli-shoot-repeat-no-browser-is-not-repeated", "P8-31", ["shoot", "http://localhost:1", "--repeat", "3", "--json"], why % 3, "repeat",
            expect={"stdout.preflight.reason": {"rule": "free-text"}, "stdout.reason": {"rule": "free-text"}})


# --- a download that ends early (owner P8-40): `canceled` -----------------------------------------------------------------------------------------------------
def download_build():
    from bt_lib import act
    case = sess_case("st-mcp-download-cut-short-by-the-server", "P8-40", "downloads",
                     {"index.html": "<!doctype html><meta charset=utf-8><title>Files</title><a href=\"/short.bin\">Short</a>"},
                     [act(role="link", name="Short", verb="click"), {"pause": 1.5}],
                     "a download whose server declares 100000 bytes (`Content-Length`), sends 16 and closes the connection, with the session's downloads opted in: Chrome reports the transfer "
                     "cancelled and iris says `canceled`, never `completed` and never a file", sessions=(("$sid", {"allow_downloads": True}),))
    case["fixture"]["routes"] = {"/short.bin": {"body": "sixteen bytes!!!", "declared_length": 100000, "content_type": "application/octet-stream",
                                                "headers": [["Content-Disposition", "attachment; filename=\"short.bin\""]]}}
