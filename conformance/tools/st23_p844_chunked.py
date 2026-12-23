"""P8-44 stage 4b: `iris record --chunked`, the chunk spool and what a truncated or failed chunked film is called, RECORDED from the frozen Python.

A `--chunked` take asks MediaRecorder for a chunk every `recorder.CHUNK_MS` (500 ms, honoured only approximately: the unit is the fragment) and APPENDS EACH CHUNK TO THE PART FILE WHILE THE TAKE RUNS
(`recorder._Spool`, P6-19, V-02), so a take killed mid-film leaves a playable prefix. The write-out then carries on from the next chunk into the same part file. The cases here are the ones that
name what the take is called when the spool and the write-out disagree about how much film there is:

  * `completes`: the film is whole, `chunked: true`, the container's own header carries no duration (`mvhd` 0, which is the trade-off `--chunked` buys and is not damage);
  * `no-out`: `--chunked` with no `--out` has no part file and so no spool: the take is filmed, kept nowhere, and `unverified:no-file`;
  * `write-out-bound-runs-out` (T-08, SEAM): the write-out's own bound (`recorder.MAX_WRITE_SECONDS`, 0) is gone when the film is pulled out of the browser, so the chunks the spool appended
    are all there is. Phase 6 recorded a finding (T-08) that a truncated chunked film still reached `recorded`: the frozen Python ENDS UP calling it `unverified:encoder` ("the film is truncated at
    chunk k of n"), and the prefix is kept under `<out>.partial`, NEVER at `<out>`. A port that kept it at `<out>` or called it `recorded` is looser than the Python and is not equal;
  * `a-pull-is-lost` (FORCED): the one chunk the write-out reads after the spool is read as lost (a FileReader error): the film would have a hole, `unverified:encoder`, nothing kept, and the
    spooled prefix the take had already appended is REMOVED (not left as an unnamed `.part`);
  * `the-recorder-does-not-stop` (FORCED): a stop that is no stop: the chunks already appended are a playable prefix and are KEPT as `<out>.partial` and named, because a take that stops answering is
    exactly when a hard kill would have left them;
  * `the-browser-goes-away` (FORCED): the browser fails after chunks are on disk: `unverified:record`, the prefix is kept as `<out>.partial` and named, no sidecar.

The counts of chunks and bytes in a reason are Chrome's (how many fragments it cut, when each arrived), so the reasons name them and the entry `chunked-take-reason-measures` masks only those digits.
"""
import gen_security_cases as gsc
from st21_p844_shield import _ranges
import json

from st5_rec import BR, BIND, edit, ranges

OWNER = "P8-44"
TAG = "chunked"
MEASURED = ("bytes", "movie_duration_s", "size_bytes")

STOP_OLD = "    if not isinstance(res, dict) or res.get(\"error\"):"
PULL_OLD = "b64 = comp.evaluate(_PULL % i, await_promise=True, timeout=left)"
GONE_LAST = ("b64 = comp.evaluate(_PULL % i, await_promise=True, timeout=left) if i < len(meta) - 1 "
             "else (_ for _ in ()).throw(_browser.BrowserError('browser closed the pipe (seam pull)'))")
TAIL_OLD = "_hold(b, TAIL_SECONDS, budget.at, relay)"
#: a page that repaints every 100 ms, so MediaRecorder has something to cut: a static page makes ONE fragment however long it is filmed (measured: `chunk_count` 2 for a 3.5 s film), and a spool with
#: nothing to append is a take that never engaged it. A 3 s pause and the 2 s mount and 1 s tail make a film of about 6 s.
ANIM = ("<!doctype html><meta charset=utf-8><title>Go</title><style>body{margin:0;font:16px sans-serif;background:#fff}#b{width:30vw;height:30vh;background:#c33}</style>"
        "<h1>Dashboard</h1><div id=b></div><script>var n=0;setInterval(function(){n++;var b=document.getElementById('b');b.style.marginLeft=(n%40)+'vw';b.style.background=(n%2)?'#c33':'#33c'},100)</script>")
SP = json.dumps({"format": 2, "header": {"route": "$FIXTURE_URL/index.html", "record": {"width": 640, "height": 400}}, "steps": [{"kind": "pause", "seconds": 3.0}]})
WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}


def _take(cid, why, argv_extra, install=None, expect=None, film=False, files=None):
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json"] + argv_extra
    kw = dict(BR)
    if install:
        kw["install"] = install
    spec = {"tree": ["$TMP/artifacts"]}
    if film:
        kw["needs"] = ["browser", "ffmpeg"]
        spec["must"] = [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "colours": [WHITE], "name": "film"}]
    spec.update(files or {})
    gsc.cli(cid, OWNER, argv, why, TAG, fixture={"files": {"index.html": ANIM}}, state={"files": {"$TMP/sp.json": SP}}, expect=dict(BIND, **(expect if expect is not None else ranges(*MEASURED))),
            files=spec, **kw)


def build():
    _take("st-cli-record-chunked-a-take-completes",
          "`record --chunked --out film.mp4` of a one-pause take: the chunks are appended to the part file while the take runs and the write-out carries on from the next one, so the film is whole and the "
          "take is `recorded` with `chunked: true`. The container's header carries no duration (`mvhd` 0, the trade-off `--chunked` buys), which is not damage; the file decodes",
          ["--out", "film.mp4", "--chunked"], expect=_ranges(), film=True)
    _take("st-cli-record-chunked-with-no-out-films-and-keeps-nothing",
          "`record --chunked` with no `--out`: there is no file to append to, so there is no spool and no part file; the take is filmed and kept nowhere and reads `unverified:no-file` (exit 1), "
          "`chunked: true`, never `recorded`", ["--chunked"])
    _take("st-cli-record-chunked-the-write-out-bound-runs-out",
          "SEAM (T-08). A one-pause `--chunked` take with `--out` and `recorder.MAX_WRITE_SECONDS` (the write-out's own bound) swapped, in the install copy, for 0: the chunks the spool appended while the "
          "take ran are all there is, so the film is TRUNCATED at chunk k of n and is `unverified:encoder`, never `recorded`; the playable prefix is kept as `film.mp4.partial` and named, and nothing is "
          "written at `film.mp4`", ["--out", "film.mp4", "--chunked"], install=edit("iris/recorder.py", "MAX_WRITE_SECONDS = 120.0", "MAX_WRITE_SECONDS = 0.0", "constant"))
    _take("st-cli-record-chunked-a-pull-is-lost",
          "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause `--chunked` take with "
          "the chunk the write-out reads after the spool swapped, in the install copy, for a read that failed: the film would have a hole in it, `unverified:encoder`, nothing is kept, and the chunks the "
          "spool had appended are removed with the part file, not left behind", ["--out", "film.mp4", "--chunked"], install=edit("iris/recorder.py", PULL_OLD, "b64 = None", "forced"))
    _take("st-cli-record-chunked-the-recorder-does-not-stop",
          "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause `--chunked` take with "
          "the stop of the recorder swapped, in the install copy, for a stop that answers no stop: the chunks already appended are a playable prefix and are KEPT as `film.mp4.partial`, named in the "
          "reason, `unverified:encoder`, and nothing is written at `film.mp4`", ["--out", "film.mp4", "--chunked"], install=edit("iris/recorder.py", STOP_OLD, "    if True:", "forced"))
    _take("st-cli-record-chunked-the-browser-dies-on-the-last-chunk",
          "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A `--chunked` take whose last "
          "chunk read swapped, in the install copy, for a browser that closed its pipe: the chunks before it are a contiguous run of whole chunks the take already put on disk (P6-19 review F2), so "
          "the film is kept under its own name as `film.mp4.partial`, never at `film.mp4`, and the take reads `unverified:record` with the ledger riding on it, never `recorded`",
          ["--out", "film.mp4", "--chunked"], install=edit("iris/recorder.py", PULL_OLD, GONE_LAST, "forced"))
    _take("st-cli-record-chunked-the-browser-goes-away-with-chunks-on-disk",
          "FORCED (the edit rewrites a condition or injects a failure, so the state is NOT credited as reached; the case records what the Python does when it is forced). A one-pause `--chunked` take whose "
          "closing hold is swapped, in the install copy, for a browser that fails: the chunks appended while the take ran are a whole-chunk prefix of what was filmed, kept as `film.mp4.partial` and "
          "named, `unverified:record`, no sidecar describes it and nothing is written at `film.mp4`", ["--out", "film.mp4", "--chunked"],
          install=edit("iris/recorder.py", TAIL_OLD, "raise _browser.BrowserError('the browser pipe closed (seam)')", "forced"))
