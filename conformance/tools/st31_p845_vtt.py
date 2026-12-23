"""P8-45 stage 4: the stale half of the WebVTT file (`iris/vtt.py`, `recorder._store_vtt`, `_remove_stale_vtt`), RECORDED from the frozen Python.

The caption file is `<film stem>.vtt` beside the film. The cases of stage 2 cover the file a captioned take WRITES; these cover what a take does about a file that is ALREADY there (the ask half of
`_store_vtt` when it finds no cue, and the write door's judgement of what it may replace):

* a take with no caption (or `--no-direction`, which draws none) REMOVES a caption file of iris's own left by an earlier take, by SHAPE (the header and provenance note every file iris writes starts with),
  because its cues describe a film that is gone, and says so (`vtt.removed_stale`);
* a take with a caption REPLACES such a file, atomically;
* a caption file somebody wrote by hand (no iris header) is NEVER removed and NEVER replaced: the take stays what it was and the reason says so.

Every key of the result stays exact (Q-10) apart from the run-clock readings the earlier rows range.
"""
import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "captions"
PAGE = ("<!doctype html><meta charset=utf-8><title>Vtt</title><style>body{margin:0;font:20px sans-serif;background:#fff}button{font-size:20px;margin:8px}</style>"
        "<h1>Dashboard</h1><button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button><span id=st>ready</span>")
GO = {"role": "button", "name": "Go"}
#: a caption file of iris's own, by shape (`paths.VTT_HEAD` and a cue an earlier take wrote)
IRIS_VTT = "WEBVTT\n\nNOTE\niris: written from the sidecar timeline (steps[].caption start and end, seconds of film). A navigation aid, never evidence.\n\nstep-1\n00:00:00.500 --> 00:00:01.500\nan earlier take\n"
#: one somebody wrote by hand
HAND_VTT = "WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nwritten by hand, not by iris\n"
WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}
CAPTIONED = [{"kind": "act", "verb": "click", "locator": GO, "caption": "This take speaks"}, {"kind": "pause", "seconds": 0.6}]
SILENT = [{"kind": "act", "verb": "click", "locator": GO}, {"kind": "pause", "seconds": 0.6}]


def _take(cid, why, steps, seeded, tree, argv_extra=(), read_vtt=False):
    sp = {"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": steps}
    files = {"$TMP/sp.json": {"json": sp}, "$TMP/artifacts/film.vtt": seeded}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--out", "film.mp4"] + list(argv_extra)
    must = [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "name": "film", "colours": [WHITE]}]
    if read_vtt:
        # the file's own bytes: a hand-written file must be exactly what was seeded (a take that wrote cues would carry clock readings, which is why the replaced case reads the tree only)
        must.append({"path": "$TMP/artifacts/film.vtt", "kind": "text", "name": "vtt"})
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=240, fixture={"files": {"index.html": PAGE}}, state={"files": files}, expect=dict(_ranges()),
            files={"tree": ["$TMP/artifacts"], "must": must})


def build():
    _take("st-cli-record-vtt-stale-file-removed-by-a-take-with-none", "a take with no caption removes the caption file an earlier take left beside the film (iris's own, by its header): "
          "`vtt.removed_stale` is true and no `.vtt` stays", SILENT, IRIS_VTT, ("film.mp4", "film.mp4.json"))
    _take("st-cli-record-vtt-stale-file-removed-by-no-direction", "`--no-direction` draws no caption, so the take has no cue even though the screenplay asks for one: the earlier take's file is removed",
          CAPTIONED, IRIS_VTT, ("film.mp4", "film.mp4.json"), ["--no-direction"])
    _take("st-cli-record-vtt-stale-file-replaced-by-new-captions", "a captioned take replaces the caption file an earlier take left (iris's own): the new cue is there, `removed_stale` stays false",
          CAPTIONED, IRIS_VTT, ("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-vtt-hand-written-file-left-by-a-take-with-none", "a caption file somebody wrote by hand is not iris's by shape: a take with no caption leaves it and removes nothing",
          SILENT, HAND_VTT, ("film.mp4", "film.mp4.json", "film.vtt"), read_vtt=True)
    _take("st-cli-record-vtt-hand-written-file-never-replaced", "a captioned take that would write over a hand-written `.vtt` writes nothing: the file stays, `vtt.path` is null and the reason says a subtitle file iris did not write was left alone",
          CAPTIONED, HAND_VTT, ("film.mp4", "film.mp4.json", "film.vtt"), read_vtt=True)
