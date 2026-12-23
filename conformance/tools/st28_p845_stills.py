"""P8-45 stage 3: the `stills` cases (a `still` step key, a `chapter`, a pause's `ramp`, and the files and the `stills` block a take with a picture writes), RECORDED from the frozen Python.

A `still: true` (or `{scale: 1|2|3}`) STEP KEY asks for one PNG of the page under test, taken once after the step's effect and dwell at the moment its `rect_of` regions are read, written beside the film at
`<film>.stills/<NN>-<id>.png`. It is never evidence (`evidence: false`), it is the page only (no caption, zoom or cursor from the film), and a page that holds text in a rendered credential field gets no
picture. Every case here is a take with a film. WHAT IS RANGED: the one clock reading a still adds, `timeline.steps[*].still.t` (the stamp the compositor banked at the capture, the same class as
`target.t`, entry `range-take-timeline-clock`). EVERYTHING ELSE STAYS EXACT, including what the picture's own bytes make: `width`, `height`, `scale`, `dpr`, `bytes` and `sha256` of each still, and the
`stills` block's `bytes`. That is a claim about Chrome, not about iris: the same pinned browser draws the same static page at the same clip to the same PNG, in the frozen Python and in the Rust, and the
cases are how that is checked (Q-10: no allowed difference may touch a non-clock timeline value).
"""
import hashlib

import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "stills"

PAGE = ("<!doctype html><meta charset=utf-8><title>Stills</title><style>body{margin:0;font:20px sans-serif;background:#fff;color:#123}button{font-size:20px;margin:8px}p{margin:8px}"
        "#box{width:120px;height:40px;background:#36c;margin:8px}</style><h1>Dashboard</h1><p>Welcome back, <b>Ada</b>. Status: <span id=st>ready</span></p><div id=box></div>"
        "<button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button>")
HELD = ("<!doctype html><meta charset=utf-8><title>Sign in</title><style>body{margin:0;font:20px sans-serif}input{font-size:20px;margin:8px}</style><h1>Sign in</h1>"
        "<input type=password value=hunter2>")
HIDDEN = HELD.replace("<input type=password value=hunter2>", "<input type=password value=hunter2 style=display:none>")
WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}
GO = {"role": "button", "name": "Go"}


def _png(name):
    return {"path": "$TMP/artifacts/film.mp4.stills/%s" % name, "kind": "png", "min_size": 200, "name": name.split(".")[0]}


def _take(cid, why, steps, still_files=(), expect=None, argv_extra=(), fixture=PAGE, out="film.mp4", header=None, state=None, tree=("$TMP/artifacts",)):
    sp = {"format": 3, "header": {"record": header or {"width": 640, "height": 400}}, "steps": steps}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--out", out] + list(argv_extra)
    rules = dict(_ranges())
    rules["stdout.timeline.steps[*].still.t"] = {"rule": "range", "min": 0, "max": 840}
    rules["stdout.timeline.chapters[*].t"] = {"rule": "range", "min": 0, "max": 840}
    # a pause of 0.2 s holds 0.2 and 0.201 s on two runs (the base range is for the 0.5 s pauses of the earlier cases): the floor is the case's own, from the pause it asks for
    rules["stdout.steps[*].held_seconds"] = {"rule": "range", "min": 0, "max": 600}
    rules.update(expect or {})
    must = ([{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "name": "film", "colours": [WHITE]}] if out else []) + [_png(n) for n in still_files]
    files = {"$TMP/sp.json": {"json": sp}}
    files.update(state or {})
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=240, fixture={"files": {"index.html": fixture}},
            state={"files": files}, expect=rules, files={"tree": list(tree), "must": must})


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _earlier(still_rows):
    """The sidecar an EARLIER take left beside `film.mp4` and the files it listed: `still_rows` is [(relative path, content, listed sha or None for the true one)]."""
    rows = []
    files = {}
    for rel, content, listed in still_rows:
        rows.append({"still": {"path": rel, "sha256": listed or _sha(content)}})
        files["$TMP/artifacts/%s" % rel] = content
    import json
    files["$TMP/artifacts/film.mp4.json"] = json.dumps({"timeline": {"steps": rows}})
    return files


def build():
    _take("st-cli-record-still-chapter-and-ramp", "a take whose click asks for a `still` (the default scale, two times the window) and a `chapter` (flattened: its runs of spaces collapse, its ends are trimmed), a pause that asks for a "
          "`ramp` and a smaller `still`, and a pause that asks for a faster `ramp`: the two pictures are written beside the film and each row carries its path, size, scale, hash and `evidence: false`, "
          "the chapter is listed with the step's film time, a ramp is copied and nothing else, and no still moves a ledger row", [
              {"kind": "act", "verb": "click", "id": "open-it", "locator": GO, "still": True, "chapter": "  Open   the app  "},
              {"kind": "pause", "seconds": 0.3, "id": "wait", "ramp": True, "still": {"scale": 1}},
              {"kind": "pause", "seconds": 0.2, "ramp": {"speed": 3}}],
          still_files=("01-open-it.png", "02-wait.png"))
    _take("st-cli-record-still-at-each-scale", "a `still` at scale 1, 2 and 3 on three steps, one of which has no `id`: each picture is the scale the key asked times the window, a step with no id is named by its position, and the "
          "block counts three", [
              {"kind": "pause", "seconds": 0.2, "id": "one", "still": {"scale": 1}},
              {"kind": "pause", "seconds": 0.2, "still": {"scale": 2}},
              {"kind": "pause", "seconds": 0.2, "id": "three", "still": {"scale": 3}}],
          still_files=("01-one.png", "02-step-2.png", "03-three.png"))
    _take("st-cli-record-still-with-an-id-that-is-cut", "a `still` on a step whose id has characters a file name must not carry (`a.b:c`) and a long one: the file name is the position, then the id cut to `A-Za-z0-9_-` and 48 "
          "characters, so nothing steers the path out of the directory, while the row's own `id` stays what the author wrote", [
              {"kind": "pause", "seconds": 0.2, "id": "a.b:c", "still": True},
              {"kind": "pause", "seconds": 0.2, "id": "x" * 60, "still": {"scale": 1}}],
          still_files=("01-a_b_c.png", "02-%s.png" % ("x" * 48)))
    _take("st-cli-record-still-of-a-page-holding-a-password", "a `still` of a page whose rendered password field holds text: no picture, `still: null` and the reason, no directory, and the take's own sentence counts the one that was not "
          "written", [{"kind": "pause", "seconds": 0.2, "id": "login", "still": True}], fixture=HELD)
    _take("st-cli-record-still-of-an-unrendered-password-field", "a `still` of a page whose password field holds text but is `display:none`: the test is on what is rendered, so the picture is taken", [
        {"kind": "pause", "seconds": 0.2, "id": "login", "still": True}], still_files=("01-login.png",), fixture=HIDDEN)
    _take("st-cli-record-still-with-an-empty-out", "a `still` in a take run with `--out \"\"`: it films and keeps nothing (`unverified:no-file`), there is no directory to hang a picture on, so none is taken and the row says so", [
        {"kind": "pause", "seconds": 0.2, "id": "a", "still": True}], out="", tree=("$TMP/artifacts",))
    _take("st-cli-record-still-on-a-step-that-fails", "a `still` on a step whose locator resolves nothing: the step ran (it failed `fail:locator`), so the page is pictured as it stands and the take stops there", [
        {"kind": "act", "verb": "click", "id": "nowhere", "locator": {"role": "button", "name": "Nowhere"}, "still": True}],
          still_files=("01-nowhere.png",))
    _take("st-cli-record-still-with-no-direction", "`--no-direction` draws nothing, and a picture is not drawing: the stills are taken and written, the same as a directed take's", [
        {"kind": "act", "verb": "click", "id": "go", "locator": GO, "still": True}], still_files=("01-go.png",), argv_extra=["--no-direction"])
    _take("st-cli-record-still-up-to-the-bound-of-64", "sixty-four `still` keys, the most a take keeps (`timeline_schema.STILLS_MAX`): every picture is written, in position order, and the block counts 64 of 64 requested", [
        {"kind": "pause", "seconds": 0.05, "id": "s%d" % i, "still": {"scale": 1}} for i in range(64)], header={"width": 320, "height": 200},
          still_files=tuple("%02d-s%d.png" % (i + 1, i) for i in range(64)))
    _take("st-cli-record-still-removes-an-earlier-takes-by-sidecar", "an earlier take left a sidecar listing two pictures beside the film and the pictures are byte for byte what it says; this take asks for no still, so both are "
          "removed (`removed_stale`) and the emptied directory goes with them, and the take has no `stills` rows to count", [
              {"kind": "pause", "seconds": 0.2}],
          state=_earlier([("film.mp4.stills/01-a.png", "earlier-take-picture-one", None), ("film.mp4.stills/02-b.png", "earlier-take-picture-two", None)]))
    _take("st-cli-record-still-leaves-an-edited-picture", "an earlier take's sidecar lists a picture whose file has since been changed (its hash no longer matches), and a second that is untouched: only the untouched one is removed, and "
          "the edited file stays where it is, so the directory stays", [
              {"kind": "pause", "seconds": 0.2}],
          state=_earlier([("film.mp4.stills/01-a.png", "somebody-edited-this", "0" * 64), ("film.mp4.stills/02-b.png", "earlier-take-picture-two", None)]))
    _take("st-cli-record-still-writes-new-and-removes-earlier-others", "an earlier take left pictures at two names; this take writes one at a new name and the old two are removed: the block says what was written and what went", [
        {"kind": "pause", "seconds": 0.2, "id": "fresh", "still": {"scale": 1}}],
          still_files=("01-fresh.png",),
          state=_earlier([("film.mp4.stills/02-old.png", "earlier-take-picture-two", None), ("film.mp4.stills/03-older.png", "earlier-take-picture-three", None)]))
    _take("st-cli-record-still-never-replaces-a-file-that-is-not-a-picture", "a file that is not a PNG already stands at the very name this take writes a picture to: it is left alone (`overwrite_refusal`, "
          "judged on every write), the row is nulled with the refusal's sentence, and the earlier take's sidecar that listed the file as its own does not make it removable while this take is the one writing "
          "that name", [
              {"kind": "pause", "seconds": 0.2, "id": "a", "still": {"scale": 1}}],
          state=_earlier([("film.mp4.stills/01-a.png", "earlier-take-picture-one", None)]))
