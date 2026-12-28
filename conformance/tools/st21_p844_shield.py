"""P8-44 stage 5: the sign-in shield of a take (SPEC invariant I-5), RECORDED from the frozen Python. The `shield-film` cases of the row's Done-when, and the two rehearsals with a login the P8-30 ledger owed.

A profile that signs in (the remote profile file `remote-demo`, and every `remote-demo@<sandbox>` copy of it) is signed in INSIDE the take, behind the shield: the relay stops forwarding frames for the whole replay of the login flow, because the
flow types a REAL PASSWORD and a `type="password"` field renders as dots only until an app offers a way to show it. The guarantee is that those pixels were never relayed, not that something was drawn
over them. Every case here runs `iris record SCREENPLAY --repo remote-demo@p5 --route /p.html --no-allow-all-hosts` against a sandbox copy pinned to the loopback TLS fixture (`tls: devhost`, the technique of
P8-32 and of P8-40's `sec-signin-*`): the shared remote host's NAME is mapped to the fixture, the real host is never contacted, and the credentials file, the flow and the sandboxes file live in the case's
private config directory. `--no-allow-all-hosts` is NOT optional for a sandbox: a take defaults to `--allow-all-hosts`, and D-14 refuses a pin that would vouch for every host the page reaches (the
frozen Python has no such rule, so the default shape is not a case).

THE FRAME PROPERTY. The login page REVEALS the password the moment it is typed (it flips the field to text and paints it CYAN), and keeps showing it, the signed-in state included, until the take
navigates away. The film is then decoded by an ffmpeg that is NOT iris's (`conformance/harness/filmprobe.py`, detected and never required: a case that needs it says so and fails `no-ffmpeg` without
it, it is never skipped into a pass) and the cyan is counted per frame:

  * `absent`: no decoded frame holds a cyan pixel, with and without `--no-direction` (the shield is NOT part of `direction`: a privacy guarantee a cosmetic flag can switch off is not one);
  * the shield CARD (`#101317`, the compositor's own fill) is in at least a few frames, so a take that filmed nothing cannot read as "no cyan";
  * the CONTROL: the same take with a screenplay that types into a field that is NOT a credential and shows it, in the same cyan: the colour IS present, so a blind decoder cannot pass.

The target page (`/p.html`) holds its first paint for 700 ms (a parser-blocking script), so a relay that forwarded the login page's frames while shielded would leave the LAST of them, the cyan reveal,
in the compositor as the held stale frame once the shield came down, for the whole of that 700 ms: that is the leak a mutant of the relay produces, and these cases are what shows it.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, secret
from sec_cred import _SANDBOXES, _SIGNIN_FLOW
import neutral

OWNER = "P8-44"
TAG = "shield-film"

#: the sign-in page (the remote profile file's login route, `/signin/`): it keeps showing what was typed in the password field, painted in the planted colour, from the moment it is typed until the take
#: leaves the page. The page does NOT hide the field once signed in: the last frame of the login page is the one a leaky relay would leave behind.
LOGIN = ("<!doctype html><meta charset=utf-8><title>Sign in</title><style>body{margin:0;background:#fff;font:4vw sans-serif}"
         "input{display:block;box-sizing:border-box;width:96vw;height:16vw;margin:1vw 2vw;font-size:11vw;background:#000;color:#000;border:0;outline:none;caret-color:transparent}"
         "input.shown{color:#00ffff}button{font-size:5vw;margin:1vw 2vw}</style>"
         "<input type=text aria-label=Username id=u><input type=password aria-label=Password id=p>"
         "<button id=go onclick=\"go()\">Sign in</button><div id=out></div>"
         "<script>var EXPECT=@EXPECT@;var p=document.getElementById('p');"
         "p.addEventListener('input',function(){p.type='text';p.className='shown'});"
         "function go(){var out=document.getElementById('out');"
         "if(p.value===EXPECT){out.innerHTML='<button>Sign out</button>'}else{out.textContent='denied'}}</script>")

#: the page the take films once signed in. Its first paint is held 700 ms. `Bump` counts in MAGENTA (a marker a take that filmed the page shows), and the `Nickname` field, which is NOT a credential,
#: is painted CYAN when it is typed into (the control).
TARGET = ("<!doctype html><meta charset=utf-8><title>Dashboard</title><script>var t=Date.now();while(Date.now()-t<700){}</script>"
          "<style>body{margin:0;background:#fff;font:4vw sans-serif}label{display:block;margin:1vw 2vw}"
          "#f{display:block;box-sizing:border-box;width:96vw;height:16vw;margin:1vw 2vw;font-size:11vw;background:#000;color:#000;border:0;outline:none;caret-color:transparent}"
          "#f.shown{color:#00ffff}button{font-size:5vw;margin:1vw 2vw}#c{font-size:9vw;color:#ff00ff}</style>"
          "<h1>Dashboard</h1><label for=f>Nickname</label><input id=f type=text>"
          "<div><button id=bump>Bump</button> <span id=c>0</span></div>"
          "<script>var n=0;document.getElementById('bump').onclick=function(){document.getElementById('c').textContent=String(++n)};"
          "document.getElementById('f').addEventListener('input',function(){this.className='shown'});</script>")

CYAN = {"name": "cyan", "colour": "#00ffff", "tolerance": 30}
MAGENTA = {"name": "magenta", "colour": "#ff00ff", "tolerance": 30, "expect": "present", "min_frames": 3}
#: the compositor's shield fill, over the whole frame: a take that was shielded for a while shows it in several decoded frames
CARD = {"name": "shield_card", "colour": "#101317", "tolerance": 4, "expect": "present", "min_pixels": 50000, "min_frames": 4}

BUMP = [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Bump"}}, {"kind": "pause", "seconds": 1.5}]
NICK = [{"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Nickname"}, "value": "hello"}, {"kind": "pause", "seconds": 1.5}]

#: the measured fields of a real take's answer (the ranges of the existing take cases, `st5_rec.ranges`) and the film's own hash, kept bit rate and byte count
#: `timeline_film.SPAN_TOLERANCE_S`: the most the container's seconds may differ from the recorder's span before the timeline says `ok: false`
SPAN_TOLERANCE_S = 0.25
MEASURED = ("bytes", "movie_duration_s", "size_bytes")


def _ranges():
    from st5_rec import BIND, RECORDER_ASK_BPS, ranges
    r = dict(BIND, **ranges(*MEASURED))
    r["stdout.timeline.film.sha256"] = {"rule": "any-string"}
    r["stdout.quality.achieved_bits_per_second"] = {"rule": "range", "min": 0, "max": RECORDER_ASK_BPS}
    r["files.film.frames"] = {"rule": "range", "min": 1}
    # the container's reading of Chrome's own film (entry `range-take-measures`): the seconds of its samples, their rate and their count move with every encode
    r["stdout.container.duration_from_samples_s"] = {"rule": "range", "min": 0, "max": 840}
    r["stdout.container.fps_from_samples"] = {"rule": "range", "min": 0, "max": 240}
    r["stdout.container.samples"] = {"rule": "range", "min": 1, "max": 100000}
    # MediaRecorder's fragments (`recorder.CHUNK_MS`, 500 ms, honoured only approximately: 8 and 9 measured for one film): at most two a second of a film bounded at 30 s, plus one
    r["stdout.container.fragments"] = {"rule": "range", "min": 1, "max": 61}
    # the clock readings of a recorded take (entry `range-take-timeline-clock`): each from the take's own bound, never from a recording. `diff_s` is held to the documented span tolerance, and `ok` beside it stays Exact
    for path in ("stdout.timeline.steps[*].t_acted", "stdout.timeline.steps[*].t_action", "stdout.timeline.steps[*].target.t", "stdout.timeline.clock.span_check.container_s",
                 "stdout.timeline.cursor.clicks[*].t", "stdout.timeline.cursor.clicks[*].window[*]", "stdout.timeline.cursor.samples[*][0]"):
        r[path] = {"rule": "range", "min": 0, "max": 840}
    r["stdout.timeline.clock.span_check.diff_s"] = {"rule": "range", "min": -SPAN_TOLERANCE_S, "max": SPAN_TOLERANCE_S}
    return r


def _light():
    """What every answer that is not a film needs: the preflight's port is the fixture's, and a dialog's `at` is the clock's."""
    from st5_rec import BIND
    return dict(BIND, **{"stdout.dialogs[*].at": {"rule": "range", "min": 1000000000}, "stdout.steps[*].dialogs[*].at": {"rule": "range", "min": 1000000000}})


def _screenplay(steps):
    return {"files": {"$TMP/sp.json": {"json": {"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": steps}}}}


def _state(cid, right=True, credential_key="remote-demo-dev", steps=BUMP):
    """The case's private config: the sandbox, the credential, the sign-in flow and the screenplay. `right` is whether the credential is the one the login page accepts."""
    pw = secret(cid)
    page_pw = pw if right else secret(cid + "-other")
    login = LOGIN.replace("@EXPECT@", json.dumps(page_pw))
    files = {"$CFG/iris/sandboxes.json": _SANDBOXES, "$CFG/iris/credentials.json": json.dumps({credential_key: {"user": "ann", "password": pw}}),
             "$CFG/iris/flows/remote-demo-login.json": _SIGNIN_FLOW}
    files.update(_screenplay(steps)["files"])
    state = neutral.with_remote({"files": files, "modes": {"$CFG/iris/sandboxes.json": "600", "$CFG/iris/credentials.json": "600"}})
    return pw, login, state


def _case(cid, note, argv_extra, steps=BUMP, right=True, credential_key="remote-demo-dev", film=None, expect_extra=None, tree_file=True):
    pw, login, state = _state(cid, right, credential_key, steps)
    argv = ["record", "$TMP/sp.json", "--repo", "remote-demo@p5", "--route", "/p.html", "--no-allow-all-hosts", "--json"] + argv_extra
    files = {"scan": [{"path": "$TMP", "min_files": 3, "exclude": ["$CFG/iris/credentials.json"]}], "tree": ["$TMP"], "tree_ignore": ["home/.cache"]}
    if film is not None:
        files["must"] = [film]
    expect = _ranges() if film is not None and film.get("kind") == "film" else _light()
    expect.update(expect_extra or {})
    return gsc.cli(cid, OWNER, argv, note, TAG, env=ENV_B, needs=["browser"] + (["ffmpeg"] if film is not None and film.get("colours") else []),
                   fixture={"files": {"p.html": TARGET}, "tls": "devhost", "routes": {"/signin/": {"body": login, "content_type": "text/html; charset=utf-8"}}},
                   state=state, forbid=[pw], files=files, expect=expect, timeout_s=300)


def _film(colours):
    return {"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 40, "colours": colours, "name": "film"}


def build():
    for slug, extra, what in (
            ("directed", [], "with direction on"),
            ("undirected", ["--no-direction"], "with `--no-direction`: the shield is NOT part of `direction`, so the flag that turns captions and cards off leaves it up")):
        cid = "st-cli-record-shield-password-reveal-never-filmed-" + slug
        _case(cid, "`record --repo remote-demo@p5` of a sandbox copy that signs in: the sign-in flow types the profile's credential into a login page that REVEALS it in cyan, and keeps showing it, "
              "%s. The film is decoded by an ffmpeg that is not iris's and no frame holds a cyan pixel; the shield card is in the film (the take filmed, behind the shield), and so is the target page's "
              "magenta counter after the sign-in. The answer is `recorded` with `login.state` `signed-in`, and neither it nor the sidecar nor any file holds the credential in any escaped form" % what,
              ["--out", "film.mp4"] + extra, film=_film([dict(CYAN, expect="absent"), CARD, MAGENTA]))
    for slug, extra, what in (("directed", [], "with direction on"), ("undirected", ["--no-direction"], "with `--no-direction`")):
        cid = "st-cli-record-shield-control-plain-field-is-filmed-" + slug
        _case(cid, "THE CONTROL: the same take, %s, with a screenplay that types into a field that is NOT a credential and shows it in the same cyan: the colour IS in the decoded frames, so the zero "
              "count of the cases above is the shield and not a decoder that cannot see cyan. The sign-in's own reveal is still shielded (the credential is in no file)" % what,
              ["--out", "film.mp4"] + extra, steps=NICK, film=_film([dict(CYAN, expect="present", min_frames=3), CARD]))
    _case("st-cli-record-shield-failed-login-is-refused-and-not-dispatched",
          "the credential is not the one the login page accepts: `signin.perform` answers `failed`, the take is `refused:login` with an empty ledger (the screenplay was NOT dispatched: the `Bump` "
          "click never ran), no film is written, and the credential is in no answer or file. The shield is lowered in a `finally`, so the failed sign-in cannot leave the relay blind",
          ["--out", "film.mp4"], right=False)
    # the two rehearsals with a login the P8-30 ledger owed (`tests.test_rehearse.TestALoginIsDisclosed`)
    _case("st-cli-record-rehearse-signs-in-first-and-says-so",
          "a REHEARSAL of a profile that signs in: it signs in (the shield is a no-op with no relay) and typed a credential, so its answer says so (`login.state` `signed-in`, the reason says iris signed in first) "
          "rather than `login: null`, which would read as 'no sign-in happened'; the credential is in no answer or file",
          ["--rehearse"], expect_extra={"stdout.steps[*].held_seconds": {"rule": "range", "min": 1.5, "max": 600}})
    _case("st-cli-record-rehearse-no-credential-refuses-the-login",
          "a REHEARSAL whose credentials file holds no entry for the profile's key: the sign-in is refused before anything is typed, the take is `refused:login` with an empty ledger and the "
          "screenplay is not dispatched",
          ["--rehearse"], credential_key="another-key")

