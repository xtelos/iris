"""P8-32 slice C: the cases `verify` and `--stay` owe, RECORDED from the frozen Python like every other.

Two kinds, both on a real browser (`needs: browser`, `$REAL_CHROME`):

  * `--stay` and the `unverified:moved` arm, on the named `redirect` server of P8-08 (`conformance/servers/redirect_fixture.py`): `shoot --stay` for the four `tests.test_moved` tests the P8-12
    verb ledger left pending (a server redirect to a sign-in path, a client-side move, a withdrawn status beside a move, and the four moves a healthy site makes that are not moves), and
    `verify --stay` against a profile that does not declare `stay` (the flag alone), with the control that the same run without it keeps its `pass` and says the move.
  * a PROFILE'S FIELDS read by `verify` (a seeded local profile file whose port is the case's own fixture server): `scrolls_horizontally` (`wide_by_design`), `optional_requests`, `settle`,
    `ready` and `ready_by_route`, `canvas_routes`, `contrast` and `a11y`, each with the control that the same page under a profile that does not declare it reads the other way.

The pages are language-neutral HTML in the case's `fixture`. The names are `st-c32-*`; their owner is P8-32 and their tag is `verify`.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB
import neutral

OWN = "<style>body{margin:0;font:20px sans-serif}</style><h1>Welcome home</h1><p>This page has its own content, written in the document itself.</p>"
MOUNT = "<div id=m></div><script>setTimeout(function(){document.getElementById('m').textContent='Mounted late by a script.'}, 300)</script>"
WIDE = "<style>body{margin:0}</style><div style='width:900px;height:20px;background:#eee'>wide</div><p>hi</p>"
LOW = "<style>body{margin:0;background:#fff}</style><p style='margin:20px;color:#aaa;font:20px sans-serif'>Low contrast text here</p>"
PLAIN = "<!doctype html><meta charset=utf-8><title>Same</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
LATE = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><div id=r></div>"
        "<script>setTimeout(function(){document.getElementById('r').innerHTML='<p>Real content that renders every time.</p>'},1200)</script>")
#: The same page with its content written in the document, no timer: the control that only needs the move and the verdict, so a slow run cannot count a paragraph the fast run did not.
STATIC = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><div id=r><p>Real content that renders every time.</p></div>")
UNLABELED = "<!doctype html><meta charset=utf-8><title>f</title><h1>Form</h1><p>Enter your name below.</p><input type=text><button></button>"
#: A page that is fine on its first mount and dies on the second (the bounce is the only check that sees it): the script runs once per tab session.
KILLED = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{font:16px sans-serif;margin:8px}</style><h1 id=x>hello iris</h1>"
          "<p>Some real text, so the first mount clears the blank floor.</p>"
          "<script>if(sessionStorage.getItem('been')){document.body.innerHTML='';throw new Error('died on remount')}sessionStorage.setItem('been','1')</script>")

RD = {"server": "redirect"}
RANGES = {
    "stdout**.backend_node_id": {"rule": "bind", "name": "node"},
    "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30},
    "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
    "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000},
    "stdout.elapsed": {"rule": "range", "min": 0},
    "stdout.png_bytes": {"rule": "range", "min": 57},
    "stdout.ready.polls": {"rule": "range", "min": 1, "max": 51},
    "stdout.ready.waited_s": {"rule": "range", "min": 0, "max": 31},
    "stdout**.preflight.port": {"rule": "bind", "name": "port"},
}


def profile(name, **over):
    d = {"format": 1, "name": name, "port": "@@PORT@@", "routes": ["/p.html"]}
    d.update(over)
    path = "$CFG/iris/profiles/%s.json" % name
    return {"files": {path: json.dumps(d).replace('"@@PORT@@"', "$FIXTURE_PORT")}, "modes": {path: "600"}}


def stay(slug, route, note, **kw):
    gsc.cli("st-c32-shoot-stay-" + slug, "P8-32", ["shoot", "$FIXTURE_URL" + route, "--stay", "--json"], note, "verify", env=ENV_B, needs=["browser"], fixture=RD,
            expect=dict(RANGES), timeout_s=240, **kw)


def build():
    build_sandbox()
    stay("server-redirect-to-sign-in", "/app",
         "`shoot --stay` of `/app`, which the server answers 302 to `/login.html`: the same run without the flag keeps its `pass` and says it moved, and under `--stay` it reads `unverified:moved`, "
         "keeps the `moved` field, and says the new path once (the arm's own sentence, not the note on top of it)")
    stay("client-side-move", "/js-move",
         "`shoot --stay` of a page whose script `location.replace`s to `/login.html` during load: a client-side move is read exactly as a server redirect is, `unverified:moved`")
    stay("withdrawn-status-and-move", "/wall-moved",
         "`shoot --stay` of a route the server answers 403 to the header-less probe and 302 to `/login.html` to Chrome: `unverified:moved`, `status_withdrawn` 403, and the reason says the move once, "
         "the withdrawal once, and does NOT say iris judged the page it ended on (the move arm fired)")
    for slug, route in (("slash-added", "/dir"), ("slash-removed", "/dir-slash/"), ("index-html", "/idx"), ("client-slash", "/js-slash")):
        stay("not-a-move-" + slug, route,
             "`shoot --stay` of `%s`, which ends on another URL STRING that is the same page (%s): `moved` is null and the verdict is `pass`: a `moved` that skips the normalisation turns every healthy "
             "redirect red" % (route, slug.replace("-", " ")))
    gsc.cli("st-c32-shoot-no-stay-move-is-said-and-judged", "P8-32", ["shoot", "$FIXTURE_URL/app", "--json"],
            "the control of `--stay`: the same `/app` without the flag keeps `pass`, carries `moved`, and says on the sentence that the document ended on `/login.html` and iris judged the page it ended on (once)",
            "verify", env=ENV_B, needs=["browser"], fixture=RD, expect=dict(RANGES), timeout_s=240)
    # a profile that does NOT declare `stay`, asked with the flag, and the control without it: the flag is one of the two ways to ask
    moved = {"files": {"new.html": LATE}, "routes": {"/old": {"status": 302, "headers": [["Location", "/new.html"]], "body": ""}}}
    gsc.cli("st-c32-verify-stay-flag-without-the-field", "P8-32", ["verify", "stfix", "/old", "--stay", "--json"],
            "`verify --stay` of a profile with no `stay` field whose route answers 302 to another path of the app: the flag alone makes the move `unverified:moved`",
            "verify", env=ENV_B, needs=["browser"], fixture=moved, state=profile("stfix", routes=["/old"]), expect=dict(RANGES), timeout_s=300)
    moved_static = {"files": {"new.html": STATIC}, "routes": moved["routes"]}
    gsc.cli("st-c32-verify-no-stay-move-keeps-pass", "P8-32", ["verify", "stfix", "/old", "--json"],
            "the control: the same run without `--stay` and without the field judges the page it ended on, `pass`, and says the document moved (the page it ends on holds its content from the "
            "start, with no timer: the point is the move and the verdict, and a late paragraph would be counted by a slow run and not by a fast one)",
            "verify", env=ENV_B, needs=["browser"], fixture=moved_static, state=profile("stfix", routes=["/old"]), expect=dict(RANGES), timeout_s=300)
    # profile fields
    framed = OWN + MOUNT + "<iframe src='/wide.html' style='position:absolute;left:0px;top:200px;width:300px;height:100px;border:0;'></iframe>"
    fx = {"files": {"p.html": framed, "wide.html": WIDE}}
    gsc.cli("st-c32-verify-wide-by-design-frame-passes", "P8-32", ["verify", "wide", "/p.html", "--json"],
            "`verify` of a profile with `scrolls_horizontally: true` and a settle budget, over a page whose 300 by 100 frame pans sideways: `pass`, because the app declares it is wide by design "
            "(ported from `test_frames_real`)", "verify", env=ENV_B, needs=["browser"], fixture=fx, state=profile("wide", settle=3, scrolls_horizontally=True), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-undeclared-wide-frame-fails-overflow", "P8-32", ["verify", "wide", "/p.html", "--json"],
            "the control: the same page under a profile that does not declare `scrolls_horizontally` is `fail:overflow`, naming the frame that pans sideways",
            "verify", env=ENV_B, needs=["browser"], fixture=fx, state=profile("wide", settle=3), expect=dict(RANGES), timeout_s=300)
    asset = "/custom/theme_variant.css"
    page = ("<style>body{background:#fff;color:#000}</style><link rel=stylesheet href='%s'><h1>Real page</h1><p>Enough visible text that the capture clears the blank floor and the DOM arm sees content.</p>" % asset)
    fx = {"files": {"p.html": page}, "routes": {asset: {"status": 404, "content_type": "text/css", "body": ""}}}
    gsc.cli("st-c32-verify-optional-undeclared-fails-network", "P8-32", ["verify", "optreq", "/p.html", "--json"],
            "`verify` of a page that links one asset the server 404s, under a profile that declares no `optional_requests`: `fail:network`", "verify", env=ENV_B, needs=["browser"], fixture=fx,
            state=profile("optreq"), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-optional-declared-passes-and-says", "P8-32", ["verify", "optreq", "/p.html", "--json"],
            "the same page under a profile that declares that exact path in `optional_requests`: `pass`, the reason says the 404 was waived, and `network.excused` lists the one request",
            "verify", env=ENV_B, needs=["browser"], fixture=fx, state=profile("optreq", optional_requests=[asset]), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-optional-500-still-fails", "P8-32", ["verify", "optreq", "/p.html", "--json"],
            "a declared optional path that answers 500 (not the 404 the declaration excuses) still fails: `fail:network`; 'may be absent' is not 'may be broken'",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": page}, "routes": {asset: {"status": 500, "content_type": "text/css", "body": ""}}},
            state=profile("optreq", optional_requests=[asset]), expect=dict(RANGES), timeout_s=300)
    # settle: the profile's budget is the run's, unless the call says otherwise (`--settle 0` is a real request: "do not watch")
    late = {"files": {"p.html": LATE}}
    gsc.cli("st-c32-verify-profile-settle-is-the-budget", "P8-32", ["verify", "slow", "/p.html", "--json"],
            "`verify` of a page that mounts 1.2 s in, under a profile with `settle: 4`: the run watches until the page holds still (`settled: true`, `watched` over a second)",
            "verify", env=ENV_B, needs=["browser"], fixture=late, state=profile("slow", settle=4), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-settle-zero-overrides", "P8-32", ["verify", "slow", "/p.html", "--settle", "0", "--json"],
            "`--settle 0` over a profile with `settle: 4` is a real request (`is None`, never truthiness): the budget is zero and the profile's is not used",
            "verify", env=ENV_B, needs=["browser"], fixture=late, state=profile("slow", settle=4), expect=dict(RANGES), timeout_s=300)
    # readiness: the profile's condition for the route, and a route's own entry over the profile-wide one
    gsc.cli("st-c32-verify-profile-ready-text-met", "P8-32", ["verify", "rdy", "/p.html", "--json"],
            "`verify` under a profile with `ready: {text}` naming text the page paints at 1.2 s: the wait is met and the capture is the mounted page (`ready.met: true`)",
            "verify", env=ENV_B, needs=["browser"], fixture=late, state=profile("rdy", ready={"text": "Real content that renders every time."}, ready_timeout=8), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-profile-ready-never-met", "P8-32", ["verify", "rdy", "/p.html", "--json"],
            "a `ready` condition that is never met inside `ready_timeout`: `unverified:not-ready`, never a pass over the front door",
            "verify", env=ENV_B, needs=["browser"], fixture=late, state=profile("rdy", ready={"text": "this text is never painted"}, ready_timeout=1), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-route-ready-wins", "P8-32", ["verify", "rdy", "/p.html", "--json"],
            "`ready_by_route` for this route is met while the profile-wide `ready` would never be: the route's own entry is the one asked",
            "verify", env=ENV_B, needs=["browser"], fixture=late,
            state=profile("rdy", ready={"text": "this text is never painted"}, ready_by_route={"/p.html": {"text": "Real content that renders every time."}}, ready_timeout=8), expect=dict(RANGES), timeout_s=300)
    # the opt-in arms a profile declares: the same page, with and without
    gsc.cli("st-c32-verify-contrast-declared-fails", "P8-32", ["verify", "ink", "/p.html", "--json"],
            "`verify` under a profile with `contrast: true` over `#aaa` text on white (2.32:1 against 4.5:1): `fail:contrast`, the arm on because the app declared it",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": LOW}}, state=profile("ink", contrast=True), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-contrast-undeclared-is-read", "P8-32", ["verify", "ink", "/p.html", "--json"],
            "the control: the contrast arm is opt-in, so the same low-contrast page under a profile that does not declare it is read (the `contrast` key) and is not a `fail:contrast`",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": LOW}}, state=profile("ink"), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-a11y-declared-fails", "P8-32", ["verify", "lab", "/p.html", "--json"],
            "`verify` under a profile with `a11y: true` over a text input and a button with no accessible name: `fail:unlabeled`",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": UNLABELED}}, state=profile("lab", a11y=True), expect=dict(RANGES), timeout_s=300)
    # a canvas route is bounced, and a profile with no canvas route is not
    gsc.cli("st-c32-verify-canvas-route-bounced-remount-fails", "P8-32", ["verify", "scene", "/p.html", "--json"],
            "`verify` of a route the profile lists in `canvas_routes`, over a page that dies on its second mount: the route is bounced (`bounce_tested: true`) and the remount is `fail:remount`",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": KILLED}}, state=profile("scene", canvas_routes=["/p.html"]), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-verify-non-canvas-route-not-bounced", "P8-32", ["verify", "scene", "/p.html", "--json"],
            "the control: the same page under a profile that lists no canvas route is loaded once (`bounce_tested: false`), so the remount is never seen",
            "verify", env=ENV_B, needs=["browser"], fixture={"files": {"p.html": KILLED}}, state=profile("scene"), expect=dict(RANGES), timeout_s=300)


DEV = neutral.DEV
WRONG_SPKI = "A" * 43 + "="


def sandboxes(spki="$FIXTURE_SPKI", ca="$FIXTURE_CA", port="@@PORT@@", name="p5"):
    """`$CFG/iris/sandboxes.json` declaring one sandbox copy of the remote profile file `remote-demo` (seeded beside it): the remote host's name is MAPPED to the loopback address, the certificate is the one file the preflight
    trusts and the one key Chrome is told to accept."""
    d = {name: {"base": "remote-demo", "port": port, "connect": "127.0.0.1", "ca_file": ca, "spki": spki}}
    path = "$CFG/iris/sandboxes.json"
    return neutral.with_remote({"files": {path: json.dumps(d).replace('"@@PORT@@"', "$FIXTURE_PORT")}, "modes": {path: "600"}})


def build_sandbox():
    # THE PINNED-CERTIFICATE PATH END TO END (P8-32 slice C, item 4): an https page behind a certificate no store trusts reaches `pass` only through the pin, in both implementations. The page
    # is served on 127.0.0.1 over TLS with a self-signed certificate that names the remote host; the sandbox MAPS the remote host there and trusts that one key. `verify remote-demo@p5` cannot show this:
    # every sandbox copy is a copy of the remote profile file, which signs in, and the sign-in is P8-39's.
    fx = {"files": {"p.html": PLAIN}, "tls": "devhost"}
    url = "https://%s:$FIXTURE_PORT/p.html" % DEV
    gsc.cli("st-c32-shoot-pinned-certificate-reaches-pass", "P8-32", ["shoot", url, "--json"],
            "`shoot` of an https page on the remote host's name and a sandbox's port, behind a self-signed certificate that NO store trusts: the preflight dials the declared loopback address and trusts the "
            "declared file, Chrome is told to MAP the host there and to accept the ONE pinned key, and the page is `pass` (the real remote host is never contacted)",
            "preflight", env=ENV_B, needs=["browser"], fixture=fx, state=sandboxes(), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-shoot-wrong-pin-is-never-a-pass", "P8-32", ["shoot", url, "--json"],
            "the control: the same page and the same certificate file, but the sandbox pins ANOTHER key (an all-zero SPKI hash): the preflight, which trusts the file, still answers, and Chrome, which "
            "is told to accept only the pinned key, refuses the certificate: the document is not the page, and the verdict is not a pass",
            "preflight", env=ENV_B, needs=["browser"], fixture=fx, state=sandboxes(spki=WRONG_SPKI), expect=dict(RANGES), timeout_s=300)
    gsc.cli("st-c32-shoot-dev-host-no-sandbox-claims-it-is-refused", "P8-32", ["shoot", "https://%s:39777/" % DEV, "--json"],
            "`shoot` of a URL on the remote host's name whose port no sandbox entry claims (and no `sandboxes.json` exists): `refused:sandbox` with the Python's `verdict` and `state` (the `reason` names the remote host in this binary's words), "
            "decided before a browser or a socket exists: the real remote host is never dialled", "preflight", env=ENV_NB, state=neutral.with_remote(), timeout_s=60)
    other = {"p5": {"base": "remote-demo", "port": 39779, "connect": "127.0.0.1", "ca_file": "$TMP/ca.pem", "spki": WRONG_SPKI}}
    gsc.cli("st-c32-shoot-dev-host-port-of-another-sandbox-is-refused", "P8-32", ["shoot", "https://%s:39778/" % DEV, "--json"],
            "`shoot` of a remote-host URL on a port that is NOT the declared sandbox's (`p5` is on 39779): no entry claims it, so `refused:sandbox` names the declared sandboxes and nothing is dialled",
            "preflight", env=ENV_NB, timeout_s=60,
            state=neutral.with_remote({"files": {"$TMP/ca.pem": "not a certificate", "$CFG/iris/sandboxes.json": json.dumps(other)}, "modes": {"$CFG/iris/sandboxes.json": "600"}}))
