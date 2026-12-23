"""P8-12 batch 3, group F: states of `sweep`, `learn`, `prove` and `shoot --recurrence` on a real browser, over a seeded LOCAL profile whose port is the case's own fixture
server (`$FIXTURE_PORT` in the seeded file, the way `bt_misc6.py` does it). The pages are language-neutral HTML in the case's `fixture.files`.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB

LATE = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><div id=r></div>"
        "<script>setTimeout(function(){document.getElementById('r').innerHTML='<p>Real content that renders every time.</p>'},300)</script>")
PAGE = "<!doctype html><meta charset=utf-8><title>Same</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
BUTTON = "<!doctype html><meta charset=utf-8><title>Same</title><h1>Dashboard</h1><button>Go</button><p>Real content that renders every time.</p>"
BIND = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}}


def profile(name, **over):
    d = {"format": 1, "name": name, "port": "@@PORT@@", "routes": ["/a.html"]}
    d.update(over)
    path = "$CFG/iris/profiles/%s.json" % name
    return {"files": {path: json.dumps(d).replace('"@@PORT@@"', "$FIXTURE_PORT")}, "modes": {path: "600"}}


def build():
    gsc.cli("st-cli-sweep-two-routes-one-page", "P8-42", ["sweep", "stfix", "--json"],
            "`sweep` of a profile whose two routes serve the same page: the second route reads the same pixels as the first, so it is `unverified:indistinct`, never a second pass of one picture",
            "sweep", env=ENV_B, needs=["browser"], fixture={"files": {"a.html": PAGE, "b.html": PAGE}}, state=profile("stfix", routes=["/a.html", "/b.html"]),
            expect=dict(BIND), timeout_s=300)
    hdr = {"iris_version": None, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target", "swiftshader": None, "device": None}
    click = {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}}
    flows = {"$CFG/iris/flows/noop": {"json": {"format": 3, "header": hdr, "steps": [{"kind": "pause", "seconds": 0.1}]}},
             "$CFG/iris/flows/goes": {"json": {"format": 3, "header": hdr, "steps": [click]}}}
    sweep = dict(env=ENV_B, needs=["browser"], expect=dict(BIND), timeout_s=300)
    for slug, flow, page, note in (
            ("a-state-whose-flow-cannot-change-the-page", "noop", PAGE, "`sweep` of a profile with one state whose flow only pauses: the flow cannot open a state, so the state row is `unverified:after` (a capture of the front door is never reported as a capture of a state)"),
            ("a-state-that-changes-nothing", "goes", BUTTON, "`sweep` of a profile with one state whose flow clicks a button that does nothing: the state renders exactly what its own route renders, so the row is `unverified:unchanged-state`, never a second pass")):
        state = profile("stfix", routes=["/a.html"], states=[{"name": "same", "route": "/a.html", "flow": flow}])
        state["files"].update(flows)
        gsc.cli("st-cli-sweep-" + slug, "P8-42", ["sweep", "stfix", "--json"], note, "sweep-state", fixture={"files": {"a.html": page}}, state=state, **sweep)
    gsc.cli("st-cli-shoot-recurrence-static-page", "P8-31", ["shoot", "$FIXTURE_URL/a.html", "--settle", "3", "--recurrence", "--json", "--out", "$TMP/artifacts/shot.png"],
            "`shoot --recurrence` of a page that settles and then never repaints: the film holds too few frames to look for a period in, `unverified:recurrence`, never a claim either way",
            "recurrence", env=ENV_B, needs=["browser"], fixture={"files": {"a.html": LATE}},
            expect=dict(BIND, **{"stdout**.watched": {"rule": "range", "min": 0, "max": 30}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30},
                                 "stdout.png_bytes": {"rule": "range", "min": 1000}, "stdout.elapsed": {"rule": "range", "min": 0}}), timeout_s=300)
    gsc.cli("st-cli-verify-a-stay-route-that-moves", "P8-32", ["verify", "stfix", "/old", "--json"],
            "`verify` of a profile with `stay: true` whose route answers 302 to another path of the same app: the document is not the page asked for, `unverified:moved`, never a pass over the other page",
            "verify", env=ENV_B, needs=["browser"],
            fixture={"files": {"new.html": LATE}, "routes": {"/old": {"status": 302, "headers": [["Location", "/new.html"]], "body": ""}}},
            state=profile("stfix", routes=["/old"], stay=True), expect=dict(BIND), timeout_s=300)
    gsc.cli("st-cli-verify-a-stay-route-that-leaves-the-origin", "P8-32", ["verify", "stfix", "/old", "--json"],
            "`verify` of a `stay` profile whose route answers 302 to the same server under another host name (`127.0.0.1` where the profile asked for `localhost`: another origin): the document is on a different site, "
            "so the arm is `unverified:elsewhere` and not the `moved` of a path change on the same origin",
            "verify", env=ENV_B, needs=["browser"],
            fixture={"files": {"new.html": LATE}, "routes": {"/old": {"status": 302, "headers": [["Location", "http://127.0.0.1:$FIXTURE_PORT/new.html"]], "body": ""}}},
            state=profile("stfix", routes=["/old"], stay=True), expect=dict(BIND), timeout_s=300)
    ATTACH = {"status": 200, "content_type": "application/octet-stream", "headers": [["Content-Disposition", "attachment; filename=report.bin"]], "body": "not a page"}
    gsc.cli("st-cli-shoot-an-attachment", "P8-30", ["shoot", "$FIXTURE_URL/file", "--json"],
            "`shoot` of a url the server answers as a download (200 with `Content-Disposition: attachment`): there is no document to look at, `unverified:no-document`", "arm-pairs",
            env=ENV_B, needs=["browser"], fixture={"routes": {"/file": ATTACH}}, expect=dict(BIND), timeout_s=180)
    gsc.cli("st-pair-01-status", "P8-30", ["shoot", "$FIXTURE_URL/file", "--json"],
            "pair 1, fail:status over unverified:no-document: the route answers 404 AND is an attachment: the server's own refusal is stated before the missing document",
            "arm-pairs", env=ENV_B, needs=["browser"], fixture={"routes": {"/file": dict(ATTACH, status=404)}}, expect=dict(BIND), timeout_s=180)
    other = lambda target: {"/old": {"status": 302, "headers": [["Location", "http://localhost:$FIXTURE_PORT/" + target]], "body": ""}}
    gsc.cli("st-cli-shoot-a-redirect-to-another-origin", "P8-30", ["shoot", "$FIXTURE_URL/old", "--allow-host", "localhost", "--allow-internal-hosts", "--json"],
            "`shoot` of a url that redirects to the same server under another host name (`localhost` for `127.0.0.1`, another origin) with that host allowed: the page is a different origin than the one asked for, `unverified:elsewhere`",
            "arm-pairs", env=ENV_B, needs=["browser"], fixture={"files": {"new.html": LATE}, "routes": other("new.html")}, expect=dict(BIND), timeout_s=180)
    gsc.cli("st-pair-02-no-document", "P8-30", ["shoot", "$FIXTURE_URL/old", "--allow-host", "localhost", "--allow-internal-hosts", "--json"],
            "pair 2, no-document over elsewhere: the url redirects to another origin AND that origin answers a download: no document is stated before the origin",
            "arm-pairs", env=ENV_B, needs=["browser"], fixture={"routes": dict(other("file"), **{"/file": ATTACH})}, expect=dict(BIND), timeout_s=180)
    REFILL = ("<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><div id=r></div>"
              "<script>var up=false;function f(){if(!document.body){document.documentElement.appendChild(document.createElement('body'))}"
              "var r=document.getElementById('r');if(!r){r=document.createElement('div');r.id='r';document.body.appendChild(r)}"
              "if(!r.textContent){r.innerHTML='<p>Real content that renders every time.</p>'}up=true}"
              "setTimeout(f,300);new MutationObserver(function(){if(up){var r=document.getElementById('r');if(!r||!r.textContent){f()}}})"
              ".observe(document,{childList:true,subtree:true});</script>")
    for slug, fixture, note in [("a-page-that-rebuilds-itself", {"files": {"a.html": REFILL}}, "`prove` of a page that rebuilds its own content the instant it is removed, from a MutationObserver (a timer left a window after each of the fault's wipes that the capture could land in: the arm read `fail:blank` on 1 run in 4, then on 1 in 3 with a faster timer): the emptied-body fault leaves it a `pass` (`NOT-PROVEN` on the row, `not-proven` on the run)")]:
        gsc.cli("st-cli-prove-" + slug, "P8-41", ["prove", "--url", "$FIXTURE_URL/a.html", "--json"], note, "prove", env=ENV_B, needs=["browser"], fixture=fixture, expect=dict(BIND), timeout_s=600)
    gsc.cli("st-cli-verify-an-invalid-profile-file-over-a-shipped-one", "P8-32", ["verify", "demo", "/", "--json"],
            "`verify` of a name whose profile file is invalid (no port): iris ships no profile, so there is no default underneath to fall back to and the answer is `unknown-repo`, "
            "never a verdict about some other port (the id predates the removal of the shipped profiles, when the shipped one answered on its own port and the fallback rule demoted its `pass`)",
            "verify", env=ENV_NB, state={"files": {"$CFG/iris/profiles/demo.json": json.dumps({"format": 1, "name": "demo"})}, "modes": {"$CFG/iris/profiles/demo.json": "600"}}, timeout_s=120)
    gsc.cli("st-cli-learn-write-unwritable-profile-directory", "P8-43", ["learn", "$FIXTURE_URL/a.html", "--write", "--name", "zed", "--film-seconds", "0.5", "--samples", "1", "--json"],
            "`learn --write` after a real sampling run, with a FILE where the profiles directory has to go: `refused:write`, the stanza is still printed for the caller to place by hand",
            "learn", env=ENV_B, needs=["browser"], fixture={"files": {"a.html": LATE}}, state={"files": {"$CFG/iris": "not a directory"}}, expect=dict(BIND, **{"stdout.budget_check.watched": {"rule": "range", "min": 0, "max": 30}, "stdout.evidence[*].mounts[*]": {"rule": "range", "min": 0, "max": 5}, "stdout.evidence[*].worst_mount": {"rule": "range", "min": 0, "max": 5}}), timeout_s=300)
