"""P8-48c stage 3 (D-14, D-21a): the cases `prove`, `sweep` and `learn` owe on a PINNED SANDBOX, RECORDED from the frozen Python like every other.

Until this stage the three verbs handed a resolved sandbox (`remote-demo@p5`, or a `--url` on the remote host's name that `sandboxes.json` claims) whole to the frozen Python from argv, so no case could show
the Rust answering one. Now it does, with D-14's private certificate store and leaf check, and these are the cases it must answer exactly as the Python does:

  * `prove --url`, `prove --repo remote-demo@p5` (a sign-in, a baseline that settles, every fault), `sweep remote-demo@p5` (a sign-in, both routes of the remote profile file) and `learn` of a remote-host url
    against the TRUE sandbox: an https page on the remote host's name served on loopback behind a self-signed certificate no store trusts (the `tls: devhost` fixture of
    `st-c32-shoot-pinned-certificate-reaches-pass`), reached through the declared sandbox only;
  * `iris_sweep` over MCP, the same answer as the CLI's;
  * a WRONG PIN for each verb (the sandbox pins another key), where the Python and the Rust agree: Chrome refuses the certificate in both (the Python's flag does not match, the Rust's private store
    is empty), so the document is `chrome-error://` and no verdict of the run is a pass.

What is NOT here, because the frozen Python passes it (the hole D-14 closed): a document served under a certificate the pin did not sign but that the browser accepts, an allow-host the pin would vouch
for, and a `learn` of a wrong pin (the Python films Chrome's own error page and measures it as the app). Those answers are Rust tests (`crates/iris/tests/sandbox_pin_doors.rs`,
`crates/iris-ritual/tests/sandbox_pin_real.rs`), never goldens.

The sign-in is the case-local `remote-demo-login.json` flow and `remote-demo-dev` credential every pinned sign-in case of this suite uses (`sec_cred.py`); the pages are language-neutral HTML in the case's `fixture`.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, tool
from st9_c32 import DEV, WRONG_SPKI, sandboxes

OWNER = "P8-48c"
PW = "pinned-case-pw-4Zq"
#: an app that builds its whole body from a script FILE (so the `blocked-scripts` fault has something to take away and bites): at once, or late (a settle budget needs a change to see, and `learn`
#: needs a mount to measure)
SHELL = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><div id=root></div><script src='/app.js'></script>"
BODY = "<h1>Dashboard</h1><p>Real content that renders every time.</p>"
APP_NOW = "document.getElementById('root').innerHTML='%s';" % BODY
APP_LATE = "setTimeout(function(){document.getElementById('root').innerHTML='%s'},500);" % BODY
PLAIN = "<!doctype html><meta charset=utf-8><title>Same</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
LOGIN = ("<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1><input type=text aria-label=Username><input type=password aria-label=Password>"
         "<button onclick=\"go()\">Sign in</button><div id=out></div><script>function go(){var u=document.querySelector('[aria-label=Username]').value,"
         "p=document.querySelector('[aria-label=Password]').value,out=document.getElementById('out');"
         "if(p==='%s'){out.innerHTML='<button>Sign out</button> hello '+u}else{out.textContent='denied'}}</script>" % PW)
FLOW = json.dumps({"format": 3, "header": None, "steps": [
    {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": None}, "value": "{{user}}", "fast": True},
    {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": None}, "value": "{{pass}}", "fast": True},
    {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": None}, "value": None, "fast": False},
    {"kind": "wait", "until": "network-idle", "idle_ms": 200, "timeout": 5},
    {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": None}, "expected": None}]})

#: the numbers a clock decides (the P8-41 / P8-43 / P8-42 cases' own ranges)
PORT = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout**.backend_node_id": {"rule": "bind", "name": "node"}}
RUNS = dict(PORT, **{"stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
                      "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000}, "stdout**.elapsed": {"rule": "range", "min": 0},
                      "stdout**.png_bytes": {"rule": "range", "min": 57}, "stdout**.ready.polls": {"rule": "range", "min": 1, "max": 51},
                      "stdout**.ready.waited_s": {"rule": "range", "min": 0, "max": 31}})
CLOCK = {"stdout.budget_check.watched": {"rule": "range", "min": 0, "max": 30}, "stdout.evidence[*].mounts[*]": {"rule": "range", "min": 0, "max": 8},
         "stdout.evidence[*].worst_mount": {"rule": "range", "min": 0, "max": 8}}
MCP_RUNS = {"messages[*].payload**.preflight.port": {"rule": "bind", "name": "port"}, "messages[*].payload**.backend_node_id": {"rule": "bind", "name": "node"},
            "messages[*].payload**.stable_for": {"rule": "range", "min": 0, "max": 30}, "messages[*].payload**.watched": {"rule": "range", "min": 0, "max": 30},
            "messages[*].payload.elapsed": {"rule": "range", "min": 0}, "messages[*].payload**.png_bytes": {"rule": "range", "min": 57}}
BR = dict(env=ENV_B, needs=["browser"])


def signin_state(spki="$FIXTURE_SPKI"):
    """`$CFG/iris/sandboxes.json` (the `remote-demo` sandbox), the credential the profile names and the sign-in flow the profile names."""
    state = sandboxes(spki=spki)
    creds = json.dumps({"remote-demo-dev": {"user": "ann", "password": PW}})
    state["files"].update({"$CFG/iris/credentials.json": creds, "$CFG/iris/flows/remote-demo-login.json": FLOW})
    state["modes"].update({"$CFG/iris/credentials.json": "600"})
    return state


SCAN = {"scan": [{"path": "$TMP", "min_files": 3, "exclude": ["$CFG/iris/credentials.json"]}], "tree": ["$TMP"], "tree_ignore": ["home/.cache"]}
#: THE ONE DIFFERENCE D-14 MAKES TO A WRONG-PIN RUN'S FILES: the frozen Python's Chrome must consult the user's own NSS store to refuse a certificate the SPKI flag does not name, so it CREATES
#: `$HOME/.local/share/pki/nssdb` (three files, and the two directories above them) in the run's HOME, which is all `home/.local` is ignored for; a pinned Rust run gives the browser a private HOME inside its own profile directory (removed with it) and never opens the
#: user's store (`docs/gotchas/profiles-learn-states.md`, D-14 trap 8). A true-pin run (the Python's flag matches, no store is opened) leaves nothing there in either, and keeps the whole tree.
SCAN_WRONG = dict(SCAN, tree_ignore=["home/.cache", "home/.local"])


def fixture_url(path="/p.html"):
    return "https://%s:$FIXTURE_PORT%s" % (DEV, path)


def build():
    page = {"files": {"p.html": SHELL, "app.js": APP_NOW}, "tls": "devhost"}
    late = {"files": {"p.html": SHELL, "app.js": APP_LATE}, "tls": "devhost"}
    signin = {"files": {"p.html": SHELL, "app.js": APP_LATE}, "tls": "devhost", "routes": {"/signin/": {"body": LOGIN, "content_type": "text/html; charset=utf-8"}}}
    cli = lambda slug, argv, note, tag, **kw: gsc.cli("st-p848c-pinned-" + slug, OWNER, argv, note, tag, **dict(BR, **kw))
    # --- prove ---------------------------------------------------------------------------------------------------------------------------------------------------------------
    cli("prove-url-reaches-the-sandbox", ["prove", "--url", fixture_url(), "--json"],
        "`prove --url` of an https page on the remote host's name and a sandbox's port, behind a self-signed certificate no store trusts: the baseline reaches the page through the pin, every fault is run "
        "against it, and the answer is the one the frozen Python gives (D-14 pins the certificate in the Rust, the Python's flag does the same for the true server)",
        "prove", fixture=page, state=sandboxes(), expect=dict(RUNS), timeout_s=400)
    cli("prove-url-wrong-pin-is-never-proven", ["prove", "--url", fixture_url(), "--json"],
        "the control: the same page, but the sandbox pins ANOTHER key: Chrome refuses the certificate in the Python (its flag does not match) and in the Rust (its private store is empty), the baseline "
        "is not the page and the run is `refused:not-passing`, never `proven`", "prove", fixture=page, state=sandboxes(spki=WRONG_SPKI), expect=dict(RUNS), timeout_s=400)
    cli("prove-repo-signs-in-and-proves", ["prove", "--repo", "remote-demo@p5", "--route", "/p.html", "--json"],
        "`prove --repo remote-demo@p5 --route /p.html`: the sandbox copy of the `remote-demo` profile file signs in (the flow and the credential its profile names) on the pinned sandbox, the baseline settles and every fault is "
        "run against the signed-in page; no answer and no file under the private state holds the credential", "prove", fixture=signin, state=signin_state(), expect=dict(RUNS),
        forbid=[PW], files=SCAN, timeout_s=600)
    # --- sweep ---------------------------------------------------------------------------------------------------------------------------------------------------------------
    cli("sweep-signs-in-and-sweeps", ["sweep", "remote-demo@p5", "--json", "--settle", "0"],
        "`sweep remote-demo@p5`: both routes of the `remote-demo` profile file are looked at in ONE browser on the pinned sandbox, signed in once, and the answer is the Python's (the two routes are one page on this "
        "site, so the pair rule speaks); no answer and no file under the private state holds the credential", "sweep", fixture=signin, state=signin_state(), expect=dict(RUNS),
        forbid=[PW], files=SCAN, timeout_s=400)
    cli("sweep-wrong-pin-is-never-swept", ["sweep", "remote-demo@p5", "--json", "--settle", "0"],
        "the control: the sandbox pins ANOTHER key, so Chrome refuses the certificate in both implementations: the sign-in page is not the page, the rows are not passes and the sweep is not `swept`",
        "sweep", fixture=signin, state=signin_state(spki=WRONG_SPKI), expect=dict(RUNS), forbid=[PW], files=SCAN_WRONG, timeout_s=400)
    mcp = lambda slug, args, note, state, **kw: gsc.mcp("st-p848c-pinned-" + slug, OWNER, [tool("iris_sweep", args)], note, "sweep", **dict(BR, **dict(dict(files=SCAN), **dict(kw, state=state, fixture=signin, forbid=[PW]))))
    mcp("sweep-mcp-signs-in-and-sweeps", {"repo": "remote-demo@p5", "settle": 0},
        "`iris_sweep(repo='remote-demo@p5', settle=0)` over MCP: the same answer as the CLI's, signed in on the pinned sandbox", signin_state(), expect=dict(MCP_RUNS), timeout_s=400)
    mcp("sweep-mcp-wrong-pin-is-never-swept", {"repo": "remote-demo@p5", "settle": 0},
        "`iris_sweep` of a sandbox that pins another key: Chrome refuses the certificate, the answer is not `swept`", signin_state(spki=WRONG_SPKI), expect=dict(MCP_RUNS), files=SCAN_WRONG, timeout_s=400)
    # --- learn ---------------------------------------------------------------------------------------------------------------------------------------------------------------
    cli("learn-url-measures-the-sandbox", ["learn", fixture_url(), "--depth", "0", "--samples", "1", "--film-seconds", "3", "--json"],
        "`learn` of an https page on the remote host's name and a sandbox's port: the preflight dials the declared loopback address, the crawl and the film reach the page through the pin, and the "
        "evidence and the stanza are the Python's (mount seconds are ranges)", "learn", fixture=late, state=sandboxes(), expect=dict(CLOCK), timeout_s=300)
