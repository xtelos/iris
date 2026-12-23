"""P8-41: the cases `prove` and `prove --state` owe beyond the bt-* ones, RECORDED from the frozen Python like every other.

  * the call budget (`cli.CALL_BUDGET_SECONDS`, a `constant` seam), a state `prove` reaches only through a source seam in an install copy, which must read `unverified:budget`, never `proven`
    (the other seam, a fault that cannot be injected, is `st4_seam.py`, and the page that rebuilds itself is `st3_prof.py`: both were P8-31's, moved forward to this row by name);
  * `prove --state`: a state whose baseline is the OPENED page (`proved_state`), the faults that remove the opener are `blind` with the state-unreachable sentence while
    the one that does not (`thrown-error`) is `proven`, an unknown state names the known ones, a `--route` that contradicts the state is refused before any browser;
  * `iris_prove` over MCP: the same answer as the CLI (replayed through the shipped front, no `--route-table`: the `mcp` entry is flipped, P8-46, D-16), a state beside a url, an
    unknown repo, an unknown state of a shipped profile, and `bounce: true` taken as `is True`.

The flow headers here carry `iris_version` null in the one case that RUNS a flow: a recorded `0.3.0.dev0` is printed back by the Python and is a C-19 drift difference under any other build.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB, INIT, tool
import neutral

OWNER = "P8-41"
HEAD = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style>"
APP = {"index.html": "<!doctype html><meta charset=utf-8><style>body{margin:0;font-family:sans-serif}</style><div id=root></div><script src='app.js'></script>",
       "app.js": "document.getElementById('root').innerHTML='<h1>Dashboard</h1><p>An ordinary healthy page.</p>';"}
OPENER = ("<!doctype html><meta charset=utf-8><title>t</title><h1>Dashboard</h1><button onclick=\"document.body.insertAdjacentHTML('beforeend','<p>The opened panel says something real.</p>')\">"
          "Go</button><p>Real content that renders every time.</p>")
PORT = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}}
BOUND = dict(PORT, **{"stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30}})
STATE_EXPECT = dict(BOUND, **{"stdout**.elapsed": {"rule": "range", "min": 0}})
MCP_EXPECT = {"messages[*].payload**.preflight.port": {"rule": "bind", "name": "port"},
              "messages[*].payload**.stable_for": {"rule": "range", "min": 0, "max": 30},
              "messages[*].payload**.watched": {"rule": "range", "min": 0, "max": 30},
              "messages[*].payload.elapsed": {"rule": "range", "min": 0},
              "messages[*].payload.png_bytes": {"rule": "range", "min": 57}}


def _state(header_version):
    hdr = {"iris_version": header_version, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target", "swiftshader": None, "device": None}
    prof = {"format": 1, "name": "stfix", "port": "@@PORT@@", "routes": ["/a.html", "/b.html"], "states": [{"name": "opened", "route": "/a.html", "flow": "goes"}]}
    path = "$CFG/iris/profiles/stfix.json"
    return {"files": {path: json.dumps(prof).replace('"@@PORT@@"', "$FIXTURE_PORT"),
                      "$CFG/iris/flows/goes": {"json": {"format": 3, "header": hdr, "steps": [{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}}]}}},
            "modes": {path: "600"}}


#: the `/contact` page of the profile FILE `demo` below, as far as its one declared state (`contact-filled`, flow `demo-contact-filled.json`) needs: three labelled text fields that echo
#: what is typed into a panel beside them
CONTACT = ("<!doctype html><meta charset=utf-8><title>Contact</title><style>body{margin:0;font:16px sans-serif}input,textarea{display:block;margin:8px;caret-color:transparent}</style><h1>Contact us</h1>"
           "<p>Tell us about your project and we will get back to you.</p><input type=text id=n aria-label=Name><input type=text id=e aria-label=Email>"
           "<textarea id=m aria-label=Message></textarea><div id=panel><p>Summary</p><p id=out>nothing typed yet</p></div>"
           "<script>function f(){document.getElementById('out').textContent=document.getElementById('n').value+' | '+document.getElementById('e').value+' | '+document.getElementById('m').value}"
           "document.addEventListener('input',f)</script>")
#: the profile FILE that declares the state (iris ships no profile): `demo-states`, one state `contact-filled` (a route plus a flow in the config directory)
STATES_DOC = {"format": 1, "name": "demo-states", "port": 4173, "routes": ["/contact"], "states": [{"name": "contact-filled", "route": "/contact", "flow": "demo-contact-filled.json"}]}
FILLED_FLOW = {"format": 3, "header": {"iris_version": None, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target",
                                        "swiftshader": None, "device": None},
               "steps": [{"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Name"}, "value": "Ann Example", "fast": False},
                         {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Email"}, "value": "ann@example.test", "fast": False},
                         {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Message"}, "value": "IRIS-P413-MARKER: hello from the contact form.", "fast": False}]}


def build():
    gsc.cli("st-cli-prove-the-call-budget-ends-it", OWNER, ["prove", "--url", "$FIXTURE_URL/index.html", "--json"],
            "SEAM. `prove` of a healthy page with `cli.CALL_BUDGET_SECONDS` (600 s, no flag shortens it) swapped for a millisecond in the install copy: the baseline is taken, then no "
            "fault is run, every one is named `not-attempted` with the budget sentence, and the run is `unverified:budget`, never `proven`", "prove", env=ENV_B, needs=["browser"], timeout_s=300,
            fixture={"files": APP}, install={"kind": "constant", "edit": {"iris/cli.py": [["CALL_BUDGET_SECONDS = 600.0", "CALL_BUDGET_SECONDS = 0.001"]]}},
            expect=dict(BOUND, **{"stdout.elapsed": {"rule": "range", "min": 0}, "stdout.png_bytes": {"rule": "range", "min": 57}}))
    states = {"a.html": OPENER, "b.html": OPENER}
    gsc.cli("st-cli-prove-state-a-destructive-fault-cannot-open-the-state", OWNER, ["prove", "--repo", "stfix", "--state", "opened", "--json"],
            "`prove --state opened` on a profile whose state is a route plus a flow that clicks a button: the baseline is the OPENED state, `proved_state` names it, `thrown-error` still "
            "proves `fail:console` (an exception does not remove the button), and the faults that remove the button (`emptied-body`, `hidden-content`) are `blind` with the "
            "state-unreachable sentence, never `proven`", "prove-state", env=ENV_B, needs=["browser"], timeout_s=300, fixture={"files": states}, state=_state(None), expect=dict(STATE_EXPECT))
    gsc.cli("st-cli-prove-state-a-route-that-contradicts-the-state-is-refused", OWNER, ["prove", "--repo", "stfix", "--state", "opened", "--route", "/b.html", "--json"],
            "`--state opened --route /b.html` names two routes: `refused:no-state` naming both, with `proved_state` set to the state, and no browser started", "prove-state",
            timeout_s=300, fixture={"files": states}, state=_state("0.3.0.dev0"), expect=dict(STATE_EXPECT))
    gsc.cli("st-cli-prove-state-an-unknown-state-names-the-known-ones", OWNER, ["prove", "--repo", "stfix", "--state", "closed", "--json"],
            "`--state closed` on a profile that declares only `opened`: `refused:no-state` with `known: opened`, no browser started", "prove-state",
            timeout_s=300, fixture={"files": states}, state=_state("0.3.0.dev0"), expect=dict(STATE_EXPECT))

    # review round 1, HIGH: a profile that declares `contact-filled` names it in the refusal (a port that built the row without its states said `known: none`); the profile is a FILE now
    # (iris ships no profile; the id predates that and says "shipped")
    gsc.cli("st-cli-prove-state-a-shipped-profile-names-its-states", OWNER, ["prove", "--repo", "demo-states", "--state", "nope", "--json"],
            "`--state nope` on the profile file `demo-states`: `refused:no-state` naming the one state the profile declares (`known: contact-filled`, not `known: none`) with `profile_source: local`, "
            "no browser started", "prove-state", timeout_s=300, state=neutral.put({}, "demo-states", STATES_DOC), expect=dict(STATE_EXPECT))
    gsc.cli("st-cli-prove-state-a-shipped-profiles-own-state", OWNER, ["prove", "--repo", "demo-states", "--state", "contact-filled", "--json"],
            "`--state contact-filled` on the profile file `demo-states` (its one declared state: `/contact` plus the flow `demo-contact-filled.json`, seeded here with an unknown `iris_version` in the config "
            "directory), the page served on the file's port 4173: the baseline is the FILLED form, `proved_state` names it, `thrown-error` is `proven` and the faults "
            "that remove the form are `blind` with the state-unreachable sentence", "prove-state", env=ENV_B, needs=["browser"], timeout_s=300,
            fixture={"port": 4173, "routes": {"/contact": {"status": 200, "body": CONTACT}}},
            state=neutral.put({"files": {"$CFG/iris/flows/demo-contact-filled.json": {"json": FILLED_FLOW}}}, "demo-states", STATES_DOC), expect=dict(STATE_EXPECT))
    # review round 1, MED: a run that NAMES a profile is judged under THAT profile's `allow_hosts`, even where the profile's port is another well-known dev port (`localhost:3000`)
    gsc.cli("st-cli-prove-a-local-profile-on-a-shipped-port-own-hosts", OWNER, ["prove", "--repo", "myapp", "--json"],
            "`prove --repo myapp` where `myapp.json` declares port 3000 (a common dev port) and `allow_hosts: [cdn.example.com]`, over a page that throws: the baseline is `fail:console` "
            "and the run `refused:not-passing`, and the baseline reports the hosts of `myapp` (`allow_hosts: [cdn.example.com]`), never another profile's third-party hosts", "prove",
            env=ENV_B, needs=["browser"], timeout_s=300,
            fixture={"port": 3000, "routes": {"/": {"status": 200, "body": "<!doctype html><meta charset=utf-8><h1>x</h1><p>text</p><script>throw new Error('already broken');</script>"}}},
            state={"files": {"$CFG/iris/profiles/myapp.json": json.dumps({"format": 1, "name": "myapp", "port": 3000, "routes": ["/"], "allow_hosts": ["cdn.example.com"]})},
                   "modes": {"$CFG/iris/profiles/myapp.json": "600"}}, expect=dict(STATE_EXPECT))

    def mcp(slug, args, note, tag="prove", browser=False, files=None, **kw):
        extra = dict(env=ENV_B, needs=["browser"], expect=dict(MCP_EXPECT), timeout_s=300) if browser else dict(timeout_s=120)
        extra.update(kw)
        if files:
            extra["fixture"] = {"files": files}
        gsc.mcp("st-mcp-prove-" + slug, OWNER, [tool("iris_prove", args)], note, tag, **extra)

    mcp("a-failing-page-is-refused", {"url": "$FIXTURE_URL/index.html"},
        "iris_prove over a page whose baseline is not a pass is `refused:not-passing` with the baseline's own verdict, no fault applied", browser=True,
        files={"index.html": "<!doctype html><meta charset=utf-8><h1>x</h1><p>text</p><script>throw new Error('already broken');</script>"})
    mcp("a-state-beside-a-url-is-refused", {"state": "cart-open", "url": "http://127.0.0.1:9/"},
        "`iris_prove(url=..., state=...)` forwards the state and the CLI's own refusal fires: `refused:no-state` naming the url, never `proven` about a page the state was never opened on",
        tag="prove-state")
    mcp("an-unknown-repo-is-refused", {"repo": "nosuchrepo"}, "`iris_prove(repo=<unknown>)` is `refused:no-profile` with the known names, before any browser")
    mcp("an-unknown-state-of-a-profile", {"repo": "demo", "state": "nope"},
        "`iris_prove(repo=demo, state=nope)`: the profile file `demo` declares no state, so `refused:no-state` says `known: none` and carries `profile_source: local`", tag="prove-state",
        state=neutral.with_local())
    mcp("a-shipped-profile-names-its-states", {"repo": "demo-states", "state": "nope"},
        "`iris_prove(repo=demo-states, state=nope)`: the profile file declares `contact-filled`, so `refused:no-state` says `known: contact-filled` and carries `profile_source: local` (the id predates the removal of the shipped profiles)",
        tag="prove-state", state=neutral.put({}, "demo-states", STATES_DOC))
    mcp("bounce-runs-the-canvas-fault", {"bounce": True, "url": "$FIXTURE_URL/index.html"},
        "iris_prove with `bounce: true` (`is True`, never truthiness): the canvas fault runs, and a script block that blocks nothing is `inert`, over MCP as on the CLI", browser=True,
        files={"index.html": "<!doctype html><meta charset=utf-8><style>body{margin:0;font-family:sans-serif}</style><h1>Scene</h1><p>Real text so the capture clears the floor.</p>"
                             "<canvas id=c width=200 height=150></canvas><script>var g=document.getElementById('c').getContext('2d');function d(){if(!g)return;g.fillStyle='#3e3';"
                             "g.fillRect(10,10,180,130);requestAnimationFrame(d);}d();</script>"})
    mcp("every-arm-fires-on-its-own-mutant", {"url": "$FIXTURE_URL/index.html"},
        "iris_prove over MCP on a page whose content is its own bundle's: the same four faults, each arm bites, state `proven`; the tool's answer is the CLI's", browser=True, files=APP)
