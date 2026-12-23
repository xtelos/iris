"""P8-42: the cases `sweep` owes beyond the bt-* ones and the five P8-31 moved forward, RECORDED from the frozen Python like every other.

A sweep is every route of a profile in ONE browser, then every state, and the one arm no single route can reach (two routes iris cannot tell apart). The profile is a seeded LOCAL
file (`$CFG/iris/profiles/stfix.json`) whose port is the case's own fixture server, the way `st3_prof.py` does it.

  * the cross-route arm on its planted pairs: `same-page` (in `st3_prof.py`, `st-cli-sweep-two-routes-one-page`), `no-content` (two empty pages, each already `fail:blank`: the pair only
    CORROBORATES), a declared alias (no pair), and two routes that really differ (`swept`);
  * states: a state that opens something (`swept`, the state row beside its route), a state whose flow NAVIGATES (not compared with anything, and `state_navigated` says so), and the two
    in `st3_prof.py` (a flow that cannot open a state, a flow that changes nothing);
  * the refusals before any browser: no browser installed (the declared `states` travel), a wildcard `--allow-host`, an unknown `--device`, a `--device` beside a pixel ratio;
  * a device applied once and read back, and `--out` writing one picture per route (and one whose route holds a combining mark, which `str.isalnum` calls false: the file
    names are the Python's, review round 1 of the row, LOW-1);
  * hash routes (`/#/a`, `/#/b`, a one-document app's shape): the sweep's one browser stays on one document and the routes change only the fragment (the `away_first=false` path of the shared
    ritual), once with two views that differ and once with two that render the same;
  * `iris_sweep` over MCP: the same answer as the CLI (replayed through the shipped front, no `--route-table`: the `mcp` entry is flipped, P8-46, D-16).

The flow headers here carry `iris_version` null: a recorded `0.3.0.dev0` is printed back by the Python and is a C-19 drift difference under any other build.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB, tool
from st3_prof import profile, PAGE

OWNER = "P8-42"
HEAD = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style>"
OTHER = HEAD + "<h1>Second page</h1><p>Different words, a different picture.</p>"
#: The two pages of the device case carry a viewport meta: without one a mobile device lays the page out at 980 px and Chrome paints a horizontal OVERLAY scrollbar whose grey fades
#: with time (0xce or 0xca in the bottom 8 device pixels of a shot), so `png_bytes` read 12443 or 12445 on two runs of the frozen Python (6 of 15 replays, P8-48c). With the meta the page fits
#: and there is no bar: 16 of 16 runs read the same bytes. The device block says as much in its own note (a page with no viewport meta is laid out at 980), and no assertion is widened.
DEVICE_META = "<meta name=viewport content=\"width=device-width, initial-scale=1\">"
EMPTY = "<!doctype html><meta charset=utf-8><title>e</title>"
OPENER = HEAD + "<h1>Dashboard</h1><button onclick=\"document.body.insertAdjacentHTML('beforeend','<p>The opened panel says something real.</p>')\">Go</button><p>Real content that renders every time.</p>"
LINKER = HEAD + "<h1>Dashboard</h1><a href=\"b.html\">Next</a><p>Real content that renders every time.</p>"
SPA = (HEAD + "<div id=v></div><script>var V={'#/a':'<h1>First view</h1><p>Words that belong to the first view.</p>','#/b':'<h1>Second view</h1><p>Other words, a different picture entirely.</p>',"
       "'#/c':'<h1>First view</h1><p>Words that belong to the first view.</p>'};"
       "function r(){document.getElementById('v').innerHTML=V[location.hash]||V['#/a']}addEventListener('hashchange',r);r()</script>")
HDR = {"iris_version": None, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target", "swiftshader": None, "device": None}
BIND = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}}
MCP_BIND = {"messages[*].payload**.preflight.port": {"rule": "bind", "name": "port"}}
BR = dict(env=ENV_B, needs=["browser"], timeout_s=300)


def _flow(name, step):
    return {"$CFG/iris/flows/" + name: {"json": {"format": 3, "header": HDR, "steps": [step]}}}


def _with_state(routes, states, flows, **over):
    state = profile("stfix", routes=routes, states=states, **over)
    state["files"].update(flows)
    return state


def build():
    cli = lambda slug, argv, note, tag="sweep", **kw: gsc.cli("st-cli-sweep-" + slug, OWNER, ["sweep"] + argv, note, tag, **kw)
    pair = {"files": {"a.html": PAGE, "b.html": OTHER}}
    cli("two-different-routes-are-swept", ["stfix", "--json"],
        "`sweep` of a profile whose two routes serve two different pages: both pass, no pair, `swept`, exit 0, with `profile_source: local` and the rows' compact `frames` and `clipped`",
        fixture=pair, state=profile("stfix", routes=["/a.html", "/b.html"]), expect=dict(BIND), **BR)
    cli("two-empty-routes-name-the-pair", ["stfix", "--json"],
        "`sweep` of a profile whose two routes serve empty pages: each is `fail:blank` on its own, and the pair is named too (`kind: no-content`): the pair CORROBORATES, it changes no verdict",
        fixture={"files": {"a.html": EMPTY, "b.html": EMPTY}}, state=profile("stfix", routes=["/a.html", "/b.html"]), expect=dict(BIND), **BR)
    cli("a-declared-alias-is-not-a-pair", ["stfix", "--json"],
        "`sweep` of a profile whose two routes serve the same page and DECLARE it (`aliases`): no pair, both pass, `swept`, and `declared_aliases` says what was declared",
        fixture={"files": {"a.html": PAGE, "b.html": PAGE}}, state=profile("stfix", routes=["/a.html", "/b.html"], aliases=[["/a.html", "/b.html"]]), expect=dict(BIND), **BR)
    flows = _flow("opens", {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}})
    cli("a-state-that-opens-something-is-swept", ["stfix", "--json"],
        "`sweep` of a profile with one state whose flow clicks a button that adds a panel: the state renders more than its route, so the route and the state both pass and the run is `swept`, "
        "the state row carrying `state_name` and `state_navigated: false` beside it", "sweep-state",
        fixture={"files": {"a.html": OPENER}}, state=_with_state(["/a.html"], [{"name": "opened", "route": "/a.html", "flow": "opens"}], flows), expect=dict(BIND), **BR)
    flows = _flow("leaves", {"kind": "act", "verb": "click", "locator": {"role": "link", "name": "Next"}})
    cli("a-state-whose-flow-navigates-is-not-compared", ["stfix", "--json"],
        "`sweep` of a profile with one state whose flow follows a link to another route: the page under the state's label IS that other route, so iris declines to compare it (`state_navigated: true`, "
        "the row's reason says where the flow ended) and banks no digest for it", "sweep-state",
        fixture={"files": {"a.html": LINKER, "b.html": OTHER}}, state=_with_state(["/a.html"], [{"name": "next", "route": "/a.html", "flow": "leaves"}], flows), expect=dict(BIND), **BR)

    # the refusals before any browser
    nb = {"files": {"$CFG/iris/profiles/stfix.json": json.dumps({"format": 1, "name": "stfix", "port": 9, "routes": ["/a.html"],
                                                                  "states": [{"name": "opened", "route": "/a.html", "flow": "opens"}]})},
          "modes": {"$CFG/iris/profiles/stfix.json": "600"}}
    cli("without-a-browser-names-the-declared-states", ["stfix", "--json"],
        "`sweep` with no browser installed (`IRIS_CHROME` names nothing): `unverified` 'chrome-headless-shell not installed', and the profile's declared `states` still travel so a state that was never run is visible",
        state=nb, env=ENV_NB, timeout_s=120)
    cli("a-wildcard-allow-host-is-refused", ["stfix", "--allow-host", "*", "--json"],
        "`sweep --allow-host '*'`: a list that would widen to everything is `refused:allow-host`, before a dev server or a browser, with no `states` key filled",
        fixture={"files": {"a.html": PAGE}}, state=profile("stfix"), expect=dict(BIND), **BR)
    cli("an-unknown-device-is-refused", ["stfix", "--device", "nokia-3310", "--json"],
        "`sweep --device nokia-3310`: a name iris does not know is `refused:device` naming the known ones, before any browser", fixture={"files": {"a.html": PAGE}}, state=profile("stfix"),
        expect=dict(BIND), **BR)
    cli("a-device-beside-a-pixel-ratio-is-refused", ["stfix", "--device", "iphone-15", "--dpr", "2", "--json"],
        "`sweep --device iphone-15 --dpr 2`: a device sets the pixel ratio itself, so the two together are `refused:device`, not a merge neither flag asked for",
        fixture={"files": {"a.html": PAGE}}, state=profile("stfix"), expect=dict(BIND), **BR)
    device_pair = {"files": {"a.html": PAGE.replace("<meta charset=utf-8>", "<meta charset=utf-8>" + DEVICE_META, 1), "b.html": OTHER.replace("<meta charset=utf-8>", "<meta charset=utf-8>" + DEVICE_META, 1)}}
    cli("a-device-is-applied-once-and-read-back", ["stfix", "--device", "iphone-se", "--json"],
        "`sweep --device iphone-se` over two different routes: the device is applied once before the first navigation and read back, the block rides on the result under `device`, and every row is judged under it",
        fixture=device_pair, state=profile("stfix", routes=["/a.html", "/b.html"]), expect=dict(BIND), **BR)
    cli("out-writes-one-picture-per-route", ["stfix", "--out", "$TMP/artifacts/shots", "--json"],
        "`sweep --out DIR` over two different routes: one judged PNG per route is written into the directory (named for the route), and each row's `out` says where",
        fixture=pair, state=profile("stfix", routes=["/a.html", "/b.html"]), files={"tree": ["$TMP/artifacts/shots"]}, expect=dict(BIND), **BR)

    # a route holding a combining mark (U+0947 DEVANAGARI VOWEL SIGN E, U+0345 COMBINING GREEK YPOGEGRAMMENI): `str.isalnum` is false for both, Rust's `char::is_alphanumeric` is true
    cli("out-names-a-combining-mark-like-python", ["stfix", "--out", "$TMP/artifacts/shots", "--json"],
        "`sweep --out DIR` over two different routes whose queries hold a combining vowel sign (U+0947) and a combining iota (U+0345): `str.isalnum` is false for both marks, so each becomes `_` in the picture's "
        "file name and every row's `out` says so; a sanitiser that keeps them (Rust's `is_alphanumeric`) names other files",
        fixture=pair, state=profile("stfix", routes=["/a.html?k=\u0915\u093f", "/b.html?k=\u03b9\u0345"]), files={"tree": ["$TMP/artifacts/shots"]}, expect=dict(BIND), **BR)
    spa = {"routes": {"/": {"status": 200, "content_type": "text/html", "body": SPA}}}
    cli("hash-routes-are-swept-in-one-document", ["stfix", "--json"],
        "`sweep` of a profile whose routes are `/#/a` and `/#/b` (a one-document app's shape: one document that renders from `location.hash`): the browser stays on one document and only the fragment changes, so every "
        "route after the first is a same-document navigation; two views that differ are both read and the run is `swept`",
        fixture=spa, state=profile("stfix", routes=["/#/a", "/#/b"]), expect=dict(BIND), **BR)
    cli("hash-routes-that-render-the-same-name-the-pair", ["stfix", "--json"],
        "`sweep` of a profile whose routes are `/#/a` and `/#/c`, two fragments that render the same view: the cross-route arm reads the second route's pixels as the first's after a same-document navigation, "
        "so it is `unverified:indistinct`",
        fixture=spa, state=profile("stfix", routes=["/#/a", "/#/c"]), expect=dict(BIND), **BR)

    # `iris_sweep` over MCP
    mcp = lambda slug, args, note, tag="sweep", browser=False, **kw: gsc.mcp("st-mcp-sweep-" + slug, OWNER, [tool("iris_sweep", args)], note, tag,
                                                                              **(dict(env=ENV_B, needs=["browser"], expect=dict(MCP_BIND), timeout_s=300) if browser else dict(timeout_s=120)), **kw)
    mcp("two-routes-one-page", {"repo": "stfix"}, "`iris_sweep` of a profile whose two routes serve the same page: `unverified:indistinct` on the second route, the answer the CLI gives", browser=True,
        fixture={"files": {"a.html": PAGE, "b.html": PAGE}}, state=profile("stfix", routes=["/a.html", "/b.html"]))
    mcp("an-unknown-repo-is-refused", {"repo": "nosuchrepo"}, "`iris_sweep(repo=<unknown>)` is `refused:no-profile` with the known names, before any browser")
    mcp("a-state-and-settle-zero", {"repo": "stfix", "settle": 0}, "`iris_sweep` with `settle: 0` (`is not None`, never truthiness: a caller saying 'do not watch') over a profile with one state that opens something: "
        "the state row beside its route, `swept`", "sweep-state", browser=True, fixture={"files": {"a.html": OPENER}},
        state=_with_state(["/a.html"], [{"name": "opened", "route": "/a.html", "flow": "opens"}], _flow("opens", {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}})))
