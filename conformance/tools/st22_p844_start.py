"""P8-44 stage 4b: `iris record --repo` of a LOCAL profile that says how to start its dev server, RECORDED from the frozen Python.

`cmd_record` brings a local profile's dev server up when nothing answers at the target, BEFORE `record()` judges the screenplay, and stops it after the take whatever the take came to. A
profile FILE may carry a `start` only in format 2, behind the owner-only guard (a program iris would run), and iris ships no profile, so every case seeds one: `demo-serve` (`npm run dev`, port
4321, `conformance/tools/neutral.py`). Under the harness `PATH` (one directory holding python3) there is no `npm`, so a case that wants a server to come up PLANTS one: an executable `npm` in that directory (`$TMP/bin`),
a three-line shell script that serves the checkout seeded under HOME (`$HOME/demo-serve`, where `paths.find_repo` looks) on the profile's own port. The stub writes `started.marker` (a shell redirection: the harness PATH has no `touch`)
in the checkout, so a case can say the start ran (and, in the refusal case, that it ran BEFORE the screenplay was judged).

THE PORT IS THE PROFILE'S OWN FIXED PORT, so every case here is in the serial lane (it shares 4321 with the cases whose fixture is bound there). A server that survives its stop (the `leaked-server`
state) cannot be a case: a worker that outlives the group signal keeps holding the port, and the next run of the same case would find it listening. It is held by a differential cargo test
of `record_cli` against the frozen `cmd_record` (`with_server_leak`), and by the servers' own trees (`rust/crates/iris-ritual/tests/servers_tree.rs`).
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB
import neutral
from st21_p844_shield import _film, _light, _ranges

OWNER = "P8-44"
TAG = "record-start"
PORT = 4321

INDEX = "<!doctype html><meta charset=utf-8><title>Dev</title><style>body{margin:0;background:#fff;font:5vw sans-serif}</style><h1>Dev server</h1><button>Go</button><p>Served by the profile's own start.</p>"
SERVER = "#!/bin/sh\n: > started.marker\nexec python3 -m http.server %d --bind 127.0.0.1\n" % PORT
NPM = "$TMP/bin/npm"
REPO = "$HOME/demo-serve"


#: a pause holds at least the seconds asked (`PAUSE`), and what it measured is the run's own clock (entry `range-record-take`): 0.5 on one run, 0.501 on the next
HELD = {"stdout.steps[*].held_seconds": {"rule": "range", "min": 0.5, "max": 600}}


def _screenplay(steps):
    return {"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": steps}


WHITE = {"name": "white", "colour": "#ffffff", "tolerance": 30, "expect": "present", "min_frames": 3}
PAUSE = [{"kind": "pause", "seconds": 0.5}]


def _state(stub=True, steps=PAUSE, screenplay=True):
    files = {REPO + "/index.html": INDEX}
    if stub:
        files[NPM] = SERVER
    if screenplay:
        files["$TMP/sp.json"] = json.dumps(_screenplay(steps))
    state = neutral.with_serve({"files": files, "dirs": [REPO]})
    if stub:
        state.setdefault("modes", {})[NPM] = "755"
    return state


def _case(cid, note, argv_extra, env=ENV_B, expect=None, stub=True, screenplay=True, needs=("browser",), files=None, path="$TMP/sp.json", **kw):
    argv = ["record", path, "--repo", "demo-serve", "--json"] + argv_extra
    files_spec = {"tree": ["$TMP"], "tree_ignore": ["home/.cache"]}
    files_spec.update(files or {})
    gsc.cli(cid, OWNER, argv, note, TAG, env=env, needs=list(needs), state=_state(stub=stub, screenplay=screenplay), files=files_spec, expect=expect if expect is not None else _light(),
            timeout_s=300, lane="serial", **kw)


def build():
    _case("st-cli-record-start-a-take-serves-then-stops-the-server",
          "`record --repo demo-serve --out film.mp4` where nothing listens on the profile's port: iris starts the profile's `npm run dev` (a stub planted on the harness PATH that serves the seeded checkout), "
          "films the page it serves and stops the server it started. The answer is `recorded` with `teardown` `closed` and no `server_teardown`; the checkout holds `started.marker` (the start ran) and nothing "
          "is left running or recorded",
          ["--out", "film.mp4"], expect=_ranges(), needs=("browser", "ffmpeg"), files={"must": [dict(_film([WHITE]), min_frames=20)]})
    _case("st-cli-record-start-a-rehearsal-serves-then-stops-the-server",
          "`record --rehearse --repo demo-serve` over the same planted server: a rehearsal dispatches exactly as a take does, so it brings the dev server up and stops it too. The answer is `rehearsed` "
          "(exit 1: a ledger of pauses alone is never a resolved rehearsal), `teardown` `closed` and no `server_teardown`; the start ran (`started.marker`)",
          ["--rehearse"], expect=dict(_light(), **HELD))
    _case("st-cli-record-start-runs-before-the-screenplay-is-judged",
          "`record --repo demo-serve` of a screenplay that does not exist: `cmd_record` starts the dev server FIRST and `record()` refuses the screenplay after it (`refused:screenplay`, the same sentence "
          "a run with no profile gets), and the server it started is stopped on the way out. The only trace of the order is `started.marker` in the checkout, which a refusal judged first would never have written",
          [], env=ENV_NB, path="$TMP/nowhere.json", screenplay=False, needs=())
    _case("st-cli-record-start-that-cannot-start-leaves-nothing-to-film",
          "`record --repo demo-serve` in a checkout whose `npm run dev` cannot run (the harness PATH holds python3 only: the shell answers 127) while the profile's port is held by a server that answers 500 "
          "(the fixture, bound on 4321, so the verdict does not lean on what the box does with a connection to a CLOSED port, which times out on the WSL2 box): the preflight reads a 5xx as not answering, so `servers.start` "
          "does not say `already-up`, runs the command and says `start-failed`, which is not a leak and starts nothing, and the take goes on and reads the target as `unreachable` (the server answered 500, so there was nothing "
          "to film). No marker, nothing recorded, no browser",
          ["--out", "film.mp4"], env=ENV_NB, stub=False, needs=(), fixture={"port": PORT, "routes": {"/": {"status": 500, "body": "down"}}})
    _case("st-cli-record-start-a-server-already-up-is-left-alone",
          "`record --rehearse --repo demo-serve` while something already answers on the profile's port (the fixture, bound on 4321): iris starts nothing (the planted `npm` would have written `started.marker`; "
          "it is absent), records nothing and stops nothing, and the rehearsal runs against the server that was already up",
          ["--rehearse"], expect=dict(_light(), **HELD), fixture={"port": PORT, "routes": {"/": {"status": 200, "body": INDEX}}})
