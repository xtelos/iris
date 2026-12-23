"""P8-10 group 23 (batch 5): `prove` on a real page (`tests/test_prove.py`), `shoot --allow-all-hosts` on two hosts
(`tests/test_shoot_allow_all_hosts.py`) and `shoot --repeat` (`tests/test_stability.py`).

`prove` and `shoot` are CLI cases on a fixture page (owners P8-41 `prove`, P8-32 `host-policy`, P8-30 `stability`, P8-31 `repeat`). The two-host pages of
`test_shoot_allow_all_hosts` served PNG bytes from a second server; a case file is text, so the logo and hero are SVG (a route with its content type)
and the assets are asked of `localhost` on the fixture's own port, built in script from `location.port`: `localhost` and `127.0.0.1` are different
hosts to the blackhole and the same loopback to the box. A page that disagrees with itself between two runs (the stability tests' `ALTERNATING`
server) is the `first_browser` route of P8-10e (`conformance/harness/schema.py`).
"""
from gen_boundary_cases import case, cli, drop, dup
from gen_security_cases import ENV_B, ENV_NB, PNG_MIN_BYTES

BR = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
      "stdout.elapsed": {"rule": "range", "min": 0},
      "stdout**.watched": {"rule": "range", "min": 0, "max": 30}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}}

HEALTHY = {"index.html": ("<!doctype html><meta charset=utf-8><style>body{margin:0;font-family:sans-serif}</style>"
                          "<div id=root></div><script src='app.js'></script>"),
           "app.js": "document.getElementById('root').innerHTML='<h1>Dashboard</h1><p>An ordinary healthy page.</p>';"}
CANVAS = {"index.html": ("<!doctype html><meta charset=utf-8><style>body{margin:0;font-family:sans-serif}</style>"
                         "<h1>Scene</h1><p>Real text so the capture clears the floor.</p><canvas id=c width=200 height=150></canvas>"
                         "<script>var g=document.getElementById('c').getContext('2d');function d(){if(!g)return;g.fillStyle='#3e3';"
                         "g.fillRect(10,10,180,130);requestAnimationFrame(d);}d();</script>")}
BROKEN = {"index.html": "<!doctype html><meta charset=utf-8><h1>x</h1><p>text</p><script>throw new Error('already broken');</script>"}
CSP = {"index.html": ("<!doctype html><meta charset=utf-8><meta http-equiv='Content-Security-Policy' content=\"style-src 'self'\">"
                      "<style>body{margin:0;font-family:sans-serif}</style><h1>Dashboard</h1><p>A page with a strict CSP.</p>")}
MODULE_ONLY = {"index.html": ("<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Its only script is an ES module.</p>"
                              "<script type=module src='/app.mjs'></script>"),
               "app.mjs": "console.log('module loaded');"}
SPA_CANVAS = {"index.html": ("<!doctype html><meta charset=utf-8><style>body{margin:0;font-family:sans-serif}</style><h1>Scene</h1>"
                             "<p>Real text for the blank floor.</p><script src='/app.js'></script>"),
              "app.js": ("var c=document.createElement('canvas');c.width=200;c.height=150;document.body.appendChild(c);"
                         "var g=c.getContext('2d');function d(){if(!g)return;g.fillStyle='#3e3';g.fillRect(10,10,180,130);"
                         "requestAnimationFrame(d);}d();")}


def prove(cid, pages, note, *flags, route="/index.html", **kw):
    return cli(cid, "P8-41", ["prove", "--url", "$FIXTURE_URL" + route, "--json"] + list(flags), note, "prove", env=ENV_B, needs=["browser"],
               fixture={"files": pages}, expect=dict(BR), timeout_s=300, **kw)


def shoot(cid, owner, fx, note, tag, *flags, **kw):
    return cli(cid, owner, ["shoot", "$FIXTURE_URL/index.html", "--json"] + list(flags), note, tag, env=ENV_B, needs=["browser"],
               fixture=fx, expect=dict(BR, **kw.pop("expect", {})), timeout_s=kw.pop("timeout_s", 180), **kw)


AAH_HEAD = ("<!doctype html><meta charset=utf-8><title>Two Hosts Shop</title><style>body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:24px;"
            "color:#111}#hero{height:600px;background:#d8d8d8 center/cover no-repeat}.status{font-weight:700}</style>"
            "<img id=logo width=240 height=72 alt=\"Two Hosts Shop Logo\"><h1>Two Hosts Shop</h1><div id=hero></div>"
            "<p>Hours: <span class=status></span></p><p>Body copy that renders whatever happens, so a missing asset is the only variable.</p>")


def aah_page(host):
    # the vendor script is written into the parse stream, so the inline call below runs after it loaded (or after it was killed)
    return AAH_HEAD + ("<script>var A='http://%s:'+location.port;document.getElementById('logo').src=A+'/logo.svg';"
                       "document.getElementById('hero').style.backgroundImage='url('+A+'/hero.svg)';"
                       "document.write('<script src=\"'+A+'/lib.js\"><\\/script>');</script>"
                       "<script>window.fixtureFillHours();</script>" % host)


SVG = "image/svg+xml"
AAH_ROUTES = {"/lib.js": {"content_type": "application/javascript",
                          "body": "window.fixtureFillHours=function(){document.querySelector('.status').textContent='Open, Closes 5:00 pm';};\n"},
              "/logo.svg": {"content_type": SVG, "body": "<svg xmlns='http://www.w3.org/2000/svg' width='240' height='72'><rect width='240' height='72' fill='#d65d22'/></svg>"},
              "/hero.svg": {"content_type": SVG, "body": "<svg xmlns='http://www.w3.org/2000/svg' width='600' height='200'><rect width='600' height='200' fill='#1e5494'/></svg>"}}


def aah_fx(host):
    return {"files": {"index.html": aah_page(host)}, "routes": AAH_ROUTES}


THIRD = ("<!doctype html><meta charset=utf-8><title>Origin Fixture</title><h1>Origin Fixture</h1><p>This page's own code is perfect and it renders "
         "whatever happens.</p><script>var s=document.createElement('script');s.src='http://localhost:'+location.port+'/tracker.js';"
         "document.body.appendChild(s);</script>")
TRACKER = {"/tracker.js": {"content_type": "application/javascript", "body": "throw new Error(\"PROBE-TRACKER-BOOM: third-party analytics blew up\");\n"}}
OWN = ("<!doctype html><meta charset=utf-8><title>Origin Fixture</title><h1>Origin Fixture</h1><p>This page's own script throws.</p>"
       "<script src=\"app.js\"></script>")
OWN_JS = "throw new Error(\"PROBE-OWN-BOOM: the page's own code blew up\");\n"

ALWAYS_THROWS = ("<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content.</p><script>throw new Error('boot failure');</script>")
ALWAYS_FINE = "<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content that renders every time.</p>"
FIRST = ("<!doctype html><meta charset=utf-8><style>body{margin:0;background:#c33}</style><h1>RUN 1</h1><p>The run that fails.</p>"
         "<script>throw new Error('RUN 1 boot failure');</script>")
LATER = ("<!doctype html><meta charset=utf-8><style>body{margin:0;background:#36c}</style><h1>RUN 2 HEALTHY</h1><p>The run that passes.</p>")
ALTERNATING = {"routes": {"/index.html": {"body": LATER, "first_browser": {"body": FIRST}}}}


def stab(cid, fx, note, *flags, **kw):
    # C-16: a case that passes `--repeat` is P8-31's (the row that adds `--repeat` to `shoot`'s native set); the single-run control has no flag and stays P8-30's
    if "--repeat" in flags:
        return shoot(cid, "P8-31", fx, note, "repeat", *flags, **kw)
    return shoot(cid, "P8-30", fx, note, "stability", *flags, **kw)


def _build():
    # ---- prove -----------------------------------------------------------------------------------------------------------------
    prove("bt-prove-every-arm-fires-on-its-own-mutant", HEALTHY,
          "on a page whose content is its own bundle's, `prove` breaks it four ways and each arm bites: thrown-error `fail:console`, emptied-body "
          "`fail:blank`, blocked-scripts `fail:blank` proven, hidden-content proven or outranked; nothing unproven, state `proven`. The faults run "
          "in alphabetical order, so a wipe that survived into thrown-error would read `fail:blank` there (the faults-are-removed test)")
    prove("bt-prove-canvas-remount-and-inert-script-block", CANVAS,
          "on a canvas route with `--bounce`, dead-canvas is proven (`fail:remount`), and blocked-scripts is `inert` (the script is inline: "
          "`*.js` blocks nothing), which leaves the run `unverified`, never proven", "--bounce")
    prove("bt-prove-a-failing-page-is-refused", BROKEN,
          "a page that already fails (`fail:console`) is refused by name (`refused:not-passing`), its baseline carries the verdict, and exit is not 0")
    prove("bt-prove-hash-route-keeps-its-faults", HEALTHY,
          "a hash route (`/#/graph`) still gets all its faults applied (a same-document navigation would apply none): nothing unproven, `proven`",
          route="/index.html#/graph")
    prove("bt-prove-csp-blocked-fault-did-not-bite", CSP,
          "a fault a strict CSP blocked is `did-not-bite`, not iris's blindness: hidden-content is not in `unproven` and the run is `unverified`")
    prove("bt-prove-module-only-script-block-is-inert", MODULE_ONLY,
          "a page whose only script is an ES module: `*.js` matches it not, so blocked-scripts is `inert` and not in `unproven`")
    prove("bt-prove-probe-reads-the-clean-page", SPA_CANVAS,
          "a canvas that comes from the bundle: dead-canvas is NOT `inert` (the probe reads the clean page, not the previous fault's wreckage)", "--bounce")
    # ---- shoot --allow-all-hosts on two hosts ----------------------------------------------------------------------------------
    out = ["--out", "$TMP/artifacts/shot.png"]
    must = [{"path": "$TMP/artifacts/shot.png", "kind": "png", "min_size": 200, "name": "shot"}]
    shoot("bt-aah-blackhole-deletes-cross-host-assets", "P8-32", aah_fx("localhost"),
          "the default run on a page whose vendor script is on another host: `fail:console` (the page called into a script that never loaded), "
          "`blackhole` true, and the damage is invisible in `network.failures` (empty); the picture is read (a grey hero, no logo)",
          "host-policy", *out, files={"must": must})
    shoot("bt-aah-flag-lets-the-same-page-render", "P8-32", aah_fx("localhost"),
          "`--allow-all-hosts` on the same page: `pass`, `blackhole` false, `console_errors` empty, the reason says iris did NOT blackhole; the "
          "picture is read and its dominant colour differs from the default run's (the two captures are not the same picture)",
          "host-policy", "--allow-all-hosts", *out, files={"must": must})
    shoot("bt-aah-the-variable-is-the-host", "P8-32", aah_fx("127.0.0.1"),
          "the control: identical bytes with the assets on the TARGET host (127.0.0.1) pass with no flag, so the fixture is not just broken",
          "host-policy")
    shoot("bt-aah-third-party-throw-is-invisible-to-the-blackhole", "P8-32", {"files": {"index.html": THIRD}, "routes": TRACKER},
          "a page whose own code is perfect plus a tracker on another host that throws: under the blackhole it never loads, `pass` and the console "
          "is clean", "host-policy")
    shoot("bt-aah-third-party-throw-is-attributed", "P8-32", {"files": {"index.html": THIRD}, "routes": TRACKER},
          "with `--allow-all-hosts` the tracker loads and throws: `fail:console`, one `exception` event whose url is the tracker, `third_party` true, "
          "the recorded string says `third-party source` and the reason says NOT ONE of them came from the page's own origin and names localhost",
          "host-policy", "--allow-all-hosts")
    shoot("bt-aah-own-throw-is-not-blamed-on-a-third-party", "P8-32", {"files": {"index.html": OWN, "app.js": OWN_JS}},
          "the control for the case above: the page's OWN script throws, with the same flag: `third_party` false, no `third-party source` in the "
          "string, no `NOT ONE of them` in the reason", "host-policy", "--allow-all-hosts")
    # C-16: `observe --url` is P8-35's verb (the one-shot observe opens a session), so this case moved forward by name from P8-32 with its tag `host-policy`
    cli("bt-aah-observe-url-names-the-resolver-policy", "P8-35", ["observe", "--url", "$FIXTURE_URL/index.html", "--settle", "0", "--json"],
        "a one-shot `observe --url` reports the resolver policy: `blackhole` is true (`--settle 0`: a settled listing ends in this run's seconds, "
        "and the test asserts only the policy)", "host-policy", env=ENV_B, needs=["browser"],
        fixture={"files": {"index.html": "<!doctype html><title>o</title><button>Only mine</button>"}},
        expect=dict(BR, **{"stdout.session": {"rule": "bind", "name": "session"}, "stdout.pid": {"rule": "bind", "name": "pid"},
                           "stdout.deadline": {"rule": "range", "min": 1000000000}, "stdout.artifact_dir": {"rule": "bind", "name": "dir"}}), timeout_s=120)
    cli("bt-aah-unparsable-window-keeps-the-policy", "P8-32", ["shoot", "http://127.0.0.1:1/", "--json", "--window", "390-844", "--allow-all-hosts"],
        "the unparsable-window arm keeps the policy: the reason says `invalid --window`, `blackhole` false, `viewport` null and every result key is "
        "there", "host-policy")
    # ---- shoot --repeat --------------------------------------------------------------------------------------------------------
    stab("bt-stab-a-stable-failure-is-stable", {"files": {"index.html": ALWAYS_THROWS}},
         "`--repeat 3` on a page that throws every load: `fail:console`, `stability.stable` true over 3 runs, exit 1", "--repeat", "3")
    stab("bt-stab-a-stable-pass-is-stable", {"files": {"index.html": ALWAYS_FINE}},
         "`--repeat 3` on a healthy page: `pass`, stable over 3 runs, the reason says `3/3 runs agreed`, exit 0", "--repeat", "3")
    stab("bt-stab-a-single-run-claims-nothing", {"files": {"index.html": ALWAYS_FINE}},
         "an ordinary run (no `--repeat`) carries the key `stability` as null, never a missing key (the golden holds the whole key set)")
    stab("bt-stab-a-repeat-keeps-the-same-key-set", {"files": {"index.html": ALWAYS_FINE}},
         "`--repeat 2` has the same key set as a single run (the golden's keys against the single-run case's)", "--repeat", "2")
    stab("bt-stab-worst-run-and-its-own-picture", ALTERNATING,
         "a page that disagrees with itself (the first browser load throws and paints red, the next is clean and blue): the answer is the WORST "
         "run (`fail:console`, `console_errors` names RUN 1, `stable` false), and the written picture is that run's own: the PNG's dominant "
         "colour is the red of run 1, never the blue of the last", "--repeat", "2", *out, files={"must": must})
    stab("bt-stab-asking-for-one-run-still-reports-stability", {"files": {"index.html": ALWAYS_FINE}},
         "`--repeat 1` still reports stability (`runs` 1), never null at 1 and a dict at 2", "--repeat", "1")
    stab("bt-stab-an-absurd-count-is-clamped-to-the-ceiling", {"files": {"index.html": ALWAYS_FINE}},
         "`--repeat 1e9` is clamped to the ceiling (`stability.MAX_RUNS`, 50) and iris RUNS all 50: `runs` 50 and the note says `above the ceiling of 50`",
         "--repeat", "1e9", timeout_s=400)
    stab("bt-stab-a-nan-count-runs-once-and-says-so", {"files": {"index.html": ALWAYS_FINE}},
         "`--repeat nan` runs once and the note says `not a finite number`", "--repeat", "nan")


_build()

P = "prove::TestProvingAgainstARealPage::"
case(P + "every_arm_fires_on_its_own_mutant", "bt-prove-every-arm-fires-on-its-own-mutant")
case(P + "the_canvas_remount_arm_is_proved_on_a_canvas_route", "bt-prove-canvas-remount-and-inert-script-block")
case(P + "a_fault_with_nothing_to_break_is_inert_not_a_blindness", "bt-prove-canvas-remount-and-inert-script-block")
case(P + "a_page_that_does_not_pass_is_refused_rather_than_measured", "bt-prove-a-failing-page-is-refused")
case(P + "the_faults_are_removed_again", "bt-prove-every-arm-fires-on-its-own-mutant",
     note="the proof is inside one run: thrown-error reads `fail:console` after emptied-body's wipe; that is a field of the headline case's golden")
Q = "prove::TestAFaultThatNeverLandedIsNotABlindness::"
case(Q + "a_hash_route_still_gets_its_faults_applied", "bt-prove-hash-route-keeps-its-faults")
case(Q + "a_fault_a_csp_blocked_is_not_reported_as_iris_being_blind", "bt-prove-csp-blocked-fault-did-not-bite")
case(Q + "a_pattern_that_matches_nothing_is_inert_not_a_blindness", "bt-prove-module-only-script-block-is-inert")
case(Q + "a_probe_reads_the_clean_page_not_the_previous_faults_wreckage", "bt-prove-probe-reads-the-clean-page")
A = "shoot_allow_all_hosts::"
case(A + "TestTheFlagReachesChromeAndTheVerdict::the_unparsable_window_arm_keeps_the_policy", "bt-aah-unparsable-window-keeps-the-policy")
R = A + "TestTheRealBinaryOnATwoHostFixture::"
case(R + "cross_host_assets_are_DELETED_by_the_blackhole", "bt-aah-blackhole-deletes-cross-host-assets")
case(R + "the_flag_lets_the_same_page_render", "bt-aah-flag-lets-the-same-page-render")
case(R + "the_variable_is_the_HOST_and_not_the_fixture", "bt-aah-the-variable-is-the-host")
case(R + "the_two_captures_are_not_the_same_picture", "bt-aah-blackhole-deletes-cross-host-assets", "bt-aah-flag-lets-the-same-page-render",
     note="each case reads its own picture (PNG dominant colour); the two goldens differ")
T = A + "TestAThirdPartyThrowIsReportedWithItsOrigin::"
case(T + "the_blackhole_never_sees_it_at_all", "bt-aah-third-party-throw-is-invisible-to-the-blackhole")
case(T + "the_flag_makes_it_visible_AND_attributable", "bt-aah-third-party-throw-is-attributed")
case(T + "the_pages_OWN_throw_is_not_blamed_on_a_third_party", "bt-aah-own-throw-is-not-blamed-on-a-third-party")
case(A + "TestAnObservationReportsThePolicyEndToEnd::iris_observe_url_names_the_resolver_policy", "bt-aah-observe-url-names-the-resolver-policy")
S = "stability::TestRepeatingAgainstARealPage::"
case(S + "a_stable_failure_is_reported_as_stable", "bt-stab-a-stable-failure-is-stable")
case(S + "a_stable_pass_is_reported_as_stable", "bt-stab-a-stable-pass-is-stable")
case(S + "a_single_run_carries_the_key_and_claims_nothing", "bt-stab-a-single-run-claims-nothing")
case(S + "a_repeat_keeps_the_same_key_set", "bt-stab-a-repeat-keeps-the-same-key-set")
case(S + "the_returned_result_describes_the_worst_run", "bt-stab-worst-run-and-its-own-picture")
case(S + "the_written_capture_is_the_worst_runs_own_picture", "bt-stab-worst-run-and-its-own-picture",
     note="the test compares the file size to `png_bytes`; the case reads the file's own dominant colour (red, run 1's)")
case(S + "asking_for_one_run_still_reports_stability", "bt-stab-asking-for-one-run-still-reports-stability")
case(S + "an_absurd_count_is_clamped_rather_than_run", "bt-stab-an-absurd-count-is-clamped-to-the-ceiling",
     note="the ceiling is 50 and iris runs all 50 (the test asserts the note only; measured 30 s on a quiet box, so the case carries a 400 s timeout)")
case(S + "a_nan_count_runs_once_and_says_so", "bt-stab-a-nan-count-runs-once-and-says-so")
