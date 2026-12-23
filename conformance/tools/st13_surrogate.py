"""P8-35 fix round: the pages a lone surrogate reaches a reading through, RECORDED from the frozen Python like every other case.

A page's text is cut at a UTF-16 unit by the probes themselves (`alt.slice(0, 40)`, `own.slice(0, 40)`, the clipping name at 200), so an emoji that straddles the cut leaves a LONE HIGH
SURROGATE in the probe's `JSON.stringify` output, which writes it as the six characters `\\ud83c` inside the string. The Python's `json.loads` reads that into a `str`; the first Rust port
decoded every probe's answer strictly, so the reading failed, read as `None`, and the check never fired: a broken image the Python calls `fail:images` and a covered button it calls
`unverified:occluded` were a `pass` through the native `shoot`. A page can also put a lone surrogate in an id or a class (`irisDescribe` carries it with no cut at all).

Each case is one page and the verdict the Python gave it. They are owned by the row that owns the check (P8-29 the page checks, P8-28 the console, P8-30 the frame survey) and
use that row's own tag, so each is replayed with its row.

Measured to carry no page text a surrogate can reach, so no case: the a11y findings (a node id and a role), a hover rule (a stylesheet a script wrote with a lone surrogate in a selector loses the
rule in the CSS parser: the recorded `hover` reading was the clean rule alone), a frame's `src` and a document url (`new URL` percent-encodes it), and a broken image's `src`.

The last four groups are the other findings of the same review (P8-35 round 1, review LOW 2 to 4), kept beside the first because they are cases of the same fix round: caller text holding
U+10FFFF (owner P8-35, `measure` and `observe`), `look --session` beside a sandbox name or the remote host (owner P8-39, tag `signin`, stamped `python`), and `measure --dpr` of 0 and -2 (owner P8-35).
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB
import neutral

HEAD = "<!doctype html><meta charset=utf-8><title>p</title><style>body{margin:0;font:16px sans-serif}</style>"
#: 39 units of text, so the 40th is the HIGH half of the next astral character and the cut at 40 leaves it alone
A39 = "a" * 39
PARTY = "\U0001F389"
CARD = "\U0001F4B3"
#: a lone high surrogate set by a script (`String.fromCharCode`), for the readings that carry an id or a class with no cut at all
LONE_ID = "<script>document.getElementById('x').id='x'+String.fromCharCode(0xd83c)</script>"

#: the fields a `shoot` result carries that are this run's own (the same set the checks cases of P8-29 declare)
SHOOT_EXPECT = {
    "stdout**.backend_node_id": {"rule": "bind", "name": "node"},
    "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30},
    "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
    "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000},
    "stdout.elapsed": {"rule": "range", "min": 0},
    "stdout.png_bytes": {"rule": "range", "min": 57},
    "stdout.preflight.port": {"rule": "bind", "name": "port"},
}


def shoot(slug, owner, tag, files, note, extra=None, window="1000x700"):
    gsc.cli("st-sur-" + slug, owner, ["shoot", "$FIXTURE_URL/page.html", "--json", "--window", window] + (extra or []), note, tag, env=ENV_B,
            fixture={"files": files}, expect=dict(SHOOT_EXPECT), needs=["browser"], timeout_s=180)


def build():
    cut = " (an emoji across the 40-unit cut leaves a lone high surrogate in the probe's JSON)"
    shoot("images-alt-cut", "P8-29", "checks", {"page.html": HEAD + "<h1>Gallery</h1><img src='data:image/png;base64,AAAA' alt='%s%s' width=100 height=50>" % (A39, PARTY)},
          "a broken image whose alt is 39 `a` and an emoji: the Python reads `fail:images`" + cut)
    shoot("occluded-label-cut", "P8-29", "checks", {"page.html": HEAD + "<button style='position:absolute;left:10px;top:10px'>%s%s</button>"
                                                    "<div style='position:fixed;left:0;top:0;width:100%%;height:60px;background:#333;color:#fff'>Banner</div>" % (A39, CARD)},
          "a button labelled 39 `a` and an emoji under a fixed banner: the Python reads the occluded arm" + cut)
    shoot("contrast-text-cut", "P8-29", "checks", {"page.html": HEAD + "<p style='color:#cccccc;background:#fff;padding:8px'>%s%s faint</p>" % (A39, PARTY)},
          "a light grey paragraph whose own text is 39 `a` and an emoji: the Python reads the contrast arm and prints the text it cut" + cut)
    shoot("overflow-culprit-cut", "P8-29", "checks", {"page.html": HEAD + "<div style='width:3000px;height:30px;background:#eee'>%s%s wide</div>" % (A39, PARTY)},
          "a 3000px element whose text is 39 `a` and an emoji, in a 1000px window: the Python names it a culprit of the sideways scroll" + cut)
    shoot("offscreen-text-cut", "P8-29", "checks", {"page.html": HEAD + "<p>shown</p><div style='position:absolute;left:-3000px;top:10px;width:200px'>%s%s hidden</div>" % (A39, PARTY)},
          "text at `left:-3000px` whose own text is 39 `a` and an emoji: the Python's `offscreen` reading names it" + cut)
    shoot("occluded-id-lone", "P8-29", "checks", {"page.html": HEAD + "<button id=x style='position:absolute;left:10px;top:10px'>Pay</button>"
                                                  "<div style='position:fixed;left:0;top:0;width:100%;height:60px;background:#333;color:#fff'>Banner</div>" + LONE_ID},
          "a covered button whose id a script set to `x` and a lone high surrogate: the occluded arm names it `button#x` and the surrogate")
    shoot("overflow-id-lone", "P8-29", "checks", {"page.html": HEAD + "<div id=x style='width:3000px;height:30px;background:#eee'>wide</div>" + LONE_ID},
          "a 3000px element whose id a script set to `x` and a lone high surrogate, in a 1000px window: the culprit's description carries it")
    shoot("clipping-name-lone", "P8-29", "checks", {"page.html": HEAD + "<div style='width:100px;height:30px;overflow:hidden;white-space:nowrap'>"
                                                    "<span style='display:inline-block;width:400px'>spacer</span><button id=x>Pay</button></div>"
                                                    "<script>document.getElementById('x').setAttribute('aria-label','Pay'+String.fromCharCode(0xd83c))</script>"},
          "a button a script labelled `Pay` and a lone high surrogate, pushed past the edge of a box that clips it: the Python's `clipping` reading holds the example with the name it read")
    shoot("console-lone-surrogate", "P8-28", "console", {"page.html": HEAD + "<h1>c</h1><script>console.error('x'.repeat(39) + String.fromCharCode(0xd83c))</script>"},
          "a console error whose text ends in a lone high surrogate: the CDP event carries it and the arm reports it")
    shoot("frame-contrast-text-cut", "P8-30", "frames", {"page.html": HEAD + "<h1>Outer</h1><iframe src='/inner.html' style='width:400px;height:200px'></iframe>",
                                                         "inner.html": HEAD + "<p style='color:#cccccc;background:#fff;padding:8px'>%s%s faint</p>" % (A39, PARTY)},
          "a same-origin frame holding a light grey paragraph whose own text is 39 `a` and an emoji: the frame's contrast harvest" + cut)
    shoot("frame-occluded-label-cut", "P8-30", "frames", {"page.html": HEAD + "<h1>Outer</h1><iframe src='/inner.html' style='width:400px;height:200px'></iframe>",
                                                          "inner.html": HEAD + "<button style='position:absolute;left:10px;top:10px'>%s%s</button>"
                                                          "<div style='position:fixed;left:0;top:0;width:100%%;height:60px;background:#333;color:#fff'>Banner</div>" % (A39, CARD)},
          "a same-origin frame holding a button labelled 39 `a` and an emoji under the frame's own banner" + cut)

    # CALLER text is not stand-in encoded: argv holding a real U+10FFFF then a plane-15 character is two real characters, and the escapes must not read it as a lone surrogate (review LOW 2)
    reserved = "\U0010ffff\U000f0000"
    gsc.cli("st-sur-argv-style-name-with-the-marker", "P8-35", ["measure", "--url", "http://127.0.0.1:1/", "--style", reserved, "--json"],
            "caller text that is not stand-in encoded: a style name of U+10FFFF then U+F0000 is two real characters, and the reason spells them `\\x10ffff\\xf0000` (the first port printed `\\xd800`)",
            "measure", env=ENV_NB, expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=60)
    gsc.cli("st-sur-argv-url-with-the-marker", "P8-35", ["observe", "--url", "javascript:" + reserved, "--json"],
            "the url a refusal echoes is caller text too: U+10FFFF then U+F0000 is written `\\udbff\\udfff\\udb80\\udc00` in the JSON, never `\\ud800`",
            "observe", env=ENV_NB, timeout_s=60, expect={
                "stdout.session": {"rule": "bind", "name": "session"}, "stdout.pid": {"rule": "bind", "name": "pid"}, "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
                "stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
                "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}})

    # P8-35 round 2 (review LOW 1): a url or a path in argv holds ONE real U+10FFFF (a noncharacter, not a pair): it is dialled and opened as typed, and printed as the Python prints it.
    # The first round encoded the whole argv at the door, so the preflight counted two characters and `--out` was written under a name that was not the one reported.
    nonchar = "\U0010ffff"
    gsc.cli("st-sur-argv-url-one-noncharacter-reason", "P8-29", ["shoot", "http://127.0.0.1:1/a" + nonchar + ".html", "--json"],
            "a url with one real U+10FFFF: the preflight reports ONE character (`character '\\U0010ffff' in position 6`), not the two a doubled encoding would count (`characters in position 6-7`)",
            "checks", env=ENV_B, expect={"stdout**.elapsed": {"rule": "range", "min": 0}, "stdout.preflight.port": {"rule": "bind", "name": "port"}}, needs=["browser"], timeout_s=180)
    gsc.cli("st-sur-argv-out-path-one-noncharacter", "P8-29", ["shoot", "$FIXTURE_URL/page.html", "--json", "--window", "1000x700", "--outside-root", "--out", "$OUT/a" + nonchar + ".png"],
            "`--out` holding one real U+10FFFF is written under that name and reported under that name (one file `a` + U+10FFFF + `.png`, never the doubled name)",
            "checks", env=ENV_B, fixture={"files": {"page.html": HEAD + "<h1>Out</h1>"}}, files={"tree": ["$OUT"]},
            expect=dict(SHOOT_EXPECT), needs=["browser"], timeout_s=180)

    # the other verbs whose answer ECHOES an argv string: raw argv reaches every use, so each echo encodes at the print (U+10FFFF then U+F0000 is `\\udbff\\udfff\\udb80\\udc00` in JSON, and
    # a `repr` or an escape spells it `\\U0010ffff\\U000f0000` or `\\x10ffff\\xf0000`, never `\\ud800`). All decided before a browser is built.
    for slug, owner, tag, argv, what in (
            ("observe-session", "P8-35", "observe", ["observe", "--session", "s" + reserved, "--json"], "the session an `observe` of a name nobody recorded echoes"),
            ("measure-session", "P8-35", "measure", ["measure", "--session", "s" + reserved, "--selector", "h1", "--json"], "the session a `measure` of a name nobody recorded echoes"),
            ("snap-session", "P8-33", "snap", ["snap", "--session", "s" + reserved, "--json"], "the session a `snap` of a name nobody recorded echoes"),
            ("session-close-id", "P8-34", "session-open-close", ["session", "close", "s" + reserved, "--json"], "the id a `session close` refuses by shape, in the reason"),
            ("session-open-url", "P8-34", "session-open-close", ["session", "open", "--url", "javascript:" + reserved, "--json"], "the url a `session open` refuses by scheme"),
            ("serve-repo", "P8-32", "serve", ["serve", "r" + reserved, "--json"], "the repo a `serve` of an unknown name echoes, in the key and in the `repr` of the reason"),
            ("profiles-repo", "P8-22", "profiles", ["profiles", "--repo", "r" + reserved, "--json"], "the repo a `profiles --repo` of an unknown name echoes, in the key and in the `repr` of the reason"),
            ("flow-validate-path", "P8-22", "flow-validate", ["flow", "validate", "/nonexistent/" + reserved, "--json"], "the path a `flow validate` of a file that is not there echoes, and the `repr` of it in the OS error")):
        gsc.cli("st-sur-argv-echo-" + slug, owner, argv, "caller text is encoded where it is printed and nowhere else: " + what, tag, env=ENV_NB, timeout_s=60)

    # P8-35 round 2 (review LOW 2): a baseline the FROZEN PYTHON recorded under a name that held a lone surrogate (an argv byte that is not UTF-8) has `"name": "a\\udcff"` in its sidecar, because
    # `json.dumps` writes the escape. The Python reads it back; the first port's strict reader said "there is no baseline" and then refused to replace it. The sidecar is seeded, the PNG is its
    # eight signature bytes. Only the RE-RECORD is a conformance case: a COMPARE of a Python-recorded sidecar is `unverified:baseline-env` naming `iris_version` until Q-2 is ruled (the Python's own
    # answer is `visual-match`), so its case could never be equal; `iris-ritual/tests/baseline_real.rs` holds the compare.
    sidecar = ('{"name": "a\\udcff", "environment": {"iris_version": "0.3.0.dev0", "browser_build": null, "viewport": [1280, 800], "dpr": 1, "swiftshader": true, "os": "Plan9", "applied": "launch"}, "bytes": 1}')
    page = HEAD + "<h1>Baseline</h1><p>Real text, so the capture clears the blank floor.</p>"
    seeded = {"files": {"$EXT/vis/a_.json": sidecar, "$EXT/vis/a_.png": {"base64": "iVBORw0KGgo="}}}
    gsc.cli("st-sur-baseline-record-over-a-sidecar-with-a-lone-surrogate-name", "P8-33", ["baseline", "record", "a_", "--url", "$FIXTURE_URL/page.html", "--dir", "$EXT/vis", "--outside-root", "--json"],
            "a sidecar the Python wrote with `\\udcff` in its name is an artifact iris wrote: a deliberate re-record replaces it (`recorded`), never `refused:out` (\"not an artifact iris wrote\")",
            "baseline", env=ENV_B, state=seeded, fixture={"files": {"page.html": page}}, files={"tree": ["$EXT/vis"]},
            expect={"stdout.session": {"rule": "bind", "name": "session"}}, needs=["browser"], timeout_s=180)

    # review LOW 3: `look --session` beside a sandbox name or the remote host is the Python's `refused:sandbox`. Owned by P8-39 (tag `signin`), like every sandbox refusal the front hands over
    # from argv (`bt-sbx-refuse-observe`): stamped `python` until that row ports the pinned run
    gsc.cli("st-sur-look-session-beside-a-sandbox-name", "P8-39", ["look", "--session", "s1", "--repo", "remote-demo@p5", "--route", "/x", "--json"],
            "`look` takes its targets as a set that is not exclusive: a session beside a sandbox name is `refused:sandbox` (the Python's `run_verb` resolves the name before `cmd_look` looks for the session), never `no-such-session`",
            "signin", env=ENV_NB, state=neutral.with_remote())
    gsc.cli("st-sur-look-session-beside-the-dev-host", "P8-39", ["look", "--session", "s1", "--url", "https://remote-demo.example.test:8443/signin/", "--json"],
            "a session beside a url on the shared remote host's name is `refused:sandbox` too (the port is a sandbox origin), never `no-such-session`; nothing is dialled",
            "signin", env=ENV_NB, state=neutral.with_remote())

    # review LOW 4: `measure --dpr` is a bare `int` in the frozen CLI (no range, unlike observe and look): the ratio is launched as given and the answer reports the one the browser holds
    page = HEAD + "<h1>Measure</h1><button id=b style='margin-left:30px'>Go</button>"
    for slug, flag, what in (("zero", "0", "a ratio of 0"), ("negative", "-2", "a negative ratio")):
        gsc.cli("st-sur-measure-dpr-" + slug, "P8-35", ["measure", "--url", "$FIXTURE_URL/page.html", "--selector", "#b", "--dpr=" + flag, "--json"],
                "`measure --dpr` with %s: launched as given and not clamped to 1, and the `dpr` the answer reports is the browser's own (0.5 on this Chrome), which a caller multiplies a CSS rect by" % what,
                "measure", env=ENV_B, fixture={"files": {"page.html": page}}, expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, needs=["browser"], timeout_s=180)
