"""P8-43: the cases `learn` owes beyond the seven the row started with, RECORDED from the frozen Python like every other.

`iris learn URL` measures a running app and PRINTS a profile stanza; with `--write` it also saves the profile as a FILE. The cases here are the crawl, the samples, the bounds and the write:

  * the crawl: the links of a page are followed (same origin only: a `file:`, `javascript:`, `view-source:`, `chrome:`, `mailto:` and another origin's link is never a route), its bounds (`--depth`,
    `--max-routes`, a seeded `--route`), a page with no links (reported, never passed over), a fragment link that shares a path with a route (ambiguous, never measured) and a seeded route that
    does (never reclassified), a file among the seeded routes (not measured, not emitted);
  * the samples: a page that paints late has a mount and a verified settle budget, a page that never stops repainting has NO mount and no budget, a canvas is counted and the route is named in
    the stanza (a STATIC page is not used where the answer depends on a mount: the frozen Python's own two runs read 16 ms and "already finished" for one, so every page that needs a mount paints late);
  * the human form: the stanza, the EVIDENCE table, the UNREACHABLE lines and the NOT MEASURED block, with the fixture's own (fixed) port;
  * `--write`: a profile file written after the measurement (read back as JSON), `--force` replacing one, a symlink at the name refused, and what a taken name says without `--force`.

The cases that hold the numbers a clock decides (a mount, the seconds a budget check watched) declare them as RANGES, never one recording; the stanza's port is masked where the fixture's port is
ephemeral, and the cases that print or write it hold a FIXED fixture port. There is no `iris_learn` MCP tool, so every case here is a CLI case.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B

OWNER = "P8-43"
HEAD = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0}</style>"
def paint(ms, text=True):
    """A page's late paint: at `ms` a block (and, with `text`, a line of text) arrives. A STATIC page is no use where the answer depends on a mount: the frozen Python's own two runs read 16 ms for one
    and "already finished" for the next. The TEXT matters twice: the settle check counts CONTENT changes (chars, nodes, elements, painted), so a block with no text is a mount the budget check cannot
    see (`budget_check.settled` false, no `settle=`), and a block with text is one it can."""
    inner = ("<p>Late text that arrives.</p>" if text else "") + '<div style="background:#204020;height:400px;width:100%"></div>'
    return "<div id=host></div><script>setTimeout(function(){document.getElementById('host').innerHTML='%s'},%d);</script>" % (inner, ms)


#: a START page paints at 700 ms (a mount near 0.7 s, a budget of 2.0) and every page it links to at 250 ms, so the worst mount (and so the route the budget is checked on) is always the start's
START = 700
SHORT_PAINT = 250
PAINT = paint(START)
QUICK = paint(SHORT_PAINT)
LATE = HEAD + "<h1>Home</h1><a href=\"/other.html\">Other</a>" + PAINT
OTHER = HEAD + "<h1>Other</h1><a href=\"/late.html\">Back</a>" + QUICK
FOREVER = HEAD + ("<h1>Busy</h1><div id=b style=\"height:400px;width:100%;background:#000\"></div><script>var on=false;setInterval(function(){on=!on;"
                  "document.getElementById('b').style.background=on?'#fff':'#000'},60);</script>")
ANCHORS = HEAD + "<h1>Sections</h1><a href=\"/anchors.html#one\">One</a><a href=\"/anchors.html#two\">Two</a><a href=\"/other.html\">Other</a>" + PAINT
NO_LINKS = HEAD + "<h1>Dead end</h1><p>Nothing to follow.</p>" + PAINT
BLOCK_ONLY = HEAD + "<h1>Block</h1>" + paint(1200, text=False)
INDEX = HEAD + "<h1>Index</h1><a href=\"/a.html\">A</a><a href=\"/b.html\">B</a><a href=\"/c.html\">C</a>" + PAINT
LEAF = HEAD + "<h1>Leaf</h1><p>A leaf page.</p>" + QUICK
LINKS = HEAD + ("<h1>Links</h1><a href=\"/ok.html\">ok</a><a href=\"file:///etc/hostname\">file</a><a href=\"javascript:void(0)\">js</a><a href=\"view-source:http://127.0.0.1:9/x\">vs</a>"
                "<a href=\"chrome://version\">chrome</a><a href=\"mailto:a@b.c\">mail</a><a href=\"http://127.0.0.1:9/elsewhere\">another origin</a>") + PAINT
BROKEN = HEAD + "<h1>Broken</h1><a href=\"/ok.html\">ok</a><a href=\"/missing.html\">missing</a>" + PAINT
CANVAS = HEAD + "<h1>Canvas</h1><canvas id=c width=300 height=200></canvas><script>var g=document.getElementById('c').getContext('2d');g.fillStyle='#a22';g.fillRect(10,10,200,100)</script>" + PAINT


#: a fixture port a case that PRINTS or WRITES the stanza holds, so its golden does not carry a number that is new on every run
PORT = 41873
BR = dict(env=ENV_B, needs=["browser"], timeout_s=300)
#: the numbers a clock decides: a mount in seconds and the seconds a budget check watched (the sampling bound of a case is `--film-seconds`)
CLOCK = {"stdout.budget_check.watched": {"rule": "range", "min": 0, "max": 30}, "stdout.evidence[*].mounts[*]": {"rule": "range", "min": 0, "max": 8},
         "stdout.evidence[*].worst_mount": {"rule": "range", "min": 0, "max": 8}}
SHORT = ["--film-seconds", "3", "--samples", "1", "--json"]


def _profile_must(path):
    return {"must": [{"kind": "json", "name": "profile", "path": path}]}


def build():
    # a case that holds a FIXED fixture port runs alone (two of them in parallel would both bind it)
    cli = lambda slug, argv, note, **kw: gsc.cli("st-cli-learn-" + slug, OWNER, ["learn"] + argv, note, "learn",
                                                 **dict(BR, **dict(kw, **({"lane": "serial"} if "port" in kw.get("fixture", {}) else {}))))
    pages = lambda d: {"files": d}

    # the crawl
    cli("the-crawl-follows-a-link-and-measures-each-route", ["$FIXTURE_URL/late.html", "--depth", "1", "--film-seconds", "3", "--samples", "1", "--json"],
        "`learn` of a page that links to a second one, depth 1: both routes are crawled, filmed and measured (the late paint of the first has a mount in the evidence, the second page never changes "
        "and has none), the routes and the stanza list both, and the settle budget is verified in a second browser",
        fixture=pages({"late.html": LATE, "other.html": OTHER}), expect=dict(CLOCK))
    cli("max-routes-bounds-the-crawl", ["$FIXTURE_URL/index.html", "--depth", "2", "--max-routes", "2"] + SHORT,
        "`learn --max-routes 2` over a page that links to three: only two routes are kept (the start and the first link), the crawl stops there, and the other two are never followed",
        fixture=pages({"index.html": INDEX, "a.html": LEAF, "b.html": LEAF, "c.html": LEAF}), expect=dict(CLOCK))
    cli("depth-zero-follows-nothing", ["$FIXTURE_URL/index.html", "--depth", "0"] + SHORT,
        "`learn --depth 0` over a page that links to three: only the start url is a route, nothing is followed and nothing is reported unreachable",
        fixture=pages({"index.html": INDEX, "a.html": LEAF, "b.html": LEAF, "c.html": LEAF}), expect=dict(CLOCK))
    cli("a-seeded-route-is-measured-without-a-link", ["$FIXTURE_URL/late.html", "--depth", "0", "--route", "/other.html"] + SHORT,
        "`learn --route /other.html --depth 0`: a route the crawl cannot find (no link is followed at depth 0) is measured because the caller named it, after the start url",
        fixture=pages({"late.html": LATE, "other.html": OTHER}), expect=dict(CLOCK))
    cli("a-page-with-no-links-is-reported", ["$FIXTURE_URL/nolinks.html", "--depth", "2"] + SHORT,
        "`learn` of a page that offers no link at all: one route, and `unreachable` says the page offered no same-origin links, so the crawl could not go on from it (never a profile that claims a "
        "one-page app without saying so)", fixture=pages({"nolinks.html": NO_LINKS}), expect=dict(CLOCK))
    cli("only-same-origin-web-links-are-routes", ["$FIXTURE_URL/links.html", "--depth", "1"] + SHORT,
        "`learn` of a page whose links are a `file:`, a `javascript:`, a `view-source:`, a `chrome:`, a `mailto:` and another origin's url beside one same-origin link: only that link is a route",
        fixture=pages({"links.html": LINKS, "ok.html": LEAF}), expect=dict(CLOCK))
    cli("a-fragment-link-on-a-known-path-is-ambiguous", ["$FIXTURE_URL/anchors.html", "--depth", "1"] + SHORT,
        "`learn` of a page whose links are two in-page anchors and one page: the anchors share a path with a route, so they are listed under `ambiguous` and never measured or emitted",
        fixture=pages({"anchors.html": ANCHORS, "other.html": OTHER}), expect=dict(CLOCK))
    cli("a-seeded-fragment-route-is-never-reclassified", ["$FIXTURE_URL/anchors.html", "--depth", "0", "--route", "/anchors.html#one"] + SHORT,
        "`learn --route /anchors.html#one`: the same fragment link, NAMED by the caller, is a route and is measured (the caller already said it is one), and `ambiguous` stays empty",
        fixture=pages({"anchors.html": ANCHORS}), expect=dict(CLOCK))
    cli("a-link-the-server-answers-404-is-still-a-route", ["$FIXTURE_URL/broken.html", "--depth", "1"] + SHORT,
        "`learn` of a page that links to a page the server answers 404: a 404 is a DOCUMENT, so the crawl follows it, films it and emits it like any route (nothing is `unreachable`; whether the page is "
        "healthy is for `verify` to judge), in the order the links were found",
        fixture=dict(pages({"broken.html": BROKEN, "ok.html": LEAF}), routes={"/missing.html": {"status": 404, "content_type": "text/html", "body": LEAF}}), expect=dict(CLOCK))
    pdf = {"/doc.pdf": {"status": 200, "content_type": "application/pdf", "body": "%PDF-1.4\n%%EOF\n"}}
    cli("a-file-among-the-seeded-routes-is-not-emitted", ["$FIXTURE_URL/late.html", "--depth", "0", "--route", "/doc.pdf", "--film-seconds", "3", "--samples", "1", "--json"],
        "`learn --route /doc.pdf` with a PDF the server serves: the start page is measured, the PDF is a navigation that produces no document, so it is `samples: 0` with a note that says download, "
        "it is not a route of the stanza (it is named under `skipped`) and `learned` still ends at exit 0", fixture=dict(pages({"late.html": LATE}), routes=pdf), expect=dict(CLOCK))

    # the samples
    cli("a-late-paint-has-a-mount-and-a-verified-budget", ["$FIXTURE_URL/late.html", "--depth", "0", "--film-seconds", "4", "--samples", "1", "--json"],
        "`learn` of a page that paints a line of text and a large block at 0.7 s and then stops: a mount near 0.7 s (a range), a budget of twice it rounded up, and the budget CHECKED in a second browser "
        "(`budget_check.settled` true) before `settle=` is printed", fixture=pages({"late.html": LATE}), expect=dict(CLOCK))
    cli("a-page-that-never-settles-has-no-mount", ["$FIXTURE_URL/forever.html", "--depth", "0", "--film-seconds", "3", "--samples", "1", "--json"],
        "`learn` of a page that repaints every 60 ms forever: NO mount (null, never a number invented for a settle budget), a note that says it is still repainting substantially, no `settle=` in the "
        "stanza, and the route is named under `skipped`", fixture=pages({"forever.html": FOREVER}), expect=dict(CLOCK))
    cli("a-canvas-route-is-named-in-the-stanza", ["$FIXTURE_URL/canvas.html", "--depth", "0"] + SHORT,
        "`learn` of a page with a canvas: the canvas is counted in the evidence and the route is listed under `canvas_routes` in the stanza",
        fixture=pages({"canvas.html": CANVAS}), expect=dict(CLOCK))
    cli("the-human-form-prints-the-stanza-and-the-evidence", ["$FIXTURE_URL/anchors.html", "--depth", "1", "--film-seconds", "3", "--samples", "1"],
        "`learn` with no `--json`: the closing line, the stanza, the EVIDENCE table (route, samples, worst mount, canvases), the notes, and the NOT MEASURED block for the ambiguous fragment links, "
        "on the fixture's own fixed port", fixture=dict(pages({"anchors.html": ANCHORS, "other.html": OTHER}), port=PORT), parse={"stdout": "text"})
    cli("the-human-form-says-no-settle-was-emitted", ["$FIXTURE_URL/block.html", "--depth", "0", "--film-seconds", "3", "--samples", "1"],
        "`learn` with no `--json` of a page whose late paint is a block with no text: the settle check counts CONTENT, so it watches the whole budget and sees nothing change, the budget is NOT emitted, "
        "and the human form says `NO settle= WAS EMITTED` with the reason (and the JSON form of the same page has `budget_check.settled` false)",
        fixture=dict(pages({"block.html": BLOCK_ONLY}), port=PORT), parse={"stdout": "text"})
    cli("a-budget-that-does-not-settle-is-not-emitted", ["$FIXTURE_URL/block.html", "--depth", "0", "--film-seconds", "3", "--samples", "1", "--json"],
        "`learn --json` of the same block-only page: a mount near 1.2 s, a budget of 3.0 that iris WATCHED fail (`budget_check.settled` false, a reason that says why), so the stanza carries no `settle=` "
        "and the closing line says `settle 0.0 (none to declare)`", fixture=pages({"block.html": BLOCK_ONLY}), expect=dict(CLOCK))
    cli("the-human-form-prints-an-unreachable-line", ["$FIXTURE_URL/nolinks.html", "--depth", "1", "--film-seconds", "3", "--samples", "1"],
        "`learn` with no `--json` over a page with no links: the UNREACHABLE line that says the page offered no same-origin links", fixture=dict(pages({"nolinks.html": NO_LINKS}), port=PORT),
        parse={"stdout": "text"})

    # --write
    prof = "$CFG/iris/profiles/zed.json"
    cli("write-saves-the-profile-file", ["$FIXTURE_URL/late.html", "--depth", "0", "--write", "--name", "zed", "--film-seconds", "4", "--samples", "1", "--json"],
        "`learn --write --name zed` after a real measurement: `profile_file.state` is `written` at mode 0600 under the config directory, and the file read back as JSON is `format`, `name`, `port`, `routes` "
        "and the `settle` the stanza carries", fixture=dict(pages({"late.html": LATE}), port=PORT), files=_profile_must(prof), expect=dict(CLOCK))
    cli("write-a-canvas-route-saves-canvas-routes", ["$FIXTURE_URL/canvas.html", "--depth", "0", "--write", "--name", "zed"] + SHORT,
        "`learn --write` over a page with a canvas: the file carries `canvas_routes` beside `routes`", fixture=dict(pages({"canvas.html": CANVAS}), port=PORT), files=_profile_must(prof), expect=dict(CLOCK))
    taken = {"files": {prof: {"json": {"format": 1, "name": "zed", "port": 39291, "routes": ["/old"]}}}, "modes": {prof: "600"}}
    cli("write-does-not-replace-a-taken-name", ["$FIXTURE_URL/other.html", "--depth", "0", "--write", "--name", "zed"] + SHORT,
        "`learn --write` after a measurement when `zed.json` is already there: the check ran BEFORE the browser, so it is `refused:profile-exists` with no measurement at all, and the file is untouched",
        fixture=dict(pages({"other.html": OTHER}), port=PORT), state=taken, files=_profile_must(prof), expect=dict(CLOCK))
    cli("force-replaces-a-taken-name", ["$FIXTURE_URL/late.html", "--depth", "0", "--write", "--force", "--name", "zed"] + SHORT,
        "`learn --write --force` when `zed.json` is already there: the file is replaced whole (the old routes are gone), written atomically at mode 0600",
        fixture=dict(pages({"late.html": LATE}), port=PORT), state=taken, files=_profile_must(prof), expect=dict(CLOCK))
    # the config directory spelt WITH a trailing slash (the harness key `config_trailing_slash`; `XDG_CONFIG_HOME` is the harness's own variable): `os.path.join` prints one `/`, no browser is needed
    # because the refusal is decided before anything is launched (review round 1, LOW-3)
    gsc.cli("st-cli-learn-write-config-dir-trailing-slash", OWNER, ["learn", "http://127.0.0.1:9/", "--json", "--write", "--name", "zed"],
            "XDG_CONFIG_HOME names the config directory WITH a trailing slash and the profile file by that name exists: `refused:profile-exists`, and the path in `profile_file.path` and `reason` has one `/` "
            "before `iris` (`os.path.join`), never two", "learn", state=taken, files=_profile_must(prof), config_trailing_slash=True)
    link = {"links": {prof: "$TMP/victim.json"}, "files": {"$TMP/victim.json": "KEEP\n"}}
    cli("write-never-writes-through-a-symlink", ["$FIXTURE_URL/late.html", "--depth", "0", "--write", "--force", "--name", "zed"] + SHORT,
        "`learn --write --force` when `zed.json` is a symlink to another file: the write is refused (`refused:write`, a symbolic link is never written through) and the file it points at is untouched",
        fixture=dict(pages({"late.html": LATE}), port=PORT), state=link, files={"must": [{"kind": "text", "name": "victim", "path": "$TMP/victim.json"}]}, expect=dict(CLOCK))
