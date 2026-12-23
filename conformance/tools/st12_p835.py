"""P8-35: the cases the perceiving verbs owe, RECORDED from the frozen Python like every other.

`observe`, `measure` and `look` one-shot (`--url`, `--repo`) are native since this row, so each reading the Python makes of a page is held to the Rust one here: frames and a frame
that never loaded (T-23), landmarks and every annotation a row carries, a listing the character budget cuts, the off-tree clickable count (`reach`), a page that redefines the globals
a probe reads (I-7, T-12), a selector's whole entry (styles, the clip, a scroll container, a box that is not in the viewport), a ref a one-shot never issued, a closed shadow root and a
look whose boxes are in a frame, off the capture and measured. The page-world sites, a stale `backendNodeId` (T-22) and a framed rect under zoom (T-19) are cargo tests on the real
browser (`rust/crates/iris-ritual/tests/perceive_real.rs`): a one-shot process cannot hold a ref across two calls, and a CLI case cannot move a node between two reads.

Every page is read at `--settle 0`: a watch that ends early prints the seconds it watched into the listing (`unchanged for 0.6s after watching 0.6s`), which no case may pin, and the
sampler itself is held equal by `settle_real.rs`. A listing at settle 0 says `PAGE NEVER HELD STILL`, which is the one deterministic sentence and is what these cases compare.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB

OWNER = "P8-35"
HEAD = "<!doctype html><meta charset=utf-8><title>p</title><style>body{margin:0;font:16px sans-serif}</style>"
#: the one-shot's own clock and process fields: bound or ranged, never a recorded literal
OBS = {
    "stdout.session": {"rule": "bind", "name": "session"},
    "stdout.pid": {"rule": "bind", "name": "pid"},
    "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
    "stdout.preflight.port": {"rule": "bind", "name": "port"},
    "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
    "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30},
}
MEAS = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}
#: a DOM node id is assigned by the browser and moves by one between two runs of a page that writes text from a handler (`bind-chrome-node-ids`): the cases whose listing prints three of them
#: declare the rule, so the ids are bound (the same value on every occurrence of one id) and not compared exactly
NODE_IDS = {"stdout**.backend_node_id": {"rule": "bind", "name": "node"}}
BIND_NODE_IDS = {"offtree-clickables-are-counted-and-named", "a-budget-cuts-the-listing", "a-page-that-defines-the-classes-the-probes-bind", "a-page-that-redefines-its-world",
                 "frames-and-a-frame-that-never-loaded", "innerwidth-and-arrays-move-no-reading", "landmarks-and-every-annotation"}


def observe(slug, files, note, extra=None, url="$FIXTURE_URL/page.html", env=ENV_B, **kw):
    if env is ENV_B:
        kw["needs"] = ["browser"]
    gsc.cli("st-p35-observe-" + slug, OWNER, ["observe", "--url", url, "--settle", "0"] + (extra or []) + ["--json"], note, "observe", env=env,
            fixture={"files": files}, expect=dict(OBS, **(NODE_IDS if slug in BIND_NODE_IDS else {})), timeout_s=180, **kw)


def measure(slug, files, args, note, url="$FIXTURE_URL/page.html", env=ENV_B, needs=True, **kw):
    if needs:
        kw["needs"] = ["browser"]
    gsc.cli("st-p35-measure-" + slug, OWNER, ["measure", "--url", url] + args + ["--json"], note, "measure", env=env,
            fixture={"files": files}, expect=dict(MEAS), timeout_s=180, **kw)


def look(slug, files, args, note, url="$FIXTURE_URL/page.html", **kw):
    gsc.cli("st-p35-look-" + slug, OWNER, ["look", "--url", url] + args + ["--json"], note, "look", env=ENV_B, needs=["browser"], fixture={"files": files},
            expect=dict(OBS), timeout_s=180, **kw)


#: the frames hold no control a ref could name: a ref in a frame prints the frame's id in the listing, and a frame id is not the same on two runs
FRAMES = (HEAD + "<h1>Checkout</h1><button>Top</button><iframe src='http://127.0.0.1:1/' style='width:300px;height:80px'></iframe><iframe style='width:300px;height:80px'></iframe>")
INNER = "<!doctype html><meta charset=utf-8><title>i</title><body><button>Pay now</button><a href='#x'>Terms</a></body>"
ROWS = (HEAD + "<nav aria-label='Main'><a href='/a'>Home</a><a href='/b'>Orders</a></nav><main><h1>Orders</h1><h2>Open</h2>"
        "<form><input type=text aria-label='Search' value='abc'><input type=checkbox aria-label='Remember' checked><input type=checkbox aria-label='Maybe' id=m>"
        "<button disabled>Delete</button><button aria-label=''></button><select aria-label='Sort'><option>a</option></select>"
        "<input type=range aria-label='Volume' value=7></form><details><summary>More</summary><p>hidden</p></details></main>"
        "<script>document.getElementById('m').indeterminate=true</script>")
MANY = HEAD + "<h1>Many</h1>" + "".join("<button>Button number %d with a longer name</button>" % i for i in range(30))
OFFTREE = (HEAD + "<h1>Cards</h1><button>Real</button><div id=a onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card one</div>"
           "<div style='cursor:pointer;width:200px;height:40px'>Pointer only</div><div tabindex=0 role=button onclick='y=1'>Roled</div>"
           "<a href='#'><span style='cursor:pointer'>Inside a link</span></a>")
HOSTILE = (HEAD + "<h1>Hostile</h1><button id=b>Real</button><div onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card</div>"
           "<script>Object.defineProperty(window,'innerWidth',{get:function(){return 5}});Object.defineProperty(window,'innerHeight',{get:function(){return 5}});"
           "JSON.stringify=function(){return '[]'};JSON.parse=function(){return {}};Array.prototype.push=function(){return 0};Array.prototype.map=function(){return []};"
           "Array.prototype.filter=function(){return []};Array.prototype.slice=function(){return []};Element.prototype.getBoundingClientRect=function(){return {x:0,y:0,width:0,height:0,left:0,top:0}};"
           "window.getComputedStyle=function(){return {}};Object.defineProperty(Node.prototype,'parentNode',{get:function(){return null}});"
           "Object.defineProperty(Node.prototype,'nodeType',{get:function(){return 0}});Document.prototype.querySelectorAll=function(){return []};"
           "Event.prototype.composedPath=function(){return []};</script>")
#: `JSON.stringify` is left alone here: the ONE page-world read (which elements hold a click handler) answers through it, and a page that breaks it makes that reading unread (`null`), never clean
THREE = (HEAD + "<h1>Hostile</h1><button id=b>Real</button><div onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card</div>"
         "<script>Object.defineProperty(window,'innerWidth',{get:function(){return 5}});Object.defineProperty(window,'innerHeight',{get:function(){return 5}});"
         "Array.prototype.push=function(){return 0};Array.prototype.map=function(){return []};"
         "Array.prototype.filter=function(){return []};Array.prototype.slice=function(){return []};</script>")
THREE_MEASURED = (HEAD + "<h1>Hostile</h1><button id=b style='margin-left:30px'>Real</button><script>Object.defineProperty(window,'innerWidth',{get:function(){return 5}});"
                  "Object.defineProperty(window,'innerHeight',{get:function(){return 5}});Object.defineProperty(window,'devicePixelRatio',{get:function(){return 9}});"
                  "JSON.stringify=function(){return '[]'};JSON.parse=function(){return {}};Array.prototype.push=function(){return 0};Array.prototype.map=function(){return []};"
                  "Element.prototype.getBoundingClientRect=function(){return {x:0,y:0,width:0,height:0,left:0,top:0}};window.getComputedStyle=function(){return {}};</script>")
CLASSES = (HEAD + "<h1>Classes</h1><button>Real</button><div onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card</div>"
           "<script>class Element{};class Node{};class Document{};class HTMLElement{};function Event(){}</script>")
MEASURED = (HEAD + "<h1>Measure</h1><button id=go class='primary big' style='color:rgb(10,20,30)'>Go</button><div id=gone style='display:none'>x</div>"
            "<div id=clip style='width:100px;height:40px;overflow:hidden'><div id=inner style='width:300px;height:20px;background:#ccc'>wide inner</div></div>"
            "<div id=scroller style='width:150px;height:60px;overflow:auto'><div id=deep style='height:200px;margin-top:100px'>deep</div></div>"
            "<div id=below style='position:absolute;left:10px;top:2000px;width:50px;height:20px'>below</div><p id=hid style='visibility:hidden'>hidden</p>")
TWENTY5 = HEAD + "".join("<i class=n>%d</i>" % i for i in range(25))
SHADOW = (HEAD + "<h1>Shadow</h1><div id=host></div><div id=open></div>"
          "<script>var c=document.getElementById('host').attachShadow({mode:'closed'});c.innerHTML='<button class=zz>In closed</button>';"
          "var o=document.getElementById('open').attachShadow({mode:'open'});o.innerHTML='<button class=zz>In open</button>';</script>")
LOOKED = (HEAD + "<h1>Look</h1><button style='position:absolute;left:20px;top:100px;width:120px;height:40px'>Pay now</button>"
          "<a href='#' style='position:absolute;left:300px;top:120px'>Terms</a><button style='position:absolute;left:20px;top:2400px'>Far below</button>"
          "<iframe src='/inner.html' style='position:absolute;left:400px;top:300px;width:300px;height:100px'></iframe>")


#: `tests/test_reach.py`'s two pages (a category picker, reduced, and the same page with the attribute pair that fixes it), observed at the DEFAULT settle as the test does: the fixed twin is the
#: one `observed` page here, so it also holds the settled path (`settled: true`, the seconds at the end of the listing, which `settle-seconds-in-cli-listing` masks and nothing else).
REACH_BASE = ("<!doctype html><meta charset=utf-8><title>Reach</title><style>body{margin:0;font:16px sans-serif}.card{width:200px;height:90px;cursor:pointer;background:#eee}</style>")
CARD_SHAPE = (REACH_BASE + """
<h1>Who gets the order?</h1>
<div class="card card-outlined" onclick="pick('gift')">Gift boxes</div>
<div class="card card-item" onclick="pick('desk')">Stationery</div>
<a class="card" href="/home-office">Home Office</a>""")
CARD_SHAPE_FIXED = (REACH_BASE + """
<h1>Who gets the order?</h1>
<div class="card card-outlined" role="button" tabindex="0"
     onclick="pick('gift')">Gift boxes</div>
<div class="card card-item" role="button" tabindex="0"
     onclick="pick('desk')">Stationery</div>
<a class="card" href="/home-office">Home Office</a>""")


def build():
    for slug, page, note in (
            ("div-cards-are-not-observed", CARD_SHAPE, "owed from `tests.test_reach` (P8-30's ledger, C-16): a picker page, reduced: two cards with a click handler and no role, one built as a link: "
                                                             "`observed-partial`, `offtree_clickable` 2, the sentence `carry no role, tabindex or href` in the reason AND the listing, beside `omitted: 0`"),
            ("the-fixed-twin-is-observed", CARD_SHAPE_FIXED, "owed from `tests.test_reach` (P8-30's ledger, C-16): the same page with `role=button tabindex=0` on the two cards: `observed`, `offtree_clickable` 0, "
                                                           "no off-tree sentence, and the three cards ARE in the listing (the other half of what the app fix buys)")):
        # the div-card page is `observed-partial` at any settle, and a PARTIAL listing prints the seconds it watched where nothing masks them: it is read at `--settle 0`; the twin is `observed`
        gsc.cli("st-p35-observe-" + slug, OWNER, ["observe", "--url", "$FIXTURE_URL/page.html"] + (["--settle", "0"] if page is CARD_SHAPE else []) + ["--json"], note, "observe", env=ENV_B, needs=["browser"], fixture={"files": {"page.html": page}},
                expect=dict(OBS, **NODE_IDS), timeout_s=180)
    observe("frames-and-a-frame-that-never-loaded", {"page.html": FRAMES},
            "a page with a button, a frame whose host refuses the connection (it never loads a document: `chrome-error://`, NAMED in `frames_unread`) and a frame with no document (counted `frames_empty`, "
            "not partial by itself): T-23, `getFullAXTree` per frame. A control INSIDE a frame is held by `perceive_real.rs` (its listing prints the frame's id, which is new on every run)")
    observe("landmarks-and-every-annotation", {"page.html": ROWS},
            "a navigation with two links, a main, two headings, a form holding a text box with a value, a checked and a mixed checkbox, a disabled button, a nameless button, a combobox and a slider, and a "
            "collapsed `<details>`: the `[ctx]` rows, `value=`, `disabled`, `checked`, `checked=mixed`, `(no accessible name)` and the disclosure triangle")
    observe("a-budget-cuts-the-listing", {"page.html": MANY}, "thirty buttons at `--budget 400`: the listing stops at the first row that does not fit, says so, and the state is `observed-partial` naming the omitted rows",
            extra=["--budget", "400"])
    observe("a-budget-of-zero-lists-nothing", {"page.html": MANY}, "`--budget 0` is a request and not `unset`: every row is omitted and counted", extra=["--budget", "0"])
    observe("offtree-clickables-are-counted-and-named", {"page.html": OFFTREE},
            "a div with an `onclick`, a pointer-only div, a roled div and a span inside a link: the ones with no role are counted with how they were found and named in the listing, the roled one and the "
            "wrapped one are not; `observed-partial`")
    observe("a-page-that-redefines-its-world", {"page.html": HOSTILE},
            "a page that redefines `innerWidth`, `JSON`, `Array.prototype` AND the DOM prototypes the page-world hand-off walks (`Node.prototype.parentNode`, `nodeType`, `Document.prototype.querySelectorAll`): the "
            "listing (isolated world) is the page's own, and the one reading that needs the page's world cannot be taken, so the off-tree count is `null` (iris could not read it), never zero")
    observe("innerwidth-and-arrays-move-no-reading", {"page.html": THREE},
            "a page that redefines `innerWidth`, `innerHeight` and `Array.prototype.push`/`map`/`filter`/`slice`: every reading is taken in the isolated world, so the listing and the off-tree count (1) "
            "equal those of the same page without the script (the hostile fixture of the row; `perceive_real.rs` holds the twin against a clean page)")
    observe("a-page-that-defines-the-classes-the-probes-bind", {"page.html": CLASSES},
            "a page whose own script defines top-level `class Element {}`, `class Node {}`, `class Document {}` and `function Event(){}` (C-10 HIGH): the page-world hand-off reads nothing through them, "
            "and the off-tree clickable is still counted")
    observe("a-server-that-is-down-is-unreachable", {"page.html": HEAD}, "`observe --url` on a port nothing listens on: `unreachable`, the policy keys still present", url="http://127.0.0.1:9/")
    observe("a-scheme-that-is-not-allowed-is-refused", {"page.html": HEAD}, "`observe --url javascript:` is never opened: `refused:scheme`, nothing is launched", url="javascript:alert(1)", env=ENV_NB)

    measure("a-selector-with-styles", {"page.html": MEASURED}, ["--selector", "#go", "--style", "color", "--style", "display", "--style=--no-such-var"],
            "one button with two computed styles and a custom property nobody set (`style_unknown`): rect in the viewport's CSS pixels, quads, fractions, `visible`, `in_viewport`, the clip")
    measure("hidden-clipped-scrolled-and-offscreen", {"page.html": MEASURED},
            ["--selector", "#gone", "--selector", "#inner", "--selector", "#deep", "--selector", "#below", "--selector", "#hid"],
            "five elements: `display:none` (no box), one cut by `overflow:hidden` (`clipped`), one in a scroll container (`scroll.container`), one below the fold (`in_viewport: false`) and a `visibility:hidden` "
            "paragraph (a box that is not visible): the top state follows the first that is not `measured`")
    measure("a-selector-that-matches-nothing", {"page.html": MEASURED}, ["--selector", "#nope"], "a selector with no match in the document or its roots: `fail:locator`")
    measure("a-selector-that-matches-more-than-twenty", {"page.html": TWENTY5}, ["--selector", "i.n"], "twenty-five matches: only the first twenty are measured and the last says so")
    measure("a-closed-shadow-root-is-searched", {"page.html": SHADOW}, ["--selector", "button.zz"],
            "a selector over a page holding an open and a closed shadow root: both buttons are found, and `closed_roots` counts what was read")
    measure("a-page-that-redefines-its-world", {"page.html": THREE_MEASURED}, ["--selector", "#b"],
            "a page that redefines `innerWidth`, `devicePixelRatio`, `JSON`, `Array.prototype`, `getBoundingClientRect` and `getComputedStyle`: the rect, the viewport and the dpr are the browser's (the "
            "layout's own quads and the isolated world's reads), as on a clean page (I-7, T-12)")
    measure("a-ref-a-one-shot-never-issued", {"page.html": MEASURED}, ["--ref", "e1"], "`--ref e1` in a one-shot: the table is empty, so the ref is one iris never issued: `unverified:stale-ref`")
    measure("a-style-name-that-is-not-a-property", {"page.html": MEASURED}, ["--selector", "#go", "--style", "Color"], "a style name outside `[a-z-]`: `refused:target` before any browser is touched",
            env=ENV_NB, needs=False)
    measure("no-target-is-refused", {"page.html": MEASURED}, [], "no ref, selector or locator: `refused:target` before any browser is touched", env=ENV_NB, needs=False)
    measure("too-many-refs-is-refused", {"page.html": MEASURED}, sum([["--ref", "e%d" % i] for i in range(1, 18)], []), "seventeen refs: `refused:target`, at most sixteen",
            env=ENV_NB, needs=False)

    look("boxes-a-frame-and-the-far-below", {"page.html": LOOKED, "inner.html": INNER}, [],
         "a capture with two boxed controls, one ref below the captured viewport (counted `outside_the_capture`) and two in a frame (counted `in_a_frame`, never boxed): the counts, the legend and the "
         "boxes in CSS pixels")
    look("a-grid-of-three-is-refused", {"page.html": LOOKED, "inner.html": INNER}, ["--grid", "3"], "`--grid 3` is below the smallest grid iris draws: `unverified:no-target`, decided after the read as the Python does")
    look("a-finer-grid-and-a-smaller-budget", {"page.html": LOOKED, "inner.html": INNER}, ["--grid", "50", "--budget", "200"],
         "a 50 px grid and a budget that cuts the listing: the legend names the observation behind the refs")
