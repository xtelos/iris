"""P8-36: the cases the acting row owes, RECORDED from the frozen Python like every other.

`act` from a shell can only answer the registry's refusal (no session is live in a CLI process, T-25), so its cases are the refusals: the same answer for a recorded name and an
unrecorded one, whichever target the caller named (a ref, a locator, `--offtree`, `--at`, a long press), in both forms. `measure --role/--name/--nth` and `look --at` are native since this
row, so each reading the Python makes of a page is held to the Rust one: a located node, two nodes of one name, an `nth`, the nearest names of a miss, a role list the CLI does not take as
one string, a locator with no role, `--nth` alone, and what sits under a point (and a point that is off the screen, and one that is not a point). The verbs themselves, the gate and the
receipt are cargo tests on the real browser (`iris-ritual/tests/act_real.rs`, `perform_golden.rs`): a one-shot process cannot hold a ref across two calls and cannot click.

`measure` is read at `--settle 1` where a MISS is the point: at `--settle 0` the listing is `observed-partial` (`PAGE NEVER HELD STILL`) and an absence over it is `unverified:locator`.
"""
import gen_security_cases as gsc
import sec_contain
from gen_security_cases import ENV_B, ENV_NB

OWNER = "P8-36"
HEAD = "<!doctype html><meta charset=utf-8><title>p</title><style>body{margin:0;font:16px sans-serif}</style>"
MEAS = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}
LOOK = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.session": {"rule": "bind", "name": "session"}, "stdout.pid": {"rule": "bind", "name": "pid"},
        "stdout.artifact_dir": {"rule": "bind", "name": "dir"}}
BUTTONS = (HEAD + "<button style='position:absolute;left:30px;top:40px;width:90px;height:30px'>Save</button><button style='position:absolute;left:30px;top:100px'>Save</button>"
           "<button style='position:absolute;left:30px;top:160px'>Save draft (3)</button><a href='#x' style='position:absolute;left:30px;top:220px'>Save draft (4)</a>"
           "<button style='position:absolute;left:300px;top:40px'>Approve</button>")
POINT = (HEAD + "<button id=b style='position:absolute;left:100px;top:100px;width:120px;height:40px'>Buy</button>"
         "<div id=card style='position:absolute;left:300px;top:100px;width:100px;height:40px;cursor:pointer' onclick='x=1'>Card</div>")


def measure(slug, files, args, note, **kw):
    gsc.cli("st-p36-measure-" + slug, OWNER, ["measure", "--url", "$FIXTURE_URL/page.html"] + args + ["--json"], note, "act-locators", env=ENV_B, needs=["browser"],
            fixture={"files": files}, expect=dict(MEAS), timeout_s=180, **kw)


def look(slug, args, note, files=None):
    gsc.cli("st-p36-look-" + slug, OWNER, ["look", "--url", "$FIXTURE_URL/page.html", "--at"] + args + ["--json"], note, "act-at", env=ENV_B, needs=["browser"],
            fixture={"files": files or {"page.html": POINT}}, expect=dict(LOOK), timeout_s=180)


def build():
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    state = {"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    fl = {"snapshot": ["$TMP"], "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]}
    sid = sec_contain.SID
    gsc.cli("st-p36-act-a-recorded-session-is-not-live-here", OWNER, ["act", "--session", sid, "--ref", "e1", "--verb", "click", "--json"],
            "a session another process holds (a record whose pid is a live stranger, not this process's CDP pipe): `refused:not-live-here` naming the verb, and the registry is read back as seeded",
            "act-verbs", state=state, stranger=True, files=fl)
    for slug, argv, what in (
            ("a-locator", ["--role", "button", "--name", "Save", "--nth", "1", "--verb", "click"], "a locator act (`--role`, `--name`, `--nth`)"),
            ("a-point", ["--at", "10,20", "--verb", "hover"], "a pixel act (`--at`)"),
            ("an-offtree-node", ["--offtree", "div.card", "--offtree-text", "Open", "--verb", "click"], "an off-tree act"),
            ("a-long-press", ["--ref", "e1", "--verb", "press", "--value", "Enter", "--hold", "0.5"], "a held key"),
            ("no-verb-and-no-target", [], "no verb and no target at all: the refusal is the session's, decided before the arguments are read")):
        gsc.cli("st-p36-act-no-such-session-" + slug, OWNER, ["act", "--session", "s404"] + argv + ["--json"],
                "%s on a session nobody recorded: `no-such-session`, whatever the target and before any argument is read" % what, "act-verbs")
    gsc.cli("st-p36-act-the-human-form-prints-the-refusal", OWNER, ["act", "--session", "s404", "--ref", "e1", "--verb", "type", "--value", "x"],
            "the human form (no `--json`): one `key   value` line per key of the step", "act-verbs", parse={"stdout": "text"})

    measure("a-locator-measures-the-node-it-names", {"page.html": BUTTONS}, ["--role", "button", "--name", "Approve", "--settle", "1"],
            "`--role button --name Approve`: the one button of that name, measured by its own box (a locator resolves into a scratch table)")
    measure("two-nodes-of-one-name-are-ambiguous", {"page.html": BUTTONS}, ["--role", "button", "--name", "Save", "--settle", "1"],
            "two buttons named Save and no `--nth`: `unverified:ambiguous`, naming each by role and position, never a guess")
    measure("nth-picks-the-second", {"page.html": BUTTONS}, ["--role", "button", "--name", "Save", "--nth", "1", "--settle", "1"],
            "`--nth 1` over the same two: the second one, measured")
    measure("a-miss-names-the-nearest", {"page.html": BUTTONS}, ["--role", "button", "--name", "Sav", "--settle", "1"],
            "`--name Sav`: nothing by that name, `fail:locator`, and the nearest names in the page's own words (a hint, never a retarget)")
    measure("a-miss-over-an-unsettled-listing-is-not-a-fail", {"page.html": BUTTONS}, ["--role", "button", "--name", "Sav", "--settle", "0"],
            "the same miss at `--settle 0`: the listing never held still, so iris cannot tell an absent node from an unlisted one: `unverified:locator`")
    measure("a-role-list-is-not-one-string", {"page.html": BUTTONS}, ["--role", "button,link", "--name", "Save"],
            "`--role button,link` is the CLI spelling of an any-of for `act`, and `measure` takes ONE role: the locator is refused by name, `unverified:locator`")
    measure("a-locator-with-no-role", {"page.html": BUTTONS}, ["--name", "Approve", "--settle", "1"],
            "`--name` with no `--role`: a locator that selects no role, so it matches nothing iris reads")
    measure("nth-alone-is-refused", {"page.html": BUTTONS}, ["--nth", "2"], "`--nth` with no role and no name names nothing to count among: `refused:target`, before any browser")
    measure("a-role-that-is-not-a-role", {"page.html": BUTTONS}, ["--role", "Not A Role", "--name", "x"], "a role is lowercase words: a locator that is no locator is refused by what is wrong with it")
    measure("a-locator-beside-a-selector", {"page.html": BUTTONS}, ["--selector", "a", "--role", "button", "--name", "Approve", "--settle", "1"],
            "a selector and a locator in one call: both are measured, the locator first, in the order refs, locator, selectors")

    look("what-is-under-a-point", ["150,120"], "`look --at 150,120`: `looked`, one box naming `button#b`, addressable, dispatching nothing")
    look("a-point-over-a-card", ["350,120"], "a point over a div with a click handler and no role: described, and NOT addressable (a locator could not name it)")
    look("a-point-off-the-screen", ["5000,5000"], "a point outside the viewport: `unverified:offscreen`, never scrolled to")
    look("not-a-point", ["1;2"], "`--at 1;2`: refused after the open as the Python does, `unverified:no-target` and the sentence naming x,y")
    look("a-point-that-is-not-whole", ["10.5,20"], "`--at 10.5,20`: whole numbers of CSS pixels only")
