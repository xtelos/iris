"""P8-34: the cases a held session owes, RECORDED from the frozen Python like every other.

A held session is real only inside the process that holds it (T-25), so a CLI case can say two things about one: what `session open` ANSWERS (a held open, `--keep-open`, prints
`opened` once and its process ends, which is the one document a case can parse), and what ANOTHER process lists of the registry. The facts that live inside a held session (its record, its
live handle, `require_live`, the lease) are held by cargo tests on the real browser (`rust/crates/iris-ritual/tests/sessions_real.rs`) and by the two-process interop
(`rust/crates/iris/tests/session_interop.rs`); `st6_verb_pending.DROPS` names which holds which of the eight verb-shaped tests this row owed.

  * the OPEN RESULT of a held session (`--keep-open --json`): the policy it says it was opened under (a listed host widens the resolver rule and says so, `--allow-all-hosts` wins and
    says the list is moot, the default names no widening), the dialog it raised while it loaded (an `alert` is dismissed and said, a `confirm` is HELD: `dialog_open`), where the document
    landed (`moved`, with the note, or none), the owner tag, a device read back.
  * `sessions` over a registry record the Rust port HOLDS (the stranger's true pid, group, exe and start time, but the profile directory is not a real directory this user owns): the frozen
    Python confirms and lists it, so `count` and the row are the Python's (owed from P8-17). The Rust lists it and never acts on it. The sibling that the Python of the C-10 change makes expressible, a
    REAL directory with a stranger whose command line does not name it, needs that branch's harness key `stranger_user_data_dir` and is not on this one: it is a cargo test instead
    (`rust/crates/iris-state/tests/held_records.rs`, which already holds the command-line half) and `sessions_real.rs`.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB

OWNER = "P8-34"
PAGE = "<!doctype html><meta charset=utf-8><title>held</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
ALERT = "<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><p>Real content that renders every time.</p><script>alert('hello from the page');</script>"
CONFIRM = "<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><script>window.answer = confirm('Delete everything?');</script>"
#: the open result's own clock and process fields: bound or ranged, never a recorded literal
OPEN_RULES = {
    "stdout.pid": {"rule": "bind", "name": "pid"},
    "stdout.session": {"rule": "bind", "name": "session"},
    "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
    "stdout.deadline": {"rule": "range", "min": 1000000000},
}
FIXTURE = {"files": {"index.html": PAGE, "alert.html": ALERT, "confirm.html": CONFIRM}}


def held(slug, extra, note, url="$FIXTURE_URL/index.html", fixture=None, **kw):
    """A held open (`--keep-open`): one `opened` document, the process ends, the browser dies with it."""
    gsc.cli("st-c34-keep-open-" + slug, OWNER, ["session", "open", "--url", url] + extra + ["--keep-open", "--json"], note, "session-open-close", env=ENV_B,
            needs=["browser"], fixture=fixture or FIXTURE, expect=dict(OPEN_RULES), timeout_s=240, **kw)


def build():
    held("the-default-names-no-widening", [], "a held open with no host list: `allow_hosts` is `[]`, `isolation: default`, the resolver rule excludes only the page's own host, the reason names no widening")
    held("allow-host-widens-and-says-so", ["--allow-host", "localhost", "--allow-internal-hosts"],
         "a held open that names a host: the blackhole stays on and the host resolves (`EXCLUDE localhost`), `allow_hosts` is `[localhost]`, `isolation: widened-to-internal`, and the reason says WIDENED")
    held("allow-all-hosts-wins-and-says-moot", ["--allow-all-hosts", "--allow-host", "localhost", "--allow-internal-hosts"],
         "`--allow-all-hosts` beside a host list: the blackhole is off (`blackhole: false`, no resolver rule) and the reason says the list was moot")
    held("an-alert-on-load-is-dismissed-and-said", [], "a page that raises `alert` while it loads: the held open is `opened`, the alert was dismissed, and the reason says the page opened it and iris dismissed it",
         url="$FIXTURE_URL/alert.html")
    held("a-confirm-on-load-is-held-and-named", [], "a page that raises `confirm` while it loads: the held open is `opened` with `dialog_open` naming it (a held session never answers a confirm for itself), `moved` unknown (null)",
         url="$FIXTURE_URL/confirm.html")
    held("the-owner-tag-rides-the-open", ["--owner", "agent_1"], "a held open with `--owner agent_1`: the result carries `owner: agent_1`")
    held("a-device-is-read-back", ["--device", "iphone-se"], "a held open as a phone: the `device` block reads back (`read_back: true`) before the session is recorded, at the device's own window")
    # where the document landed: the redirect fixture answers /app with a server redirect to /login.html
    held("a-redirect-carries-moved-and-the-note", [], "a held open on a route a server redirected to a sign-in path: `moved` is `{asked, ended}` and the reason says the session is on the page it ended on",
         url="$FIXTURE_URL/app", fixture={"server": "redirect"})
    held("where-it-was-asked-carries-no-moved", [], "a held open where it was asked: `moved` is null and the reason carries no note", url="$FIXTURE_URL/index.html")

    # a registry record the Rust port HOLDS, listed by both (owed from P8-17): the sleep copy named chrome-headless-shell is the stranger, its true identity recorded
    def record(udd, **over):
        rec = {"pid": "@PID@", "pgid": "@PGID@", "exe": "$STRANGER_EXE", "starttime": "@START@", "url": "http://localhost:1/", "user_data_dir": udd,
               "artifact_dir": "$TMP/artifacts/s4242", "opened_at": 1.0, "deadline": 9999999999.0, "ttl": 600, "blackhole": True, "holder": None}
        rec.update(over)
        text = json.dumps({"boot_id": "$BOOT_ID", "sessions": {"s4242": rec}}, indent=1, sort_keys=True)
        for marker, ph in (("@PID@", "$STRANGER_PID"), ("@PGID@", "$STRANGER_PID"), ("@START@", "$STRANGER_START")):
            text = text.replace('"%s"' % marker, ph)
        return text
    ranges = {"stdout.sessions[*].age": {"rule": "range", "min": 1790000000, "max": 10000000000},
              "stdout.sessions[*].expires_in": {"rule": "range", "min": 1, "max": 10000000000}}
    for slug, udd, files, note in (
            ("no-real-profile-directory", "$TMP/tmp/iris-session-held", {},
             "a record with the stranger's TRUE pid, group, exe and start time and an `iris-session-` profile directory that does NOT exist: the frozen Python confirms it (it reads the path's text) "
             "and lists it, so `count` is 1 and the row is its row; the Rust port holds it (never signalled, never claimed) and lists it too"),):
        gsc.cli("st-c34-sessions-lists-a-held-record-" + slug, OWNER, ["sessions", "--json"], note, "sessions", env=dict(ENV_NB, IRIS_BROWSER_SLOTS="4"), stranger=True,
                state={"files": dict(files, **{"$SESSIONS": record(udd)})},
                files={"must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]}, expect=dict(ranges))


