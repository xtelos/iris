"""P8-37: the cases the checking row owes, RECORDED from the frozen Python like every other.

`check`, `wait`, `pause`, `tabs`, `tab switch`, `tab close` and `downloads` drive a page of a session, and a session is driven only by the process holding its CDP pipe (T-25), so from a
shell each can answer only the registry's refusal. The refusal is the Python's own, and it differs by verb: `check`, `wait` and `pause` say the session "was opened by another process" (or
that iris "has no record" of it); the tab verbs and `downloads` add that "a session cannot be driven from outside the process holding its CDP pipe", show the name through `printable(sid, 80)`,
and `downloads` appends `downloads: null`. So each verb has its recorded case (a record whose holder is a live stranger) and its unrecorded one, in the JSON form, and the human form is held
for `check` and `tabs`. The libraries themselves (the ten checks, the nine waits, pause, the dialog verb) are cargo tests on the real browser, and `check` and `wait` are held against the frozen
Python by a differential (`iris-ritual/tests/check_differential.rs`, `wait_differential.rs`): a one-shot process cannot hold a session across two calls.
"""
import gen_security_cases as gsc
import sec_contain

OWNER = "P8-37"

VERBS = (
    ("check", "check", ["check", "--check", "visible", "--role", "button", "--name", "Save"], "`check --check visible` over a button"),
    ("wait", "wait", ["wait", "--until", "url-prefix", "--url", "http://127.0.0.1/", "--timeout", "1"], "`wait --until url-prefix` with a timeout"),
    ("pause", "pause", ["pause", "--seconds", "0.1"], "`pause --seconds 0.1`"),
    ("tabs", "tabs", ["tabs"], "`tabs`"),
    ("tab-switch", "tabs", ["tab", "switch", "t2"], "`tab switch t2`"),
    ("tab-close", "tabs", ["tab", "close", "t2"], "`tab close t2`"),
    ("downloads", "downloads", ["downloads"], "`downloads`"),
)


def build():
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    state = {"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    fl = {"snapshot": ["$TMP"], "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]}
    sid = sec_contain.SID
    for slug, tag, argv, what in VERBS:
        head, tail = argv[:1], argv[1:]
        if head == ["tab"]:
            head, tail = argv[:2], argv[2:]
        gsc.cli("st-p37-%s-a-recorded-session-is-not-live-here" % slug, OWNER, head + ["--session", sid] + tail + ["--json"],
                "%s on a session another process holds (a record whose pid is a live stranger, not this process's CDP pipe): `refused:not-live-here`, exit 1, and the registry is read back as seeded" % what,
                tag, state=state, stranger=True, files=fl)
        gsc.cli("st-p37-%s-no-such-session" % slug, OWNER, head + ["--session", "s404"] + tail + ["--json"],
                "%s on a session nobody recorded: `no-such-session`, exit 1, before any argument is read" % what, tag)
    gsc.cli("st-p37-check-the-human-form-prints-the-refusal", OWNER, ["check", "--session", "s404", "--check", "console_clean"],
            "the human form (no `--json`): one `key   value` line per key of the step", "check", parse={"stdout": "text"})
    gsc.cli("st-p37-tabs-the-human-form-prints-the-refusal", OWNER, ["tabs", "--session", "s404"],
            "the human form of `tabs` on an unrecorded name: the refusal that adds the pipe sentence", "tabs", parse={"stdout": "text"})
    gsc.cli("st-p37-tabs-a-long-name-is-cut-in-the-sentence", OWNER, ["tabs", "--session", "x" * 120, "--json"],
            "a 120 character session name: the refusal shows it through `printable(sid, 80)`", "tabs")

    # `act --steps` (P8-37): the batch is refused before it is read, so what it holds changes nothing: the verb of the refusal is `steps`
    batches = (
        ("dialog", '[{"verb": "dialog", "value": "accept"}]', "a batch whose first step is a `dialog` step"),
        ("upload", '[{"verb": "upload", "role": "button", "name": "Pick", "value": "/etc/hostname"}]', "a batch with an upload step (P8-38's, never reached from a shell)"),
        ("password", '[{"verb": "type", "role": "textbox", "name": "Password", "value": "{{pass}}"}]', "a batch that types a credential placeholder (P8-39's, never validated from a shell)"),
        ("not-json", "not json", "a batch that is not JSON, which `_steps_plan` would refuse on a live session and the registry refuses first"),
    )
    for slug, steps, what in batches:
        gsc.cli("st-p37-act-steps-%s-a-recorded-session-is-not-live-here" % slug, OWNER, ["act", "--session", sid, "--steps", steps, "--json"],
                "%s on a session another process holds: `refused:not-live-here` with the verb `steps`, exit 1, the registry read back as seeded" % what,
                "act-steps", state=state, stranger=True, files=fl)
        gsc.cli("st-p37-act-steps-%s-no-such-session" % slug, OWNER, ["act", "--session", "s404", "--steps", steps, "--json"],
                "%s on a session nobody recorded: `no-such-session` with the verb `steps`, exit 1" % what, "act-steps")
    gsc.cli("st-p37-act-steps-beats-the-verb", OWNER, ["act", "--session", "s404", "--verb", "click", "--steps", "[]", "--json"],
            "`--verb click` beside `--steps`: the refusal names `steps`, not `click`", "act-steps")
    gsc.cli("st-p37-act-steps-the-human-form-prints-the-refusal", OWNER, ["act", "--session", "s404", "--steps", "[]"],
            "the human form of the batch refusal: one `key   value` line per key of the step", "act-steps", parse={"stdout": "text"})

    # `session open --keep-tabs` and `--allow-downloads` (P8-37): the opener turns on the tab tracker, or makes the downloads directory and tells Chrome to save into it, before the first navigation
    page = "<!doctype html><meta charset=utf-8><title>held</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
    fixture = {"files": {"index.html": page}}
    rules = {
        "stdout.pid": {"rule": "bind", "name": "pid"},
        "stdout.session": {"rule": "bind", "name": "session"},
        "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
        "stdout.deadline": {"rule": "range", "min": 1000000000},
    }

    def held(slug, extra, what, tag, **kw):
        ex = dict(rules)
        ex.update(kw.pop("expect", {}))
        gsc.cli("st-p37-open-" + slug, OWNER, ["session", "open", "--url", "$FIXTURE_URL/index.html"] + extra + ["--keep-open", "--json"], what, tag,
                env=gsc.ENV_B, needs=["browser"], fixture=fixture, expect=ex, timeout_s=240, **kw)

    dl = {"stdout.downloads.dir": {"rule": "bind", "name": "dldir"}}
    held("keep-tabs-says-so", ["--keep-tabs"], "a held open with `--keep-tabs`: `keep_tabs: true` and the reason names the tab cap (8, this page included)", "tabs")
    held("allow-downloads-says-where-it-saves", ["--allow-downloads"],
         "a held open with `--allow-downloads`: the `downloads` block names the directory (inside the artifact directory), the 25 MiB default cap, 16 files and the 256 MiB total, and the reason says downloads are SAVED",
         "downloads", expect=dl)
    held("allow-downloads-with-a-cap", ["--allow-downloads", "--max-download-mb", "4"], "`--max-download-mb 4`: the block and the reason say 4 MiB each and carry no clamp note", "downloads", expect=dl)
    held("a-cap-past-the-ceiling-is-clamped-and-said", ["--allow-downloads", "--max-download-mb", "999"],
         "`--max-download-mb 999`: clamped to the 256 MiB ceiling and the clamp is said in the reason", "downloads", expect=dl)
    held("a-cap-under-the-floor-is-clamped-and-said", ["--allow-downloads", "--max-download-mb", "0.5"],
         "`--max-download-mb 0.5`: a whole number of MiB, so 0, under the 1 MiB floor, clamped and said", "downloads", expect=dl)
    held("keep-tabs-and-downloads-together", ["--keep-tabs", "--allow-downloads"], "both opt-ins at once: both sentences ride the reason, in that order", "downloads", expect=dl)
    held("keep-tabs-with-a-device-is-refused-with-downloads", ["--keep-tabs", "--allow-downloads", "--device", "iphone-se"],
         "`--keep-tabs` beside `--device` is refused before any browser, `--allow-downloads` or not", "tabs")
    # a probe (no hold) opens, closes and says so; a downloads session leaves no `downloads/` and no artifact directory behind
    gsc.cli("st-p37-open-a-downloads-probe-leaves-nothing-behind", OWNER, ["session", "open", "--url", "$FIXTURE_URL/index.html", "--allow-downloads", "--keep-tabs", "--json"],
            "a probe of a downloads and tabs session: opened, closed again, and the artifact root holds nothing afterwards (the empty `downloads/` goes with the empty artifact directory)",
            "downloads", env=gsc.ENV_B, needs=["browser"], fixture=fixture, timeout_s=240,
            expect=dict(rules, **{"stdout.age": {"rule": "range", "min": 0, "max": 60}, "stdout.holder": {"rule": "bind", "name": "holder"}, "stdout.opened_at": {"rule": "range", "min": 1000000000},
                                  "stdout.expires_in": {"rule": "range", "min": 0, "max": 3600}, "stdout.elapsed": {"rule": "range", "min": 0, "max": 120}, "stdout.waited": {"rule": "range", "min": 0, "max": 10},
                                  "stdout.downloads.dir": {"rule": "bind", "name": "dldir"}}),
            files={"must": [{"kind": "json", "name": "registry", "path": "$SESSIONS"}], "tree": ["$TMP/tmp", "$TMP/artifacts"]})
