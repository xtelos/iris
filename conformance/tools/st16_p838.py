"""P8-38: the cases the upload door owes beyond the ten `sec-upload-cli-*` ones, RECORDED from the frozen Python like every other.

`session open --allow-uploads DIR` is native (the root is judged before any browser exists, in the Python's own order: the host list, the root, then keep-tabs with a device, the
downloads cap, the owner, the target policy and the browser), and `upload` from a shell can answer only the registry's refusal (T-25: a CLI process holds no CDP pipe). So the cases are: the
ORDER of the refusals around a bad root (no browser), a good root that reaches the next check, the `opened` result of a held session that opted in (a real browser: the `uploads` block,
the reason clause and the cap's clamp note), a probe that leaves nothing behind, and the verb's refusal for a session another process holds, one nobody recorded and a name with a quote
(`%r`). The verb itself and every judging function are cargo tests (`iris-ritual/tests/uploads_door.rs`, `uploads_real.rs`) held to the frozen Python by `uploads_differential.rs`.
The ledger rows `test_the_open_result_says_whether_uploads_are_on` and `test_a_non_finite_or_odd_cap_is_the_default_and_a_negative_one_the_floor` (P8-34's, pending) are these cases.
"""
import gen_security_cases as gsc
import sec_contain

OWNER = "P8-38"
ROOT = "$EXT/home/docs/uproot/in"
GOOD = {"files": {ROOT + "/ok.txt": "ok"}}


def build():
    # the order of the refusals: the host list, then the upload root, then everything else; none reaches a browser
    gsc.cli("st-p38-open-the-host-list-beats-a-bad-root", OWNER, ["session", "open", "--url", "http://localhost:1/", "--allow-host", "bad host!", "--allow-uploads", "relative", "--json"],
            "a malformed `--allow-host` and a relative upload root together: the host list is judged first (`refused:allow-host`)", "upload")
    gsc.cli("st-p38-open-a-bad-root-beats-keep-tabs-with-a-device", OWNER,
            ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", "relative", "--keep-tabs", "--device", "iphone-se", "--json"],
            "a relative root beside `--keep-tabs --device`: the root is judged before the keep-tabs combination (`refused:upload-root`)", "upload")
    gsc.cli("st-p38-open-the-owner-beats-a-bad-root", OWNER, ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", "relative", "--owner", "bad owner!", "--json"],
            "a relative root beside a malformed `--owner`: the CLI judges the owner tag before it calls the opener, so the owner is refused first (`refused:owner`)", "upload")
    gsc.cli("st-p38-open-a-bad-root-beats-the-scheme-policy", OWNER, ["session", "open", "--url", "ftp://example.test/x", "--allow-uploads", "relative", "--json"],
            "a relative root beside a url whose scheme the policy refuses: the root first (`refused:upload-root`)", "upload")
    gsc.cli("st-p38-open-a-good-root-then-keep-tabs-with-a-device-is-refused", OWNER,
            ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", ROOT, "--keep-tabs", "--device", "iphone-se", "--json"],
            "a good root passes and the next check refuses: `refused:keep-tabs`, nothing opened", "upload", state=GOOD)
    gsc.cli("st-p38-open-a-good-root-then-the-owner-is-refused", OWNER, ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", ROOT, "--owner", "bad owner!", "--json"],
            "a good root passes and the next check refuses: `refused:owner`", "upload", state=GOOD)
    gsc.cli("st-p38-open-a-good-root-then-no-browser", OWNER, ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", ROOT, "--json"],
            "a good root with no browser installed: the root is accepted and the open stops at `refused:no-browser` (the reason is free text)", "upload", state=GOOD,
            expect=gsc.NO_BROWSER_REASON)
    for slug, root, what in (
        ("empty", "", "an empty root"),
        ("a-file", ROOT + "/ok.txt", "a root that is a file"),
        ("dotdot", ROOT + "/../in", "a root with a `..` component"),
        ("long", "/" + "a" * 4100, "a root longer than 4096 characters"),
        ("temp", "/tmp", "the shared temp directory"),
        ("var-tmp", "/var/tmp", "the other shared temp directory"),
    ):
        gsc.cli("st-p38-open-root-%s" % slug, OWNER, ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", root, "--json"],
                "%s as the upload root: `refused:upload-root`, judged before any browser" % what, "upload-adversarial", state=GOOD)
    # the verb from a shell: the registry's refusal, with the empty `upload` block
    sid = sec_contain.SID
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    state = {"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    fl = {"snapshot": ["$TMP"], "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]}
    gsc.cli("st-p38-upload-a-recorded-session-is-not-live-here", OWNER, ["upload", "--session", sid, "--ref", "e1", "--path", "a.txt", "--json"],
            "`upload` on a session another process holds (a record whose pid is a live stranger): `refused:not-live-here` with the empty `upload` block, exit 1, the registry read back as seeded",
            "upload", state=state, stranger=True, files=fl)
    gsc.cli("st-p38-upload-with-no-paths-is-the-same-refusal", OWNER, ["upload", "--session", "s404", "--ref", "e1", "--json"],
            "`upload` with no `--path` on an unrecorded session: the registry refusal first, before the paths are read", "upload")
    gsc.cli("st-p38-upload-several-paths-are-never-read", OWNER, ["upload", "--session", "s404", "--ref", "e1", "--path", "/etc/hostname", "--path", "../x", "--path", ".env", "--json"],
            "three paths (one absolute, one with `..`, one a credential name) on an unrecorded session: `no-such-session`, nothing read", "upload")
    gsc.cli("st-p38-upload-a-name-with-a-quote-keeps-its-repr", OWNER, ["upload", "--session", "it's", "--ref", "e1", "--json"],
            "a session name with a quote: the reason shows it through `%r`", "upload")
    gsc.cli("st-p38-upload-the-human-form-prints-the-refusal", OWNER, ["upload", "--session", "s404", "--ref", "e1"],
            "the human form (no `--json`): one `key   value` line per key of the step, `upload` block included", "upload", parse={"stdout": "text"})

    # `act --steps` with an upload step: a batch holds ONLY act and dialog steps (`STEP_KEYS` has no key for an upload), so on a live session the validator refuses it; from a shell no session is live, so the
    # registry refuses first, with the verb `steps`, before the batch is read (P8-37's `st-p37-act-steps-upload-*` hold the shape with a `value`; these two carry the `paths` an upload caller would write)
    step = '[{"verb": "upload", "role": "button", "name": "Pick", "paths": ["a.txt"]}]'
    gsc.cli("st-p38-act-steps-upload-a-recorded-session-is-not-live-here", OWNER, ["act", "--session", sid, "--steps", step, "--json"],
            "a batch whose step names `paths` for an upload, on a session another process holds: `refused:not-live-here` with the verb `steps`, exit 1, the registry read back as seeded, nothing of the step read",
            "act-steps-upload", state=state, stranger=True, files=fl)
    gsc.cli("st-p38-act-steps-upload-no-such-session", OWNER, ["act", "--session", "s404", "--steps", step, "--json"],
            "the same batch on a session nobody recorded: `no-such-session` with the verb `steps`, exit 1", "act-steps-upload")

    # an opened session that opted in: the `uploads` block, the reason clause and the cap's note (a real browser; the root is bound, the reason carries it)
    page = "<!doctype html><meta charset=utf-8><title>held</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
    fixture = {"files": {"index.html": page}}
    rules = {
        "stdout.pid": {"rule": "bind", "name": "pid"},
        "stdout.session": {"rule": "bind", "name": "session"},
        "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
        "stdout.deadline": {"rule": "range", "min": 1000000000},
    }

    def held(slug, extra, what, more=None):
        gsc.cli("st-p38-open-" + slug, OWNER, ["session", "open", "--url", "$FIXTURE_URL/index.html", "--allow-uploads", ROOT] + extra + ["--keep-open", "--json"], what, "upload",
                env=gsc.ENV_B, needs=["browser"], fixture=fixture, state=GOOD, expect=dict(rules, **(more or {})), timeout_s=240)

    held("allow-uploads-says-where-from", [], "a held open with `--allow-uploads`: the `uploads` block names the root (its realpath), the 25 MiB default and 8 files, and the reason says uploads are ON")
    held("a-cap-of-seven", ["--max-upload-mb", "7"], "`--max-upload-mb 7`: 7 MiB in the block and the reason, no clamp note")
    held("a-cap-past-the-ceiling-is-clamped-and-said", ["--max-upload-mb", "999"], "`--max-upload-mb 999`: clamped to the 256 MiB ceiling and said in the reason")
    held("a-cap-under-the-floor-is-clamped-and-said", ["--max-upload-mb", "0.5"], "`--max-upload-mb 0.5`: a whole number of MiB, so 0, under the 1 MiB floor, clamped and said")
    held("a-negative-cap-is-the-floor", ["--max-upload-mb=-5"], "`--max-upload-mb=-5`: the 1 MiB floor, said")
    held("a-non-finite-cap-is-the-default", ["--max-upload-mb", "nan"], "`--max-upload-mb nan`: not a number anyone can honour, so the 25 MiB default")
    held("an-infinite-cap-is-the-default", ["--max-upload-mb", "inf"], "`--max-upload-mb inf`: the 25 MiB default, never unbounded")
    held("with-downloads-and-tabs", ["--allow-downloads", "--keep-tabs"], "uploads, downloads and tabs together: the three sentences ride the reason, tabs then downloads then uploads",
         more={"stdout.downloads.dir": {"rule": "bind", "name": "dldir"}})
    # a probe (no hold) opens, closes and says so; an uploads session leaves nothing behind
    gsc.cli("st-p38-open-an-uploads-probe-leaves-nothing-behind", OWNER, ["session", "open", "--url", "$FIXTURE_URL/index.html", "--allow-uploads", ROOT, "--json"],
            "a probe of an uploads session: opened, closed again, and the artifact root holds nothing afterwards", "upload", env=gsc.ENV_B, needs=["browser"], fixture=fixture, state=GOOD,
            timeout_s=240,
            expect=dict(rules, **{"stdout.age": {"rule": "range", "min": 0, "max": 60}, "stdout.holder": {"rule": "bind", "name": "holder"}, "stdout.opened_at": {"rule": "range", "min": 1000000000},
                                  "stdout.expires_in": {"rule": "range", "min": 0, "max": 3600}, "stdout.elapsed": {"rule": "range", "min": 0, "max": 120}, "stdout.waited": {"rule": "range", "min": 0, "max": 10}}),
            files={"must": [{"kind": "json", "name": "registry", "path": "$SESSIONS"}], "tree": ["$TMP/tmp", "$TMP/artifacts"]})
