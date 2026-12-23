"""P8-10 group 10: the target policy through the CLI door: `file:` and `view-source:` are refused by default and read once allowed.

`tests/test_target_policy.py` runs `cli.main(["shoot", target, ...])` against a real browser with a local page and a fixture server.
A case seeds the page under `$TMP` (a `file://` target) or serves it from the case fixture, and runs the binary. `IRIS_ALLOW_SCHEMES`
is dropped by the harness (the caller's other `IRIS_*` variables are), which is the `os.environ.pop(policy.ENV)` of those tests.
The schemes themselves are held by P8-09's `sec-policy-scheme-*`; these are the ALLOWED halves and the doctor's statement of the policy.
Owners: `shoot-default` (P8-30) for a pass, `shoot-early` (P8-27) for a refusal, `doctor` (P8-21), `session-open-close` (P8-34).
"""
from gen_boundary_cases import case, cli, drop, dup, pending

ENV_B = {"IRIS_CHROME": "$REAL_CHROME"}
ENV_NB = {"IRIS_CHROME": "/nonexistent"}
LOCAL = ("<!doctype html><meta charset=utf-8><title>local</title><h1>A local page</h1>"
         "<p>Enough ordinary text that the capture clears the blank floor easily.</p>")
PAGE = {"files": {"$TMP/page.html": LOCAL}}
FIX = {"files": {"short.html": LOCAL}}
BIND = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}
PNG = {"stdout.png_bytes": {"rule": "range", "min": 200}}


def shoot(cid, owner, target, note, *flags, browser=True, state=None, fixture=None, expect=None):
    kw = {"state": state} if state else {}
    if fixture:
        kw["fixture"] = fixture
    if browser:
        kw["needs"] = ["browser"]
    return cli(cid, owner, ["shoot", target, "--json"] + list(flags), note, "shoot-default" if owner == "P8-30" else "shoot-early",
               env=ENV_B if browser else ENV_NB, expect=dict(PNG if browser else {}, **(expect or {})), timeout_s=120, **kw)


def _build():
    shoot("bt-tp-view-source-refused", "P8-27", "view-source:$FIXTURE_URL/short.html",
          "`view-source:` over http is refused by default: `refused:scheme`, no picture", browser=False, fixture=FIX)
    shoot("bt-tp-view-source-allowed", "P8-30", "view-source:$FIXTURE_URL/short.html",
          "with `--allow-scheme view-source` it is read: `pass`, `preflight.via` is view-source, the probe ran on the inner port",
          "--allow-scheme", "view-source", fixture=FIX, expect=BIND)
    shoot("bt-tp-view-source-file-needs-file", "P8-27", "view-source:file://$TMP/page.html",
          "`view-source:` of a LOCAL file needs `file` allowed too: `refused:scheme` naming `--allow-scheme file`, and the page's text is "
          "nowhere in the answer", "--allow-scheme", "view-source", browser=False, state=PAGE, expect={})
    shoot("bt-tp-view-source-file-both", "P8-30", "view-source:file://$TMP/page.html",
          "with both schemes allowed it is read: `pass`, the probe skipped for `file`, via view-source",
          "--allow-scheme", "view-source", "--allow-scheme", "file", state=PAGE)
    shoot("bt-tp-file-refused", "P8-27", "file://$TMP/page.html", "a `file:` target is refused by default: `refused:scheme`, no picture",
          browser=False, state=PAGE)
    shoot("bt-tp-file-allowed", "P8-30", "file://$TMP/page.html",
          "with `--allow-scheme file` it is read: `pass`, a picture, and the probe did not run: `skipped_for_scheme` says so in a key",
          "--allow-scheme", "file", state=PAGE)
    shoot("bt-tp-http-still-opens", "P8-30", "$FIXTURE_URL/short.html", "the allowed set still opens over http: a plain page is `pass`",
          fixture=FIX, expect=BIND)
    cli("bt-tp-doctor-env-allows-and-ignores", "P8-21", ["doctor", "--json"],
        "doctor states what `IRIS_ALLOW_SCHEMES=file,gopher,javascript` allowed (file) and what it ignored (two, with reasons)", "doctor",
        env=dict(ENV_NB, IRIS_ALLOW_SCHEMES="file,gopher,javascript"))
    cli("bt-tp-doctor-env-only-unallowable", "P8-21", ["doctor", "--json"],
        "`IRIS_ALLOW_SCHEMES=chrome,ftp,blob` allows nothing: those three open no document in this binary", "doctor",
        env=dict(ENV_NB, IRIS_ALLOW_SCHEMES="chrome,ftp,blob"))
    cli("bt-tp-held-session-refused-target", "P8-34", ["session", "open", "--url", "chrome://version", "--keep-open", "--json"],
        "a held session on a refused target is never opened: `refused:scheme`, and no sessions file, slot or profile directory is left",
        "session-open-close", env=ENV_NB, files={"tree": ["$TMP"], "forbid": ["$SESSIONS", "$TMP/slots"]})


_build()

T = "target_policy::TestAgainstTheRealBinary::"
case(T + "view_source_over_http_end_to_end_through_the_cli_door", "bt-tp-view-source-refused", "bt-tp-view-source-allowed")
case(T + "view_source_does_not_open_a_local_file_unless_file_is_allowed_too", "bt-tp-view-source-file-needs-file", "bt-tp-view-source-file-both")
case(T + "the_flag_end_to_end_a_local_file_is_refused_then_read", "bt-tp-file-refused", "bt-tp-file-allowed")
case(T + "the_allowed_set_still_opens_over_http", "bt-tp-http-still-opens", note="the shoot half; the `session open` half is the P8-34 session cases")
case(T + "a_held_session_on_a_refused_target_is_never_opened", "bt-tp-held-session-refused-target")
drop(T + "view_source_over_a_dead_port_is_unreachable_not_a_hang", "timing",
     "needs a CLOSED loopback port to answer `unreachable` and asserts it returns in under 8 s; on this box a connect to port 9 times out "
     "(5 s) while a just-closed ephemeral port is refused at once, so the reason (`TimeoutError`) and the wait are the box's. P8-11's "
     "stand-in answers it deterministically")
dup("target_policy::TestDoctorStatesThePolicy::doctor_has_a_target_policy_block", "doctor-no-browser",
    note="the golden's `target_policy` block is the default policy, whole")
case("target_policy::TestDoctorStatesThePolicy::doctor_reports_what_the_environment_allowed_and_what_it_ignored",
     "bt-tp-doctor-env-allows-and-ignores", "bt-tp-doctor-env-only-unallowable")
