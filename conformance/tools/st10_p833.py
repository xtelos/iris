"""P8-33: the cases the per-call viewport and the baseline tolerances owe, RECORDED from the frozen Python like every other.

Two kinds, both owned by P8-33:

  * `snap` and `baseline` refuse a per-call viewport BEFORE a session is looked up or a browser is touched (`emulation.check_viewport`, I-11: validated finite first, whole
    for a size, in range, never clamped): one case per sentence, on `snap` (all three flags) and on `baseline` (the size flags; its `--dpr` is the one-shot's LAUNCH ratio). No browser.
  * `baseline compare` with a tolerance a caller got wrong, against a name that has NO baseline stored: the capture is taken, nothing is found to compare it with, and the answer
    is `unverified:no-baseline` with the tolerances it WOULD have used (`sane_tolerances`: a non-finite one is refused and the default used, an out-of-range one is clamped, each
    said in the reason, never silent). A recorded baseline cannot stand in for this on a cross-implementation replay (its `iris_version` is the answering build's, C-19 and Q-2), and
    this answer does not depend on one. A control with the defaults says nothing. On a real browser.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB, NO_BROWSER_REASON
import neutral

PAGE = "<!doctype html><meta charset=utf-8><title>t</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
RANGES = {"stdout.session": {"rule": "bind", "name": "session"}}


def build():
    # no browser: a viewport iris will not use is refused by name before anything else
    asks = (("width-text", ["--width", "wide"]), ("width-nan", ["--width", "nan"]), ("width-inf", ["--width", "inf"]), ("width-fractional", ["--width", "390.5"]),
            ("width-below", ["--width", "199"]), ("width-above", ["--width", "4001"]), ("width-huge", ["--width", "99999999999999999999"]),
            ("height-above", ["--width", "390", "--height", "8001"]), ("dpr-below", ["--width", "390", "--dpr", "0.5"]), ("dpr-above", ["--width", "390", "--dpr", "5"]),
            ("dpr-nan", ["--width", "390", "--dpr", "nan"]))
    for slug, flags in asks:
        gsc.cli("st-p833-snap-viewport-" + slug, "P8-33", ["snap", "--session", "s1"] + flags + ["--json"],
                "`snap %s`: a per-call viewport iris will not use is `refused:viewport` before any session is looked up (I-11: finite first, whole, in range, never clamped)" % " ".join(flags),
                "viewport", env=ENV_NB)
    for slug, flags in (("width-nan", ["--width", "nan"]), ("height-above", ["--width", "390", "--height", "8001"]), ("width-below", ["--width", "199"])):
        gsc.cli("st-p833-baseline-viewport-" + slug, "P8-33", ["baseline", "record", "x", "--url", "http://localhost:1/"] + flags + ["--json"],
                "`baseline record %s`: the same refusal on the baseline verb, before a session or a browser, so before the unreachable url is dialled" % " ".join(flags),
                "viewport", env=ENV_NB)
    # no browser: a device is a WHOLE look, refused beside a size and by name outside the closed table, `viewport: null` and the arm `refused:device` (nothing was captured)
    for slug, flags, note in (("unknown-name", ["--device", "nokia"], "a name outside the table (iphone-se, iphone-15, pixel-8, ipad-mini)"),
                              ("beside-window", ["--device", "iphone-15", "--window", "390x844"], "beside `--window`, which also sets the size"),
                              ("beside-widths", ["--device", "iphone-15", "--widths", "390,768"], "beside `--widths`, which also sets the size"),
                              ("beside-dpr", ["--device", "iphone-15", "--dpr", "2"], "beside a `--dpr` other than 1"),
                              ("name-is-exact", ["--device", "IPHONE-15"], "a name that is not EXACTLY one of the table (case matters)")):
        gsc.cli("st-p833-shoot-device-" + slug, "P8-33", ["shoot", "http://localhost:1/"] + flags + ["--json"],
                "`shoot %s`: %s, refused before any browser is built or any host dialled" % (" ".join(flags), note), "device", env=ENV_NB)
    # a real browser: the tolerances a compare would have used, against a name with no baseline
    ties = (("fraction-nan", ["--pixel-fraction", "nan"]), ("fraction-inf", ["--pixel-fraction", "inf"]), ("fraction-high", ["--pixel-fraction", "1.5"]), ("fraction-neg", ["--pixel-fraction", "-1"]),
            ("channel-high", ["--channel-tolerance", "999"]), ("channel-neg", ["--channel-tolerance", "-1"]), ("control", []))
    for slug, flags in ties:
        gsc.cli("st-p833-baseline-compare-tolerance-" + slug, "P8-33", ["baseline", "compare", "nm", "--url", "$FIXTURE_URL/index.html"] + flags + ["--json"],
                "`baseline compare %s` against a name with no baseline: the capture is taken, nothing is stored, and `unverified:no-baseline` says the tolerances it WOULD have used (a non-finite one "
                "refused and the default used, an out-of-range one clamped, said in the reason)" % (" ".join(flags) or "(defaults)"),
                "security-numeric", env=ENV_B, needs=["browser"], fixture={"files": {"index.html": PAGE}}, expect=dict(RANGES), timeout_s=240)

    # P8-33 review round 3. The record of a PAIR (MED-1): `--outside-root` is consent to the PLACE and not to replacing a file, and the image and its sidecar stand or fall
    # together (`visual.record` runs `paths.out_check` on both BEFORE it writes either: the P6-12 round-2 fix). The sidecar's name is held by a file iris did not write, so
    # the whole record is refused and the image is never written beside it.
    gsc.cli("st-p833-baseline-record-pair-is-refused-whole", "P8-33", ["baseline", "record", "home", "--url", "$FIXTURE_URL/index.html", "--dir", "$EXT/vis", "--outside-root", "--json"],
            "`baseline record --dir <outside> --outside-root` where `home.json` is a file iris did not write: `refused:out` naming the file, and NO `home.png` is written beside it "
            "(the pair is judged whole, with the overwrite refusal, before either file is written)",
            "baseline", env=ENV_B, needs=["browser"], fixture={"files": {"index.html": PAGE}},
            state={"files": {"$EXT/vis/home.json": "{\"project\": \"not an iris artifact\"}"}},
            files={"must": [{"path": "$EXT/vis/home.json", "kind": "text", "name": "foreign"}], "forbid": ["$EXT/vis/home.png"]},
            expect=dict(RANGES), timeout_s=240)
    # A SIZED ONE-SHOT (MED-2): the browser is LAUNCHED at the window, so the answer's `viewport` is `emulation.launch_record`'s dict, TEN keys, with none of the six a resize adds
    # (`restored`, `restore_error`, `restore_note`, `will_retry`, `settled`, `settle`). `compare` against a name with no baseline carries the same block and writes nothing.
    gsc.cli("st-p833-baseline-record-sized-one-shot", "P8-33", ["baseline", "record", "sized", "--url", "$FIXTURE_URL/index.html", "--width", "390", "--json"],
            "`baseline record --width 390` of a one-shot: the viewport block is the launch record's ten keys (`reached: launch`, no `settled`, no `restored`), the picture is stored",
            "baseline", env=ENV_B, needs=["browser"], fixture={"files": {"index.html": PAGE}}, expect=dict(RANGES), timeout_s=240)
    gsc.cli("st-p833-baseline-compare-sized-one-shot", "P8-33", ["baseline", "compare", "nm", "--url", "$FIXTURE_URL/index.html", "--width", "390", "--height", "700", "--json"],
            "`baseline compare --width 390 --height 700` of a one-shot against a name with no baseline: `unverified:no-baseline` carrying the launch record's ten keys, nothing stored",
            "baseline", env=ENV_B, needs=["browser"], fixture={"files": {"index.html": PAGE}}, expect=dict(RANGES), timeout_s=240)
    # `--repo remote-demo` is a remote profile FILE (host on :443), which is no sandbox: `cmd_baseline` signs in nowhere (`session open --login` does) and `resolve_once("remote-demo", None)` pins
    # nothing, so a one-shot over the profile is the plain path. No browser here: the answer must not depend on the remote host being reachable from the box that replays it.
    gsc.cli("st-p833-baseline-record-repo-remote-demo-is-the-plain-path", "P8-33", ["baseline", "record", "x", "--repo", "remote-demo", "--json"],
            "`baseline record --repo remote-demo` (a remote profile file, its own port, no `@`): decided from argv, the plain path with no sandbox pin and no sign-in; with no browser it is "
            "`refused:no-browser` and `profile_source: local`, before the remote host is dialled",
            "baseline", env=ENV_NB, state=neutral.with_remote(), expect=dict(NO_BROWSER_REASON))
