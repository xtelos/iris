"""P8-12 batch 2, group A: the states a CLI call reaches with no browser (a refusal decided before anything is launched), by a seeded state file, a
seeded session registry, or a stub `ffmpeg` the case puts on `IRIS_FFMPEG`. Each case is written by `gen_state_cases.py` (`build()` here) and holds one
state of the contract that no case reached before.

THE STUB FFMPEG. `STUB` is a program a case seeds into its private root (`$TMP/ffmpeg-stub`, mode 755) and names with `IRIS_FFMPEG=$TMP/ffmpeg-stub`: the
detection runs `-version` and the five listings, which the stub answers from a table; the one use (`media remux`) is a call with `-i`, which the stub
answers by mode. No real ffmpeg is needed, so these cases run in the no-browser simulation too. The stub is language-neutral text, the same bytes for
either implementation, and `tests/test_ffmpeg.py::STUB` is the design it follows (measured listing shapes, `GOOD_MP4`).
"""
import json

import gen_security_cases as gsc
import neutral
import sec_contain
from gen_security_cases import ENV_NB, ENV_B

# --- the stub ffmpeg ---------------------------------------------------------------------------------------------------------------------------------
STUB = r'''#!/usr/bin/env python3
import os, struct, sys, time
MODE = "@MODE@"
a = sys.argv[1:]


def listing(title, flags, rows):
    return "%s:\n %s\n ---\n" % (title, flags) + "".join(" %s %-18s Description of %s\n" % (f, n, n) for f, n in rows)


MUX = [(" E", "mp4"), (" E", "webm")] if MODE != "incapable" else [(" E", "webm")]
LISTS = {
    "-demuxers": listing("File formats", "D. = Demuxing supported", [("D ", "mov,mp4,m4a,3gp,3g2,mj2"), ("D ", "wav")]),
    "-muxers": listing("File formats", ".E = Muxing supported", MUX),
    "-decoders": listing("Decoders", "V..... = Video", [("A....D", "aac"), ("A....D", "pcm_s16le")]),
    "-encoders": listing("Encoders", "V..... = Video", [("A....D", "aac")]),
    "-filters": "Filters:\n  T.. = Timeline support\n  A = Audio input/output\n ... loudnorm           A->A       Description of loudnorm\n",
}
if "-version" in a:
    print("ffmpeg version 9.9.9-stub Copyright (c) the stub authors")
    sys.exit(0)
for flag in LISTS:
    if flag in a:
        sys.stdout.write(LISTS[flag])
        sys.exit(0)


def bx(kind, payload=b""):
    return struct.pack(">I", 8 + len(payload)) + kind.encode("latin-1") + payload


GOOD = (bx("ftyp", b"isom\x00\x00\x00\x00isomiso2") + bx("moov", bx("mvhd", struct.pack(">BBBBIIII", 0, 0, 0, 0, 0, 0, 1000, 2500) + b"\x00" * 80))
        + bx("mdat", b"\x00" * 16))
dst = a[-1][5:] if a[-1].startswith("file:") else a[-1]
if MODE == "fail":
    sys.stderr.write("stub: could not open the input\n")
    sys.exit(1)
if MODE == "nooutput":
    sys.exit(0)
if MODE == "junk":
    open(dst, "wb").write(b"this is not an mp4 file at all")
    sys.exit(0)
if MODE == "sidecar":
    open(dst, "wb").write(GOOD)
    os.makedirs("@SIDECAR@", exist_ok=True)
    sys.exit(0)
sys.exit(0)
'''
STUB_PATH = "$TMP/ffmpeg-stub"
#: the identity of the seeded file (`ffmpeg.identity`: device, inode, mtime) is this run's own (D-4 `bind-ffmpeg-identity`, `range-ffmpeg-mtime`)
IDENT = {"stdout.ffmpeg.identity.dev": {"rule": "bind", "name": "dev"}, "stdout.ffmpeg.identity.ino": {"rule": "bind", "name": "ino"},
         "stdout.ffmpeg.identity.mtime_ns": {"rule": "range", "min": 1000000000000000000}}
MP4_HEAD = "\x00\x00\x00\x18ftypisom" + "\x00" * 20
NOT_MP4 = "this is a text file, not an mp4 (no ftyp box)"


def stub(mode, sidecar=""):
    return STUB.replace("@MODE@", mode).replace("@SIDECAR@", sidecar)


def remux(slug, mode, note, source="$TMP/artifacts/a.mp4", body=MP4_HEAD, out="$TMP/artifacts/o.mp4", **kw):
    files = {STUB_PATH: stub(mode, sidecar=out + ".json")}
    if body is not None:
        files[source] = body
    return gsc.cli("st-cli-remux-" + slug, "P8-48", ["media", "remux", source, out, "--json"], note, "media-remux",
                   env=dict(ENV_NB, IRIS_FFMPEG=STUB_PATH), state={"files": files, "modes": {STUB_PATH: "755"}},
                   files={"tree": ["$TMP/artifacts"]}, expect=dict(IDENT), **kw)


def media_cases():
    remux("incapable", "incapable", "a stub ffmpeg that answers `-version` and every listing but has no mp4 muxer: `refused:ffmpeg-incapable`, nothing written, nothing run past the probe")
    remux("input-missing", "ok", "the input is not there: `refused:input` (judged from metadata, before the stub is asked to convert anything)", body=None)
    remux("input-not-mp4", "ok", "an input whose first bytes carry no `ftyp`: `refused:input` (the demuxer is forced, never probed)", body=NOT_MP4)
    remux("ffmpeg-fails", "fail", "the stub exits 1 with a message: `unverified:ffmpeg-failed`, nothing written")
    remux("no-output", "nooutput", "the stub exits 0 and leaves no file: `unverified:ffmpeg-output` (a zero exit is not a result)")
    remux("junk-output", "junk", "the stub exits 0 and leaves a file that is not an mp4: `unverified:ffmpeg-output`")
    remux("sidecar-unwritable", "sidecar", "the stub writes a good mp4 and a directory stands where the sidecar goes: `unverified:sidecar`, and the derived film is removed (no film without its provenance)")


# --- profile files, screenplays, and a session another process holds -------------------------------------------------------------------------------------
LEARN = ["learn", "http://127.0.0.1:9/", "--json"]
EXISTING_PROFILE = {"format": 1, "name": "zed", "port": 39291, "routes": ["/a"]}


def profile_cases():
    o, t = "P8-43", "learn"
    gsc.cli("st-cli-learn-force-alone", o, LEARN + ["--force"], "`--force` with no `--write` means nothing: `refused:profile-invalid`, before a browser", t)
    gsc.cli("st-cli-learn-write-needs-a-name", o, LEARN + ["--write"], "`--write` with no `--name`: a file is named for its profile, and a name guessed from a hostname is not one to write to disk: `refused:profile-invalid`", t)
    gsc.cli("st-cli-learn-file-exists", o, LEARN + ["--write", "--name", "zed"], "a profile file by that name already exists and `--force` is not given: `refused:profile-exists`, the file is not touched", t,
            state={"files": {"$CFG/iris/profiles/zed.json": {"json": EXISTING_PROFILE}}, "modes": {"$CFG/iris/profiles/zed.json": "600"}},
            files={"must": [{"path": "$CFG/iris/profiles/zed.json", "kind": "json", "name": "profile"}]})


def record_cases():
    o, t = "P8-44", "record"
    gsc.cli("st-cli-record-route-without-repo", o, ["record", "x.json", "--route", "/a", "--json"], "`--route` names a route on a PROFILE and there is no `--repo`: `refused:screenplay`", t)
    gsc.cli("st-cli-record-repo-and-url", o, ["record", "x.json", "--repo", "remote-demo", "--url", "http://127.0.0.1:9/", "--json"], "`--repo` and `--url` name two different things to film: `refused:screenplay`", t, state=neutral.with_remote())
    gsc.cli("st-cli-record-unknown-repo", o, ["record", "x.json", "--repo", "nope", "--json"], "a repo with no profile: `refused:screenplay`, naming the known ones", t)


def not_live_cases():
    live = sec_contain.session_record("$TMP/tmp/iris-session-live", starttime="@START@")
    state = {"files": {"$SESSIONS": sec_contain.sessions_file(live), "$TMP/tmp/iris-session-live/Default/Preferences": "{}"}}
    fl = {"snapshot": ["$TMP"], "forbid": ["$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"], "must": [{"path": "$SESSIONS", "kind": "json", "name": "registry"}]}
    sid = sec_contain.SID
    for slug, owner, tag, argv in (("observe", "P8-35", "observe", ["observe", "--session", sid, "--json"]),
                                   ("measure", "P8-35", "measure", ["measure", "--session", sid, "--selector", "h1", "--json"]),
                                   ("snap", "P8-33", "snap", ["snap", "--session", sid, "--json"])):
        gsc.cli("st-cli-%s-not-live-here" % slug, owner, argv, "a session another process holds (a record whose pid is a live stranger, not this process's CDP pipe): `refused:not-live-here`, "
                "and the registry is read back as seeded", tag, state=state, stranger=True, files=fl)


def measure_cases():
    styles = []
    for s in ("color", "background-color", "border-color", "font-size", "font-weight", "margin-top", "padding-top", "display"):
        styles += ["--style", s]
    gsc.cli("st-cli-measure-too-large", "P8-35", ["measure", "--url", "http://127.0.0.1:9/", "--selector", "a", "--selector", "b"] + styles + ["--json"],
            "two selectors (up to 40 entries) and eight styles: 40 x 20 units against 720, refused by name before any browser starts: `refused:too-large`", "measure")


def browser_cases():
    gsc.cli("st-cli-measure-bad-selector", "P8-35", ["measure", "--url", "$FIXTURE_URL/index.html", "--selector", "[", "--json"],
            "a selector that is not CSS, on a real page (one-shot): `refused:selector`, nothing measured", "measure", env=ENV_B, needs=["browser"],
            fixture={"files": {"index.html": "<!doctype html><title>t</title><h1>Hello</h1>"}}, timeout_s=120,
            expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}})


HEADER = {"iris_version": "0.3.0.dev0", "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target",
          "swiftshader": None, "device": None}


def screenplay(*steps):
    return {"json": {"format": 3, "header": HEADER, "steps": list(steps)}}


def record_browser_cases():
    gsc.cli("st-cli-record-unknown-step-kind", "P8-44", ["record", "odd.json", "--url", "http://127.0.0.1:9/x", "--json"],
            "a screenplay with a step kind iris cannot replay is refused before the take (`refused:screenplay`, the known kinds named), never skipped", "record",
            state={"files": {"$CFG/iris/flows/odd.json": screenplay({"kind": "teleport"})}})
    ok = screenplay({"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}})
    flow = {"files": {"$CFG/iris/flows/ok.json": ok}}
    url = "http://127.0.0.1:9/x"
    for slug, extra, what in (
            ("rehearse-with-out-and-fps", ["--rehearse", "--out", "$TMP/artifacts/t.mp4", "--fps", "12"],
             "a rehearsal films nothing and writes nothing, so a request for a file or a film property contradicts it: `refused:screenplay`, every contradicting flag named, nothing ran"),
            ("rehearse-with-variant", ["--rehearse", "--color-scheme", "dark", "--reduced-motion"],
             "a variant is how a film looks and a rehearsal has no film: refused by name beside `--rehearse`"),
            ("rehearse-with-chunked-and-cursor", ["--rehearse", "--chunked", "--cursor", "dot", "--high-profile", "--bitrate", "900000"],
             "the encoder asks (`--chunked`, `--bitrate`, `--high-profile`) and the cursor are film properties: each is named by the refusal beside `--rehearse`")):
        gsc.cli("st-cli-record-%s" % slug, "P8-44", ["record", "ok.json", "--url", url] + extra + ["--json"], what, "record", state=flow)
    gsc.cli("st-cli-record-missing-screenplay", "P8-44", ["record", "nowhere.json", "--url", url, "--json"],
            "a screenplay that does not exist is refused before the take (`refused:screenplay`), the lookup roots never guessed at", "record")
    gsc.cli("st-cli-record-placeholder-left", "P8-44", ["record", "cred.json", "--url", url, "--json"],
            "a screenplay still carrying a credential placeholder in a typed value is refused before anything opens: iris never types `{{pass}}` literally",
            "record", state={"files": {"$CFG/iris/flows/cred.json": screenplay(
                {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Notes"}, "value": "{{pass}}"})}})
    gsc.cli("st-cli-record-wide-host-list-refused", "P8-44", ["record", "ok.json", "--url", url, "--no-allow-all-hosts", "--allow-host", "*", "--json"],
            "with the recording default turned off, a wildcard in the per-call host list is refused by the shared validator before a browser exists", "record", state=flow)
    gsc.cli("st-cli-record-target-scheme-refused", "P8-44", ["record", "ok.json", "--url", "file:///etc/hostname", "--json"],
            "a file: target is refused by the shared target policy before the preflight, on `record` as on `shoot`", "record", state=flow)


def session_open_cases():
    page = {"files": {"index.html": "<!doctype html><title>t</title><h1>Hello</h1>"}}
    rules = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}
    gsc.cli("st-cli-session-open-slot-pool-unusable", "P8-34", ["session", "open", "--url", "$FIXTURE_URL/index.html", "--json"],
            "the box-wide browser slot pool cannot be used (a FILE stands where its directory goes): `refused:slots-unavailable`, no browser started, nothing recorded",
            "session-cap", env=ENV_B, needs=["browser"], state={"files": {"$TMP/slots": "not a directory"}}, fixture=page, expect=rules, timeout_s=120)
    gsc.cli("st-cli-session-open-state-file-unwritable", "P8-34", ["session", "open", "--url", "$FIXTURE_URL/index.html", "--json"],
            "the session registry cannot be written (a directory stands where the file goes): the browser is closed rather than held unaccounted for, `refused:unrecordable`",
            "session-open-close", env=ENV_B, needs=["browser"], state={"dirs": ["$SESSIONS"]}, fixture=page, expect=rules, timeout_s=120)


def standin_cases():
    page = {"files": {"index.html": "<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content that renders every time.</p>"}}
    for slug, method, what in (("capture-refused", "Page.captureScreenshot", "Chrome refuses to take the picture"),
                               ("console-refused", "Runtime.enable", "Chrome refuses to start the console and exception stream")):
        gsc.cli("st-si-shoot-%s" % slug, "P8-30", ["shoot", "$FIXTURE_URL/index.html", "--json", "--out", "$TMP/artifacts/shot.png"],
                "the scripted stand-in browser (`error-reply`) answers `%s` with a CDP error, so %s: the arm the page ritual names for it, on a page that is otherwise clean" % (method, what),
                "arm-pairs", env={}, fixture=page, expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=120,
                stand_in={"fault": "error-reply", "params": {"method": method, "message": "Target closed"}, "transcript": "shoot-plain.jsonl"})


def build():
    standin_cases()
    session_open_cases()
    record_browser_cases()
    browser_cases()
    media_cases()
    profile_cases()
    record_cases()
    not_live_cases()
    measure_cases()
