"""P8-12 batch 5, group J: the verb-shaped fixture tests that call `ritual.verify`, translated into `shoot` cases.

R6 section 1 counts 808 tests that need the real browser, serve a fixture page and drive a verb-shaped function. `verb_capture.py` ran every one of them and recorded each
`ritual.verify` call (the url's route, the keyword arguments, the browser's window, the pages the fixture server gave, the verdict the Python reached): 410 calls from 289
tests. This module turns the calls that have a CLI spelling into `shoot --json` cases on a fixture that serves exactly the pages the test served, so the assertion the test
made about the verdict (and every other field of the answer) is held by a golden instead of by a Python call.

A call is translated when (1) the page set was fetched whole as text from one `127.0.0.1` origin and does not name the server's own port, (2) every keyword argument has a
flag: `settle` (`--settle`), `contrast_arms` (`--contrast`), `a11y_arms` (`--a11y`), `recur` (`--recurrence`), `bounce_route` (`--bounce`), `ready` (`--ready-text`, `--ready-role`, `--ready-name`, `--ready-nth`) and
`ready_timeout` (`--ready-timeout`), `window` (`--window WxH` when it is not the default 1280 by 800), `blackhole` when True (the default), and the `on_capture` callback (the PNG sink, which has no bearing on the answer), and (3) the verdict the case's
golden reads is the verdict the test saw (`verb_ledger.py` checks this against the goldens: a translation that reads another verdict is not a translation). Identical calls
(same route, pages, flags and window) from several tests are ONE case that lists them all. A call with `login`, `after`, `stay`, a binary page or a second origin is not
translated here: the ledger says which and why. (`ready` and `ready_timeout` ARE translated: `SUPPORTED` and `flags_of` spell them `--ready-*` and `--ready-timeout`.)
"""
import json
import os
import re

import gen_security_cases as gsc
from gen_security_cases import ENV_B

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CAPTURES = os.path.join(ROOT, "conformance", "boundary", "verb-captures.json")

#: keyword argument -> how the CLI spells it. `None` means "no flag, and the value must be the default".
SUPPORTED = {"settle", "contrast_arms", "a11y_arms", "recur", "bounce_route", "blackhole", "window", "ready", "ready_timeout"}
HARMLESS_UNSUPPORTED = {"on_capture"}
#: module -> (owner row, tag); every pair is on a `Cases:` line of the owner's row in docs/phase8/SESSION-MAP.md
TAGS = {
    "test_frames_real": ("P8-30", "frames"), "test_frames_scroll": ("P8-30", "frames"), "test_frames_unread": ("P8-30", "frames"), "test_frames_retry": ("P8-30", "frames"),
    "test_frames_dominance": ("P8-30", "frames"),
    "test_shadow_everywhere": ("P8-30", "shadow"), "test_closed_roots": ("P8-30", "shadow"),
    "test_hover_aim": ("P8-30", "hover"),
    "test_dialogs": ("P8-30", "dialog-arms"),
    "test_no_document": ("P8-30", "no-document"),
    # P8-28 (C-16): these cases answer the sampler AND carry every reading of the checks, the frame survey and the ink in their goldens, so the first row at which everything they exercise is native is the one that flips `shoot` (P8-30). The sampler half is proved by `iris-ritual/tests/settle_real.rs` against these goldens.
    "test_capture_settle": ("P8-30", "shoot-default"), "test_pass_rate_causes": ("P8-30", "shoot-default"), "test_blindness": ("P8-30", "shoot-default"),
    "test_checks": ("P8-29", "checks"), "test_contrast_painted": ("P8-29", "checks"), "test_modern_colour": ("P8-29", "checks"), "test_contrast": ("P8-29", "checks"),
    "test_a11y": ("P8-29", "checks"), "test_a11y_optin": ("P8-29", "checks"), "test_images": ("P8-29", "checks"),
}
DEFAULT_TAG = ("P8-30", "shoot-default")
#: P8-29 (C-16): one case of an otherwise P8-29 module whose page needs a row that comes later. `st-vt-modern-colour-10` paints a canvas, whose census and paint read are P8-30's
#: (the native `shoot` of P8-29 does not judge a page that carries one: exit 70, named), so it is P8-30's by name. id -> (owner, tag).
CASE_TAGS = {"st-vt-modern-colour-10": ("P8-30", "shoot-default")}
#: translated and found not reproducible by the harness: id -> why. The entry stays numbered (so the other ids do not move) and the ledger names the reason; no case is built.
EXCLUDED = {
    "st-vt-moved-03": "needs-normaliser: the preflight reason of a 503 names the server's port as `:N` (`server on :46587 answered 503`), which the harness's `host:port` replacements do not reach",
    "st-vt-capture-settle-05": "timing: the answer's `ink` (the painted fraction) reads 0.022912 on one run and 0.022887 on the next: the page is not perfectly still (a caret or an animated edge), and `ink` is Exact",
    "st-vt-closed-roots-06": "timing: the answer's `ink` reads 0.023304 on one run and 0.023282 on the next, the same cause",
    "st-vt-readings-01": "timing: the page's failing request is counted twice on one run and three times on the next (`network.failures`), a count that follows when the page retried",
    "st-vt-capture-settle-04": "timing: under 24 CPU burners the settle watch ends before the page has painted its late content (contrast `measured` 2 on a quiet box, 1 loaded, 3 of 3 loaded runs differed once in each of 2): the test pins what a page that paints after the quiet period reads, which is a statement about time",
    "st-vt-capture-settle-06": "timing: the same late-painting page: contrast `measured` 3 quiet, 2 under 24 burners, 3 of 3 loaded runs",
    "st-vt-capture-settle-13": "timing: a settle page whose candidate count was 12 and 14 on two loaded runs (and `ink` 0.029867 and 0.03501)",
    "st-vt-capture-settle-14": "timing: under 24 burners the verdict itself moved (`fail:blank` quiet, a pass loaded) because the page's content had not painted when the settle watch ended",
    "st-vt-readings-02": "timing: a page whose hanging request is counted 2 times quiet and 4 times under 24 burners (`network.failures`), a count that follows when the page retried",
    "st-vt-ready-real-05": "timing: a page that counts dots while it mounts (`mounting .........`): the text in `contrast.unmeasured_nodes[0].text` and `overflow.culprits[0].text` has 6 to 9 dots on two runs of one page",
    "st-vt-ready-real-14": "timing: the answer's `ink` reads 0.004047 and 0.004335 on two runs of one page, which is Exact",
    "st-vt-ready-real-15": "timing: two runs of the page read 3 and 4 measured contrasts (the page paints text while the harvest runs)",
    "st-vt-ready-real-16": "timing: the answer's `ink` reads 0.005279 and 0.004991 on two runs of one page, which is Exact",
    "st-vt-ready-real-01": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-08": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-09": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-17": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-18": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-19": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason) and reads 4 and 3, 5 and 4, or 6 and 5 on two runs of one page under 24 CPU burners (and a page that ticks or paints text while the harvest runs moves `ink` and the measured contrasts); measured over 3 loaded replays of the 275 vt cases",
    "st-vt-ready-real-02": "timing: the same readiness-wait family, equal in quiet replays and different in 1 of 3 runs under 24 CPU burners (the wait's poll count follows the box)",
    "st-vt-ready-real-30": "timing: the same readiness-wait family, equal in quiet replays and different in 1 of 3 runs under 24 CPU burners (the wait's poll count follows the box)",
    "st-vt-ready-real-03": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-11": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-20": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-21": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-22": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-23": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-24": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-25": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-ready-real-26": "timing: a readiness wait that ends by its deadline counts its polls (`ready.polls`, and the same number in the reason: 6 and 5 on two runs of one page), a count that follows the box; every such case of the family is left out, not only the ones a replay happened to catch",
    "st-vt-capture-settle-03": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-capture-settle-09": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-frames-real-18": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-frames-scroll-05": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-frames-scroll-06": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-frames-scroll-09": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-frames-scroll-12": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-ritual-06": "timing: equal in every quiet replay and in 3 of 3 loaded replays at loadavg 35, and different at least once in each of 3 loaded replays at loadavg 50 (a box with other work on it): the page reads a different measure when the settle watch or a scroll lands at another moment; left out, not widened",
    "st-vt-ready-real-04": "timing: two runs of the page read 3 and 4 measured contrasts (the page paints text while the harvest runs), so the answer is not reproducible",
}
NO_PICTURE = {"fail:status", "unverified:no-document", "unreachable", "unverified:no-capture", "unverified:elsewhere"}
#: a reference to a `127.0.0.1` or `localhost` origin by port: a second server the test started, which a case's single fixture does not have
OTHER_ORIGIN = re.compile(r"(?:127\.0\.0\.1|localhost):\d+")


def module_of(test_id):
    return test_id.split(".")[1]


def flags_of(cap):
    """The `shoot` flags for a capture's keyword arguments, or None when one has no spelling."""
    kw = cap["kwargs"]
    if set(kw) - SUPPORTED:
        return None
    if set(cap["unsupported"]) - HARMLESS_UNSUPPORTED or cap["extra_args"]:
        return None
    flags = []
    w = cap.get("window")
    if w and list(w) != [1280, 800]:
        flags += ["--window", "%dx%d" % (w[0], w[1])]
    s = kw.get("settle")
    if s:
        flags += ["--settle", ("%g" % s)]
    if kw.get("contrast_arms"):
        flags.append("--contrast")
    if kw.get("a11y_arms"):
        flags.append("--a11y")
    if kw.get("recur"):
        flags.append("--recurrence")
    if kw.get("bounce_route"):
        flags.append("--bounce")
    if kw.get("blackhole", True) is not True:
        return None
    ready = kw.get("ready")
    if ready is not None:
        if not isinstance(ready, dict) or set(ready) - {"role", "name", "nth", "text"} or isinstance(ready.get("role"), list):
            return None
        for key, flag in (("text", "--ready-text"), ("role", "--ready-role"), ("name", "--ready-name"), ("nth", "--ready-nth")):
            if ready.get(key) is not None:
                flags += [flag, str(ready[key])]
        if kw.get("ready_timeout") is not None:
            flags += ["--ready-timeout", "%g" % kw["ready_timeout"]]
    elif kw.get("ready_timeout") is not None:
        return None
    return flags


def skip_reason(cap):
    """Why a capture has no case, or None."""
    if cap.get("route") is None or "pages" not in cap:
        return "no-page: the url was not a `127.0.0.1` page the capture could fetch"
    if cap["mentions_port"]:
        return "needs-fixture: a page names the server's own port, which a case's fixture cannot say in a body"
    if any("body" not in p or "status" not in p for p in cap["pages"].values()):
        return "needs-fixture: a reached page is binary or could not be fetched"
    if any(OTHER_ORIGIN.search(p.get("body") or "") for p in cap["pages"].values()):
        return "needs-fixture: a page names a second origin by port, which a case's one fixture server cannot be"
    if cap["kwargs"].get("recur"):
        return "timing: `--recurrence` films the page, and the film's own fields (compares, seconds, fps, ink) differ between two runs"
    if flags_of(cap) is None:
        why = sorted((set(cap["kwargs"]) - SUPPORTED) | (set(cap["unsupported"]) - HARMLESS_UNSUPPORTED))
        return "needs-flag: no `shoot` flag for %s" % (", ".join(why) or "the call's extra arguments")
    return None


def capture_key(cap):
    """The identity of a translatable call: its route, its pages and its flags. Two tests that make the same call share one case."""
    return json.dumps([cap["route"], cap["pages"], flags_of(cap)], sort_keys=True)


def entries():
    """The translated calls, deduplicated: [{id, owner, tag, key, route, pages, flags, tests, verdict, arm}], in a stable order. An entry in `EXCLUDED` is listed
    (so every other id keeps its number) and carries `excluded`; `build` makes no case for it."""
    with open(CAPTURES, encoding="utf-8") as fh:
        caps = json.load(fh)["captures"]
    by_key = {}
    for c in caps:
        if skip_reason(c) is not None:
            continue
        flags = flags_of(c)
        key = capture_key(c)
        e = by_key.setdefault(key, {"route": c["route"], "pages": c["pages"], "flags": flags, "tests": [], "verdicts": set(), "arms": set()})
        if c["test"] not in e["tests"]:
            e["tests"].append(c["test"])
        e["verdicts"].add(c["verdict"])
        e["arms"].add(c.get("arm"))
    out = []
    count = {}
    key_of = {id(v): k for k, v in by_key.items()}
    for e in sorted(by_key.values(), key=lambda x: (sorted(x["tests"])[0], x["route"], x["flags"])):
        if len(e["verdicts"]) != 1:
            continue                      # the same call read two verdicts in one run: not a case
        mod = module_of(sorted(e["tests"])[0])
        short = mod[len("test_"):].replace("_", "-")[:16]
        count[mod] = count.get(mod, 0) + 1
        owner, tag = TAGS.get(mod, DEFAULT_TAG)
        cid = "st-vt-%s-%02d" % (short, count[mod])
        owner, tag = CASE_TAGS.get(cid, (owner, tag))
        out.append({"id": cid, "excluded": EXCLUDED.get(cid), "owner": owner, "tag": tag, "key": key_of[id(e)], "route": e["route"], "pages": e["pages"], "flags": e["flags"],
                    "tests": sorted(e["tests"]), "verdict": sorted(e["verdicts"])[0], "arm": sorted(a or "" for a in e["arms"])[0] or None})
    return out


def build():
    import gen_state_cases as g
    for e in entries():
        if e["excluded"]:
            continue
        routes = {path: {"status": p["status"], "content_type": p["content_type"], "body": p["body"]} for path, p in e["pages"].items()}
        short = ["%s.%s" % (t.split(".")[-2], t.split(".")[-1]) for t in e["tests"]]
        note = ("translated from %d verb-shaped test(s) (%s%s): `ritual.verify` of `%s` with `%s`, which read `%s` in the test's own process; the answer is held whole, so the assertion the test made about the "
                "verdict is a field of this case's golden" % (len(short), "; ".join(short[:3]), "; ..." if len(short) > 3 else "", e["route"], " ".join(e["flags"]) or "no flags", e["verdict"]))
        if e["id"] in CASE_TAGS:
            note += (". Moved from P8-29 to P8-30 by name (C-16): the page paints a canvas, whose census and paint read are P8-30's, so the native shoot of P8-29 does not judge it "
                     "(exit 70, named)")
        rules = dict(g.RULES)
        if e["arm"] in NO_PICTURE:
            rules.pop("stdout.png_bytes", None)                                         # no document, no picture: 0 bytes, which is Exact
        rules["stdout**.backend_node_id"] = {"rule": "bind", "name": "node"}            # entry `bind-chrome-node-ids`: Chrome numbers nodes in the order it meets them, which a loaded box changes
        if any(f.startswith("--ready") for f in e["flags"]):
            rules["stdout.ready.waited_s"] = {"rule": "range", "min": 0, "max": 30}            # entry `range-run-clock`
        rules["stdout.dialogs[*].at"] = {"rule": "range", "min": 1000000000}           # entry `range-dialog-clock`
        gsc.cli(e["id"], e["owner"], ["shoot", "$FIXTURE_URL" + e["route"], "--json"] + e["flags"], note, e["tag"], env=ENV_B, needs=["browser"],
                fixture={"routes": routes}, expect=rules, timeout_s=180)
