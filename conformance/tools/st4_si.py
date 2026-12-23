"""P8-12 batch 4, group J: arm pairs 13 and 14 by the scripted stand-in browser (P8-11).

Pair 13 is `fail:blank` over `unverified:network` and pair 14 `unverified:network` over `fail:console`. `unverified:network` is the arm for CDP events iris dropped (the stand-in's `event-flood`
fault, `si-event-flood-shoot`), so only the stand-in reaches it; the other arm is a DOM or console reading of a REAL page. A transcript of the real Chrome shooting a blank page
(`shoot-blank.jsonl`) and one shooting a page that throws on mount (`shoot-console.jsonl`) is recorded once from the real browser (`python3 -m conformance.standin.record <case file>`) and
replayed with the flood. The control of pair 13 is the flood alone on a clean page (`si-event-flood-shoot`: `unverified:network`); the control of pair 14 is the page that throws, shot by the
real browser at the same flags (`st-cli-shoot-a-page-that-throws`: `fail:console`).
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B

BLANK = "<!doctype html><meta charset=utf-8><title>Blank</title>"
THROWS = "<!doctype html><meta charset=utf-8><title>Boom</title><h1>Dashboard</h1><p>Real content that renders every time.</p><script>throw new Error('boom')</script>"
ARGV = ["shoot", "$FIXTURE_URL/index.html", "--json", "--out", "$TMP/artifacts/shot.png"]
BIND = {"stdout**.preflight.port": {"rule": "bind", "name": "port"}}
FLOOD = {"count": 4200, "on": "Page.navigate"}


def build():
    gsc.cli("st-cli-shoot-a-page-that-throws", "P8-30", ARGV, "a page that paints and then throws on mount, shot by the real browser with no settle budget: `fail:console`. The control of arm pair 14",
            "arm-pairs", env=ENV_B, needs=["browser"], fixture={"files": {"index.html": THROWS}}, expect=dict(BIND), timeout_s=120, files={"tree": ["$TMP/artifacts"]})
    gsc.cli("st-pair-13-blank", "P8-30", ARGV,
            "pair 13, fail:blank over unverified:network: the real browser's exchange for a page with a title and nothing in its body is replayed and 4200 network events arrive after the navigation "
            "(more than the 4000 iris keeps): the blank page is stated before the dropped events. The lower defect alone is `si-event-flood-shoot`",
            "arm-pairs", env={}, expect=dict(BIND), fixture={"files": {"index.html": BLANK}}, timeout_s=120, files={"tree": ["$TMP/artifacts"]},
            stand_in={"fault": "event-flood", "params": FLOOD, "transcript": "shoot-blank.jsonl"})
    gsc.cli("st-pair-14-network", "P8-30", ARGV,
            "pair 14, unverified:network over fail:console: the real browser's exchange for a page that throws on mount is replayed and 4200 network events arrive after the navigation: the dropped "
            "events are stated before the console line. The lower defect alone is `st-cli-shoot-a-page-that-throws`",
            "arm-pairs", env={}, expect=dict(BIND), fixture={"files": {"index.html": THROWS}}, timeout_s=120, files={"tree": ["$TMP/artifacts"]},
            stand_in={"fault": "event-flood", "params": FLOOD, "transcript": "shoot-console.jsonl"})
