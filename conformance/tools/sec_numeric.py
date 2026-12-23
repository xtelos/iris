"""P8-09 group 7: non-finite, negative and huge values on every numeric (SPEC I-11, CLAUDE.md "Validate AND clamp every caller-chosen
numeric, non-finite first": `Infinity` once passed `visual-match` over a million differing pixels).

CLI rows spell the value as text (`nan`, `inf`, `1e999`, `-1`). MCP rows send the number ON THE WIRE (`raw` steps): a JSON
`NaN`, `Infinity` and `-Infinity` token (which Python's parser accepts and a strict one rejects), `1e999` (a valid JSON number that
no double holds), a negative, zero, a string where a number belongs. Each row records what the frozen Python does with the value:
a refusal, a clamp that the answer SAYS it made, or (Q-7) a quiet `pass`. The rows that need a browser load one planted page.

Q-7 (open, the owner's): `settle: -1` returns `pass` with `settled: null` (treated as no settle), on the CLI and over MCP. The frozen
Python is the oracle; those rows carry `held_on: "Q-7"`.
"""
import json

from gen_security_cases import PNG_MIN_BYTES, ENV_B, ENV_NB, cli, closed, mcp, opened, raw_call, tool

PAGE = "<!doctype html><title>t</title><body style=\"margin:0;background:#00c800\"><h1>hello</h1><label for=n>Name</label><input id=n></body>"
FIXTURE = {"files": {"index.html": PAGE}}
U = "$FIXTURE_URL/index.html"
PORT = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.watched": {"rule": "range", "min": 0, "max": 30},
        "stdout.ready.waited_s": {"rule": "range", "min": 0, "max": 30}}


def browser_cli(slug, owner, argv, note, expect=None, **kw):
    rules = dict(PORT)
    rules.update(expect or {})
    return cli("sec-num-%s" % slug, owner, argv, note, "security-numeric", env=ENV_B, needs=["browser"], fixture=FIXTURE,
               expect=rules, timeout_s=120, **kw)


def _build():
    # --- the CLI: values as text -------------------------------------------------------------------------------------------
    for v, what in (("nan", "nan"), ("1e999", "1e999 (infinite as a double)")):
        browser_cli("shoot-settle-%s" % v.replace("1e999", "overflow"), "P8-30", ["shoot", U, "--settle", v, "--json"],
                    "`--settle %s`: a budget that is not a finite number means iris did not watch at all, and says so "
                    "(unverified, never a pass)" % what)
    browser_cli("shoot-settle-negative", "P8-30", ["shoot", U, "--settle", "-1", "--json"],
                "Q-7: `--settle -1` is treated as no settle and the page passes. The frozen Python's answer, recorded as the oracle "
                "and not as the intended rule", held_on="Q-7")
    for v in ("nan", "-1", "0"):
        browser_cli("shoot-repeat-%s" % v.replace("-", "neg"), "P8-31", ["shoot", U, "--repeat", v, "--json"],
                    "`--repeat %s`: not a usable count, so iris runs once and the answer says why" % v)
    for v in ("nan", "-1"):
        browser_cli("shoot-ready-timeout-%s" % v.replace("-", "neg"), "P8-30",
                    ["shoot", U, "--ready-text", "hello", "--ready-timeout", v, "--json"],
                    "`--ready-timeout %s` beside a readiness condition on a page that is already ready" % v)
    for v in ("nan", "0", "1e999"):
        cli("sec-num-shoot-dpr-%s" % v.replace("1e999", "overflow"), "P8-20", ["shoot", "http://localhost:1/", "--dpr", v, "--json"],
            "`--dpr %s` is refused by the parser: a whole number from 1 to 4" % v, "security-numeric", parse={"stdout": "text"})
    for v in ("0x0", "-1x5", "1.5x2", "1280x800x2"):
        cli("sec-num-shoot-window-%s" % v.replace("-", "neg").replace(".", "p"), "P8-27", ["shoot", "http://localhost:1/", "--window", v, "--json"],
            "`--window %s` is refused before a browser starts" % v, "security-numeric",
            **({"parse": {"stdout": "text"}} if v.startswith("-1x") else {}))
    for v in ("nan", "-1", "1e999"):
        browser_cli("session-ttl-%s" % v.replace("-", "neg").replace("1e999", "overflow"), "P8-34",
                    ["session", "open", "--url", U, "--ttl", v, "--json"],
                    "`session open --ttl %s`: the idle ttl is clamped into its bounds (1 to 3600) and a non-number is the default" % v,
                    expect={"stdout.session": {"rule": "bind", "name": "session"}, "stdout.pid": {"rule": "bind", "name": "pid"},
                            "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
                            "stdout.deadline": {"rule": "range", "min": 1000000000}})
    cli("sec-num-ports-nan", "P8-20", ["ports", "nan", "--json"], "`ports nan` is refused by the parser", "security-numeric",
        parse={"stdout": "text"})
    for v in ("-1", "99999999999999999999"):
        cli("sec-num-ports-%s" % ("negative" if v == "-1" else "huge"), "P8-22", ["ports", v, "--json"],
            "`ports %s`: a port outside 1 to 65535 is refused before lsof is asked (the frozen Python handed it to lsof, which rejects it with status 1, and answered `free`)" % v,
            "security-numeric", parse={"stdout": "text"})
    # --- a screenplay / flow file with a numeric no clock can hold: refused by the pure validator --------------------------
    step = '{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "dwell": %s}'
    for slug, v in (("dwell-overflow", "1e999"), ("dwell-negative", "-3")):
        cli("sec-num-flow-%s" % slug, "P8-22", ["flow", "validate", "n.json", "--json"],
            "a flow step with `dwell: %s` (a number no clock can wait): the validator refuses it by name, with no browser" % v,
            "security-numeric",
            state={"files": {"$CFG/iris/flows/n.json": '{"format": 2, "header": {}, "steps": [' + step % v + ']}'}})

    # --- baseline: the tolerance pair that `visual-match` once took as Infinity ------------------------------------------------------
    for flag, v in (("--pixel-fraction", "nan"), ("--pixel-fraction", "-1"), ("--channel-tolerance", "-1"), ("--channel-tolerance", "999")):
        cli("sec-num-baseline-%s-%s" % (flag[2:], v.replace("-", "neg")), "P8-33",
            ["baseline", "record", "nm", "--url", "http://localhost:1/", flag, v, "--json"],
            "`baseline record %s %s` with no browser: `refused:no-browser`, before the capture and before any tolerance is read (a record has none; the compare's are held by "
            "`st-p833-baseline-compare-tolerance-*`, which has a browser)" % (flag, v),
            "security-numeric")

    # --- MCP: the number on the wire, TABLE-DRIVEN from conformance/contract/mcp.json -----------------------------------------------
    for tool_name, spec in MCP_NUMERIC.items():
        _mcp_numeric_case(tool_name, spec)
    mcp("sec-num-mcp-shoot-settle-negative", "P8-40", [raw_call("iris_shoot", '{"url":"$FIXTURE_URL/index.html","settle":-1}')],
        "Q-7: iris_shoot `settle: -1` returns `pass` with `settled: null`. The frozen Python's answer, recorded as the oracle and "
        "not as the intended rule", "security-numeric", env=ENV_B, needs=["browser"], fixture=FIXTURE, held_on="Q-7",
        expect={"messages[*].payload.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=90)


#: Every numeric property of the 28 tools is either in a row of this table (a case per tool: each property gets NaN, Infinity,
#: a negative, zero and 1e999 ON THE WIRE, plus a non-integer where the schema says integer) or is named in `UNCOVERED` with the
#: reason, and `coverage()` computes which is which from the contract, so the list cannot rot. Settle is held to the values
#: that are not Q-7 (`-1` has its own held row).
NUMS = ["NaN", "Infinity", "-1", "0", "1e999"]
INTS = NUMS + ["1.5"]
SETTLE = ["NaN", "Infinity", "1e999"]
BASE = "$FIXTURE_URL/index.html"
ROOT = "$EXT/home/docs/uproot"          # an upload root the human listed: max_upload_mb means nothing without an opted-in directory
MCP_NUMERIC = {
    "iris_ports": {"base": {}, "props": {"port": NUMS + ["65536", "1.5", '"80"']}, "browser": False},
    "iris_shoot": {"base": {"url": BASE}, "props": {"dpr": INTS + ["5"], "repeat": ["NaN", "Infinity", "-1", "0", "1e999"], "settle": SETTLE}},
    "iris_open": {"base": {"url": BASE, "allow_uploads": ROOT + "/in", "allow_downloads": True},
                  "env": {"IRIS_UPLOAD_ROOTS": ROOT}, "state": {"files": {ROOT + "/in/ok.txt": "x"}}, "props": {"dpr": INTS + ["5"], "max_download_mb": NUMS, "max_upload_mb": NUMS, "settle": SETTLE,
                                                  "ttl": NUMS}, "each_session": True},
    "iris_observe": {"base": {"url": BASE, "settle": 0}, "props": {"budget": ["NaN", "-1", "0", "1e999", "1.5"], "settle": SETTLE}},
    "iris_look": {"base": {"url": BASE, "settle": 0}, "props": {"budget": ["NaN", "-1", "0", "1e999"], "dpr": INTS + ["5"],
                                                               "grid": INTS + ["5"], "settle": SETTLE}},
    "iris_measure": {"base": {"url": BASE, "settle": 0, "selectors": ["h1"]}, "props": {"dpr": INTS + ["5"], "nth": ["NaN", "-1", "1e999", "1.5"],
                                                                                        "settle": SETTLE},
                     "bases": {"nth": {"url": BASE, "settle": 0, "role": "textbox"}}},
    "iris_pause": {"base": {}, "props": {"seconds": NUMS}, "session": True},
    "iris_wait": {"base": {"until": "visible", "role": "textbox", "name": "Name"}, "props": {"timeout": NUMS, "nth": ["NaN", "-1", "1e999", "1.5"]}, "session": True},
    "iris_act": {"base": {"verb": "type", "role": "textbox", "name": "Name", "value": "x"},
                 "props": {"cadence": NUMS, "deadline": NUMS, "nth": ["NaN", "-1", "1e999", "1.5"], "speed": NUMS,
                           "offtree_nth": ["NaN", "-1", "1e999"]}, "session": True},
    "iris_check": {"base": {"check": "visible", "role": "textbox", "name": "Name"}, "props": {"nth": ["NaN", "-1", "1.5"]}, "session": True},
    "iris_snap": {"base": {"out": "snap.png"}, "props": {"dpr": INTS + ["5"], "height": INTS + ["99999"], "width": INTS + ["99999"]},
                  "session": True},
    "iris_baseline": {"base": {"action": "compare", "name": "nm", "url": BASE},
                      "props": {"channel_tolerance": ["NaN", "Infinity", "-1", "999", "1e999", "1.5"],
                                "pixel_fraction": ["NaN", "Infinity", "-Infinity", "-1", "2", "1e999"], "dpr": INTS + ["5"],
                                "height": INTS + ["99999"], "width": INTS + ["99999"]}, "record_first": True},
}
UNCOVERED = {
    ("iris_shoot", "film_seconds"): "a film of an infinite length is a 30 s capture: too slow for a row; P8-31 owns the film",
    ("iris_verify", None): "needs a profile and its dev server: no hermetic target; P8-32 owns verify",
    ("iris_sweep", None): "needs a profile and its dev server; P8-42 owns sweep",
    ("iris_prove", None): "needs a profile and its dev server; P8-41 owns prove",
    ("iris_record", None): "needs a screenplay file and a film; P8-44 owns record",
    ("iris_wait", "idle_ms"): "it belongs to `until: network-idle`, whose reason names the polls and the milliseconds idle of THIS run (6 polls, 661 ms measured against 5, 639): no D-4 entry covers a poll count; P8-37 owns wait",
    ("iris_check", "deadline"): "the deadline only matters for a check that FAILS, which then waits it out, and the cap is 60 s: a row a minute long per value; P8-37 owns check",
    ("iris_act", "hold"): "a hold longer than its cap (10 s) is a 10 s row; P8-36 owns --hold",
}


#: Reached, and the answer is the same whatever the value, with no note: a non-finite `settle` on a one-shot `look` or `measure` is
#: treated as no settle without saying so (the Q-7 family: `settle: -1` passes the same way). Pinned as the oracle, never as the rule.
SILENT = {("iris_look", "settle"): "NaN, Infinity and 1e999 all answer `looked` with no clamp note",
          ("iris_measure", "settle"): "NaN, Infinity and 1e999 all answer `measured` with no clamp note"}


def _call(tool_name, base, prop, value):
    body = json.dumps(base)[:-1]
    body += ("," if base else "") + '"%s":%s}' % (prop, value)
    return raw_call(tool_name, body)


REACH = {}      # tool -> [(property, value, index of its reply in the case's `messages`)]: what `coverage()` hands to the reached-test


def _mcp_numeric_case(tool_name, spec):
    base0 = dict(spec["base"])
    steps, calls = [], 0
    marks = []
    if spec.get("session"):
        steps.append(opened(U))
        if tool_name in ("iris_act", "iris_wait", "iris_check", "iris_snap"):
            steps.append(tool("iris_observe", {"session": "$sid", "settle": 0}))
    if spec.get("record_first"):
        steps.append(tool("iris_baseline", {"action": "record", "name": "nm", "url": BASE}))
    for prop, values in spec["props"].items():
        base = dict(spec.get("bases", {}).get(prop, base0))
        if spec.get("session"):
            base["session"] = "$sid"
        for v in values:
            call = _call(tool_name, base, prop, v)
            marks.append((prop, v, call))
            calls += 1
            if spec.get("each_session"):
                steps += [call, tool("iris_close", {"all": True})]       # a refused open holds nothing: close what this server holds
            else:
                steps.append(call)
    if spec.get("session"):
        steps.append(closed())
    index, positions = 1, {}                 # message 0 is `initialize`; a notify and an fs step have no reply
    for step in steps:
        if "method" in step or "raw" in step:
            positions[id(step)] = index
            index += 1
    REACH[tool_name] = [(p, v, positions[id(c)]) for p, v, c in marks]
    props = ", ".join(spec["props"])
    browser = spec.get("browser", True)
    rules = {"messages[*].payload.preflight.port": {"rule": "bind", "name": "port"},
             "messages[*].payload**.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES}}
    mcp("sec-num-mcp-%s" % tool_name.replace("iris_", "").replace("_", "-"), "P8-40", steps,
        "%s: %d calls put NaN, Infinity, a negative, zero, 1e999 (and a non-integer, or past the schema's range) ON THE WIRE into %s; "
        "each answer is a refusal, a clamp the answer names, or a plain result, never a hang or a crash" % (tool_name, calls, props),
        "security-numeric", env=dict(ENV_B if browser else ENV_NB, **spec.get("env", {})), needs=["browser"] if browser else [],
        fixture=FIXTURE if browser else None, session_rules=True, expect=rules, timeout_s=300,
        **({"state": spec["state"]} if spec.get("state") else {}))
    return calls


def coverage():
    """`(covered, uncovered)` over the contract: MCP `(tool, property)` pairs and CLI `(command, flag)` pairs that a case exercises or
    names as debt. Used by the review file and by a test, so a numeric nobody exercises is listed, not forgotten."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "conformance", "contract", "mcp.json"), encoding="utf-8") as fh:
        mcp_doc = json.load(fh)
    with open(os.path.join(root, "conformance", "contract", "cli.json"), encoding="utf-8") as fh:
        cli_doc = json.load(fh)
    covered_mcp, all_mcp = set(), set()
    for t in mcp_doc["tools"]:
        for k, v in t["inputSchema"].get("properties", {}).items():
            if v.get("type") in ("integer", "number"):
                all_mcp.add((t["name"], k))
    for name, spec in MCP_NUMERIC.items():
        covered_mcp |= {(name, p) for p in spec["props"]}
    debt_mcp = {k for k in all_mcp - covered_mcp}
    named = {k for k in debt_mcp if k in UNCOVERED or (k[0], None) in UNCOVERED}
    all_cli, covered_cli = set(), set()
    for parser in cli_doc["parsers"]:
        for a in parser["arguments"]:
            if a.get("type") and a["type"] != "str" and a.get("option_strings") and "scheme" not in a["type"]:
                all_cli.add((parser["path"] or "(root)", a["option_strings"][-1]))
    from gen_security_cases import _ALL
    for c in _ALL.values():
        argv = c.get("argv") or []
        for tok in argv:
            for cmd, flag in all_cli:
                if tok == flag and argv[:len(cmd.split())] == cmd.split():
                    covered_cli.add((cmd, flag))
    return {"silent": sorted([list(k) for k in SILENT]), "reach": {k: [list(x) for x in v] for k, v in REACH.items()}, "mcp_covered": sorted(covered_mcp & all_mcp), "mcp_debt": sorted(debt_mcp), "mcp_debt_unnamed": sorted(debt_mcp - named),
            "cli_covered": sorted(covered_cli), "cli_debt": sorted(all_cli - covered_cli)}


_build()
