"""P8-10 helpers the later group modules share: one MCP case on a fixture page (`sess_case`), the flow-file read, and a tiny page
builder. Registers nothing itself (a group module that imports this file builds its own cases)."""
from gen_security_cases import ENV_B, ENV_NB, closed, mcp, opened, tool

FLOW_RULES = {"files.%s.json.recorded_at": {"rule": "range", "min": 1000000000},
              "files.%s.json.steps[*].at": {"rule": "range", "min": 1000000000},
              "files.%s.json.skipped[*].at": {"rule": "range", "min": 1000000000},
              "files.%s.json.header.iris_version": {"rule": "any-string"}}


def flow_read(path, name="flow"):
    """A `files.must` item that reads a saved flow back as JSON, and the rules its clock fields need."""
    return ({"path": "$CFG/iris/flows/%s" % path, "kind": "json", "name": name}, {k % name: v for k, v in FLOW_RULES.items()})


def act(sid="$sid", **kw):
    return tool("iris_act", dict({"session": sid}, **kw))


def check_text(expected, sid="$sid", deadline=2):
    return tool("iris_check", {"session": sid, "check": "text", "expected": expected, "deadline": deadline})


def sess_case(cid, owner, tag, pages, steps, note, sessions=(("$sid", {}),), must=(), expect=None, env=None, timeout_s=180, **kw):
    """Open each (bind, open-args) (the page it opens is `args["page"]`, default `index.html`), run `steps`, close each, and read
    `must` (`files.must` items) after the server exits. `pages` is a dict of file name to markup, or one string for `index.html`."""
    script = []
    for bind, args in sessions:
        args = dict(args)
        page = args.pop("page", "index.html")
        step = opened("$FIXTURE_URL/" + page, **args)
        step["bind"] = {bind[1:]: "payload.session"}
        script.append(step)
    script += list(steps)
    script += [closed(b) for b, _a in sessions]
    extra = {"files": {"must": list(must)}} if must else {}
    needs = ["browser"] if (env is None or env == ENV_B or env.get("IRIS_CHROME") == "$REAL_CHROME") else []
    return mcp(cid, owner, script, note, tag, env=env or ENV_B, session_rules=True, needs=needs,
               fixture={"files": pages if isinstance(pages, dict) else {"index.html": pages}}, timeout_s=timeout_s,
               expect=dict(expect or {}), **extra, **kw)


def png_must(*names, root="$TMP/artifacts/"):
    return [{"path": "%s%s.png" % (root, n), "kind": "png", "min_size": 200, "name": n} for n in names]
