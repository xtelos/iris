"""P8-09 group 8: `flow.save` refuses a credential step and an upload step; `flow run` refuses a placeholder (SPEC I-5, I-6).

A saved flow is a file on disk that a later run replays. A credential typed into a password field must never be written into
one (not the value, not a `{{pass}}` placeholder for it), and an upload step is not a step a flow can replay (it would read a
local file into a page on a later day, outside the opt-in that allowed it today). The case types a unique fake token, saves, and
scans the config directory (where flows live) for the token and for the placeholder.
"""
from gen_security_cases import ENV_B, ENV_NB, cli, closed, mcp, opened, secret, tool

LOGIN = ("<!doctype html><title>Login</title><label for=u>User</label><input id=u name=user autocomplete=username>"
         "<label for=p>Password</label><input id=p type=password name=pw autocomplete=current-password>"
         "<button id=go type=button>Sign in</button>")
PH = {"regex": r"\{\{\s*(pass|user)\s*\}\}"}
FLOW_FILE = {"path": "$CFG/iris/flows/%s", "kind": "bytes", "min_size": 20}


def _login_case(slug, note, with_user, extra_forbid=()):
    cid = "sec-flow-%s" % slug
    pw = secret(cid)
    script = [opened("$FIXTURE_URL/login.html"), tool("iris_observe", {"session": "$sid", "settle": 0})]
    if with_user:
        script.append(tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "User", "value": "demo-user"}))
    script += [tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw}),
               tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Sign in"}),
               tool("iris_flow", {"session": "$sid", "action": "save", "path": "login.flow.json"}), closed()]
    item = dict(FLOW_FILE, path=FLOW_FILE["path"] % "login.flow.json", name="flow")
    return mcp(cid, "P8-40", script, note, "security-flow", env=ENV_B, session_rules=True, needs=["browser"],
               fixture={"files": {"login.html": LOGIN}}, forbid=[pw, PH],
               files={"must": [item], "tree": ["$TMP"], "tree_ignore": ["home/.cache"], "scan": [{"path": "$CFG", "min_files": 1}, {"path": "$TMP", "min_files": 3}]}, timeout_s=120)


def _build():
    _login_case("save-skips-the-credential-step", "a user name and a password are typed, then the session is saved as a flow: the password "
                "step is refused and named in `skipped`, and the file holds neither the token nor a `{{pass}}` placeholder",
                with_user=True)
    _login_case("save-credential-step-alone", "only the password is typed, then saved: the flow still writes no credential and no placeholder",
                with_user=False)
    # --- an upload step is not replayable --------------------------------------------------------------------------------------
    root = "$EXT/home/docs/uproot"
    page = ("<!doctype html><title>Up</title><label for=f>Attach</label><input id=f type=file>")
    cid = "sec-flow-save-after-upload"
    mcp(cid, "P8-40", [opened("$FIXTURE_URL/up.html", allow_uploads=root + "/in"), tool("iris_observe", {"session": "$sid", "settle": 0}),
                       tool("iris_upload", {"session": "$sid", "ref": "e1", "paths": [root + "/in/ok.txt"]}),
                       tool("iris_flow", {"session": "$sid", "action": "save", "path": "up.flow.json"}), closed()],
        "a file was uploaded, then the session is saved as a flow: `flow.save` refuses the upload step (a later replay would read a local "
        "file the caller never opted in to); the answer names the skipped step, and the FILE is read back as JSON: it holds no steps and "
        "no path",
        "security-flow", env=dict(ENV_B, IRIS_UPLOAD_ROOTS=root), session_rules=True, needs=["browser"],
        fixture={"files": {"up.html": page}}, state={"files": {root + "/in/ok.txt": "hello upload body"}},
        files={"must": [{"path": FLOW_FILE["path"] % "up.flow.json", "kind": "json", "name": "flow"}]},
        expect={"files.flow.json.recorded_at": {"rule": "range", "min": 1000000000},
                "files.flow.json.header.iris_version": {"rule": "any-string"}}, timeout_s=120)
    # --- run and validate -----------------------------------------------------------------------------------------------------
    doc = '{"format": 3, "header": {}, "steps": [{"kind": "act", "verb": "type", "value": "{{pass}}", "locator": {"role": "textbox", "name": "Password"}}]}'
    mcp("sec-flow-run-refuses-a-placeholder", "P8-40",
        [opened("$FIXTURE_URL/login.html"), tool("iris_flow", {"session": "$sid", "action": "run", "path": "ph.json"}), closed()],
        "a flow that still carries `{{pass}}` is refused by `flow.run` (it would type the PROFILE's credential rather than the caller's)",
        "security-flow", env=ENV_B, session_rules=True, needs=["browser"], fixture={"files": {"login.html": LOGIN}},
        state={"files": {"$CFG/iris/flows/ph.json": doc}}, timeout_s=120)
    cli("sec-flow-validate-placeholder", "P8-22", ["flow", "validate", "ph.json", "--json"],
        "`flow validate` reads STRUCTURE: a flow carrying `{{pass}}` is a valid document (the refusal is `flow run`'s, above)",
        "security-flow", state={"files": {"$CFG/iris/flows/ph.json": doc}})
    cli("sec-flow-validate-upload-kind", "P8-22", ["flow", "validate", "up.json", "--json"],
        "`flow validate` refuses a step of kind `upload`: it is not one iris can replay",
        "security-flow", state={"files": {"$CFG/iris/flows/up.json":
                                           '{"format": 4, "header": {}, "steps": [{"kind": "upload", "locator": {"role": "button", "name": "Attach"}, "paths": ["a.txt"]}]}'}})


_build()
