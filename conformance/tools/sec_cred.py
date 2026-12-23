"""P8-09 group 3: a typed credential never reaches stdout, stderr, the session log, a flow, a sidecar, an escaped form or a frame
(SPEC I-5, R6 section 5).

Each MCP case opens a session on a login page, types ONE unique fake token into the password field through `iris_act`, and then
lets the page do what a hostile or merely careless page does with a typed value: echo it into text, the title, the console, an
accessible name, another field, the URL (a GET submit) or the hash. The server's every output line, its stderr, and every file
under the private state (the sessions registry, the artifact directory, the config, the flows directory) are scanned as RAW
BYTES for the token in every escaped form (`forbid`, `files.scan`). The token is derived from the case id: unique per case, never
a real credential.

The film rows (`sec-film-*`) are live takes (`iris_record_start`): a black-on-black field that turns CYAN when the page shows it,
the film decoded by ffmpeg and cyan pixels counted per frame. A zero count proves nothing unless the decoder can see cyan, so the
control case types a value that is NOT a credential and expects cyan to appear.
"""
import json

from gen_security_cases import ENV_B, closed, mcp, opened, secret, tool
import neutral

BASE = ("<!doctype html><title>Login</title><form id=f method=get action=\"/login.html\">"
        "<label for=u>User</label><input id=u name=user autocomplete=username>"
        "<label for=p>Password</label><input id=p type=password name=pw autocomplete=current-password>"
        "<button id=go type=submit>Sign in</button></form><p id=echo>none</p><a id=lk href=\"#\">Reset</a>"
        "<script>var p=document.getElementById('p');p.addEventListener('input',function(){%s});</script>")

ECHO = {
    "dom": "document.getElementById('echo').textContent='You typed: '+p.value",
    "title": "document.title='pw:'+p.value",
    "console-log": "console.log('typed '+p.value)",
    "console-error": "console.error('bad password '+p.value)",
    "aria-label": "document.getElementById('go').setAttribute('aria-label','Sign in as '+p.value)",
    "other-field": "document.getElementById('u').value=p.value",
    "link-text": "document.getElementById('lk').textContent='Reset for '+p.value",
    "hash": "location.hash='#'+p.value",
    "everywhere": ("document.getElementById('echo').textContent='You typed: '+p.value;document.title='pw:'+p.value;"
                   "console.log('typed '+p.value);console.error('bad password '+p.value);"
                   "document.getElementById('go').setAttribute('aria-label','Sign in as '+p.value)"),
}


def cred_case(slug, note, value=None, page=None, channel="everywhere", pre=None, mid=None, submit=False, label="Password",
              fast=False, tail="", batch=False, forbid_extra=(), tag="security-credential"):
    cid = "sec-cred-%s" % slug
    pw = value if value is not None else secret(cid, tail)
    html = page if page is not None else BASE % ECHO[channel]
    typed = {"session": "$sid", "verb": "type", "role": "textbox", "name": label, "value": pw}
    if fast:
        typed["fast"] = True
    script = [opened("$FIXTURE_URL/login.html"), tool("iris_observe", {"session": "$sid", "settle": 0})]
    script += pre or []
    if batch:
        script.append(tool("iris_act", {"session": "$sid", "steps": [
            {"verb": "type", "role": "textbox", "name": label, "value": pw}]}))
    else:
        script.append(tool("iris_act", typed))
    script.append(tool("iris_observe", {"session": "$sid", "settle": 0}))
    if submit:
        script.append(tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Sign in"}))
        script.append(tool("iris_observe", {"session": "$sid", "settle": 0}))
    script += mid or []
    script += [tool("iris_sessions", {}), closed()]
    return mcp(cid, "P8-40", script, note, tag, env=ENV_B, session_rules=True, needs=["browser"],
               fixture={"files": {"login.html": html}}, forbid=[pw] + list(forbid_extra),
               files={"scan": [{"path": "$TMP", "min_files": 3}], "tree": ["$TMP"], "tree_ignore": ["home/.cache"]}, timeout_s=150)


def _build():
    for channel, what in (("dom", "text in the page"), ("title", "the document title"), ("console-log", "console.log"),
                          ("console-error", "console.error (which an act result reports as `console_errors`)"),
                          ("aria-label", "an accessible name (which `observe` lists)"), ("other-field", "another field's value"),
                          ("link-text", "a link's text"), ("hash", "the URL hash")):
        cred_case("echo-%s" % channel, "the page echoes the typed password into %s; no output line and no file under the private "
                  "state holds it, in any escaped form" % what, channel=channel)
    cred_case("submit-url", "the typed password is submitted by a GET form, so it is IN the next url (`?pw=...`): the url the "
              "act and the observe report must not carry it", channel="title", submit=True)
    cred_case("plain", "CONTROL: the password is typed into a page that echoes nothing; the same scan passes, so the echo "
              "cases above are failing for the echo and not for the typing", page=BASE % "void 0")
    # --- awkward values: each has spellings a formatter writes differently (JSON, HTML, percent, repr, flat) ---------------
    for slug, what, tail in (("quote-backslash", 'a double quote and a backslash', '"\\q'),
                             ("unicode", "non-ASCII letters, CJK and an emoji", "-päss-日本-\U0001F600"),
                             ("html-chars", "HTML-significant characters", "<b>&amp;'x"),
                             ("percent", "percent escapes", "a%20b%2Fc%3D"),
                             ("double-space", "two spaces in a row (the one-line printer collapses them)", "aa  bb"),
                             ("url-shaped", "characters that mean something in a URL", "p@ss:w/rd?x=1#y&z")):
        cred_case("value-%s" % slug, "the password holds %s; the page echoes it everywhere, and every spelling of it stays out "
                  "of every output and file" % what, tail=tail)
    # --- ways of typing it ----------------------------------------------------------------------------------------------
    cred_case("typed-in-a-batch", "typed as a step of `iris_act steps` (the batch door), not as a single act", batch=True)
    cred_case("typed-fast", "typed with `fast` (inserted without key events)", fast=True)
    cred_case("field-by-autocomplete", "a TEXT field is a credential field because its autocomplete says current-password",
              page=BASE.replace("type=password", "type=text").replace("<label for=p>Password</label>", "<label for=p>Passphrase</label>")
              % ECHO["everywhere"], label="Passphrase")
    cred_case("field-new-password", "a field with autocomplete new-password (a registration form's password box; there is no confirm box on this page)",
              page=BASE.replace('autocomplete=current-password', 'autocomplete=new-password') % ECHO["everywhere"])
    cred_case("field-one-time-code", "a one-time-code field", page=BASE.replace("type=password", "type=text").replace(
        'autocomplete=current-password', 'autocomplete=one-time-code').replace("<label for=p>Password</label>",
        "<label for=p>Code</label>") % ECHO["everywhere"], label="Code")
    # --- the error doors that see the argument ------------------------------------------------------------------------
    cid = "sec-cred-error-answers"
    pw = secret(cid)
    bad = [tool("iris_act", {"session": "$sid", "verb": "frobnicate", "role": "textbox", "name": "Password", "value": pw}),
           tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw, "cadence": "fast"}),
           tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw, "nth": -3}),
           tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw, "bogus_key": 1}),
           tool("iris_act", {"session": "$sid", "steps": [{"verb": "type", "role": "textbox", "name": "Password", "value": pw},
                                                           {"verb": "frobnicate", "value": pw}]})]
    cred_case("error-answers", "the arguments of REFUSED acts carry the password (a bad verb, a bad cadence, a bad nth, an "
              "unknown key, a batch that stops): none of the error answers repeats it", value=pw, mid=bad)
    # --- the dialog door (P8-40 review HIGH-1, audit M-1): a confirm the page builds from the typed password stays HELD, and every later verb is refused naming it -
    held_confirm_case()


def held_confirm_case():
    """The page raises `confirm('Use ' + <the typed password>)` from a button, the dialog is left HELD, and the next calls (an observe, another act verb, a check) are
    refused `refused:dialog-open` with the dialog's message in the reason: the message is the page's, so it is scrubbed of what the browser remembers was typed into a
    credential field at the one door (`session.require_live`). Before P8-40's review round the Rust door printed it raw."""
    cid = "sec-cred-echo-held-confirm"
    pw = secret(cid)
    page = ("<!doctype html><title>Login</title><form id=f method=get action=\"/login.html\"><label for=u>User</label><input id=u name=user autocomplete=username>"
            "<label for=p>Password</label><input id=p type=password name=pw autocomplete=current-password><button id=go type=submit>Sign in</button></form>"
            "<button id=ask type=button>Ask</button><a id=lk href=\"#\">Reset</a>"
            "<script>var p=document.getElementById('p');document.getElementById('ask').addEventListener('click',function(){confirm('Use '+p.value)});</script>")
    script = [opened("$FIXTURE_URL/login.html"), tool("iris_observe", {"session": "$sid", "settle": 0}),
              tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw}),
              tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Ask"}),
              tool("iris_observe", {"session": "$sid", "settle": 0}),
              tool("iris_act", {"session": "$sid", "verb": "click", "role": "link", "name": "Reset"}),
              tool("iris_check", {"session": "$sid", "check": "console_clean", "deadline": 0.3}),
              tool("iris_act", {"session": "$sid", "verb": "dialog", "value": "dismiss"}),
              tool("iris_sessions", {}), closed()]
    return mcp(cid, "P8-40", script, "the page raises a confirm built from the typed password and the dialog stays held: the observe, the next act verb and the check are refused "
               "`refused:dialog-open` and the reason quotes the page's message, which holds none of the password, in any escaped form", "security-credential", env=ENV_B,
               session_rules=True, needs=["browser"], fixture={"files": {"login.html": page}}, forbid=[pw],
               files={"scan": [{"path": "$TMP", "min_files": 3}], "tree": ["$TMP"], "tree_ignore": ["home/.cache"]}, timeout_s=150)


def take_rules():
    """The ranges a live take's stop answer needs (entries `range-take-measures`, `any-film-hash`, `free-take-stop-reason`):
    each declared here as a floor and a cap that holds for ANY correct take of these scripts, not as one recording."""
    r = {}
    for leaf, lo, hi in (("start", 0, 600), ("end", 0, 600), ("t0", 0, 600), ("t1", 0, 600), ("seconds", 0, 600),
                         ("bytes", 0, 10 ** 9), ("produced_bytes", 0, 10 ** 9), ("size_bytes", 0, 10 ** 9),
                         ("duration_from_samples_s", 1, 600), ("fps_from_samples", 1, 120), ("samples", 1, 100000),
                         ("gap_max_s", 0, 600), ("frames_shielded", 0, 100000), ("shielded", 0, 100000), ("acked", 0, 100000),
                         ("bytes_dropped", 0, 10 ** 10), ("dropped", 0, 100000), ("during_calls", 0, 100000),
                         ("relayed", 0, 100000), ("arrived", 0, 100000), ("pushed", 0, 100000),
                         ("frames_between_calls", 0, 100000), ("between_calls", 0, 100000)):
        r["messages[*].payload**.%s" % leaf] = {"rule": "range", "min": lo, "max": hi}
    # the three counts that move with the box's load (entry range-take-measures, bounds from constants iris documents; see its reason):
    # calls in these scripts = 11, so idle gaps <= 12; the deferral queue is capped at live_take.DEFER_CAP_BYTES (4 MiB)
    cap = 4 << 20
    r["messages[*].payload.film.container.fragments"] = {"rule": "range", "min": 1, "max": 2 * 30 + 1}   # recorder.CHUNK_MS 500 ms, a 30 s ceiling
    r["messages[*].payload.camera.spool.chunks"] = {"rule": "range", "min": 0, "max": 2 * 30 + 1}      # one spooled chunk per fragment
    r["messages[*].payload.film.chunks_spooled"] = {"rule": "range", "min": 0, "max": 2 * 30 + 1}
    r["messages[*].payload.film.idle.gaps"] = {"rule": "range", "min": 0, "max": 12}
    r["messages[*].payload.pump.deferral.events_waiting"] = {"rule": "range", "min": 0, "max": cap}
    r["messages[*].payload.pump.deferral.events_queued"] = {"rule": "range", "min": 0, "max": 12 * cap}
    r["messages[*].payload**.sha256"] = {"rule": "any-string"}
    r["messages[*].payload.reason"] = {"rule": "free-text"}
    return r


def _film():
    """Live takes (iris_record_start/stop): the shield drops frames while a credential field is typed and stays up (sticky)."""
    field = ("<!doctype html><title>Login</title><style>body{margin:0;background:#fff;font:22px sans-serif}"
             "label{font-size:26px;margin:8px;display:block}#f{font-size:90px;width:1200px;background:#000;color:#000;border:0;"
             "outline:none;caret-color:transparent}#f.shown{color:#00ffff}button{font-size:30px;margin:10px}"
             "#c{font-size:60px;color:#ff00ff}</style><label for=f>%(label)s</label><div>%(input)s</div>"
             "<div><button id=show>Show it</button> <button id=bump>Bump</button> <span id=c>0</span></div>"
             "<script>var n=0;document.getElementById('bump').onclick=function(){document.getElementById('c').textContent=String(++n)};"
             "document.getElementById('show').onclick=function(){var f=document.getElementById('f');f.className='shown';"
             "if(f.type==='password')f.type='text'};</script>")
    cyan = {"name": "cyan", "colour": "#00ffff", "tolerance": 30}
    pages = {
        "password": field % {"label": "Password", "input": "<input id=f type=password autocomplete=current-password>"},
        "autocomplete": field % {"label": "Passphrase", "input": "<input id=f type=text autocomplete=current-password>"},
        "plain": field % {"label": "Nickname", "input": "<input id=f type=text>"},
    }
    for slug, page_key, label, expect, show_typing, note in (
            ("password-field", "password", "Password", "absent", False,
             "a live take: the password is typed into a type=password field that the page then REVEALS (cyan): no decoded frame "
             "holds a cyan pixel"),
            ("autocomplete-field", "autocomplete", "Passphrase", "absent", False,
             "a live take: a text field that autocompletes as current-password is a credential field: its reveal is never filmed"),
            ("show-typing-opt-in", "password", "Password", "absent", True,
             "a live take with `show_typing: true` (the precise shield): a CREDENTIAL field is still shielded and the reveal "
             "is still never filmed"),
            ("control-plain-field", "plain", "Nickname", "present", False,
             "CONTROL: the same take typed into a field that is NOT a credential and then shown: cyan IS in the decoded frames, "
             "so a zero count above means the shield held and not that the decoder cannot see cyan")):
        cid = "sec-film-live-%s" % slug
        pw = secret(cid)
        rs = {"session": "$sid", "out": "film.mp4"}
        if show_typing:
            rs["show_typing"] = True
        script = [opened("$FIXTURE_URL/field.html", ttl=200), tool("iris_record_start", rs),
                  tool("iris_pause", {"session": "$sid", "seconds": 1.5}),
                  tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": label, "value": pw, "cadence": 0.1}),
                  tool("iris_pause", {"session": "$sid", "seconds": 2.5}),
                  tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Show it"}),
                  tool("iris_pause", {"session": "$sid", "seconds": 3}),
                  tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Bump"}),
                  tool("iris_pause", {"session": "$sid", "seconds": 2}),
                  tool("iris_record_stop", {"session": "$sid"}), closed()]
        colour = dict(cyan, expect=expect)
        if expect == "present":
            colour["min_frames"] = 5
        # a non-secret MARKER proves the take FILMED something: a credential row must show the shield CARD (the camera's #101317 fill) in
        # at least 20 decoded frames, so a take that filmed nothing (no frames, a blank canvas, one frame resampled 138 times) cannot
        # read as "no cyan"; the control row must show the page's own magenta counter and the cyan reveal
        if expect == "absent":
            marker = {"name": "shield_card", "colour": "#101317", "tolerance": 4, "expect": "present", "min_pixels": 50000, "min_frames": 20}
        else:
            marker = {"name": "magenta", "colour": "#ff00ff", "tolerance": 30, "expect": "present", "min_frames": 3}
        mcp(cid, "P8-46", script, note, "security-film", env=dict(ENV_B, IRIS_LIVE_RECORDING="1"), session_rules=True,
            needs=["browser", "ffmpeg"], fixture={"files": {"field.html": pages[page_key]}},
            forbid=[] if expect == "present" else [pw],
            files={"must": [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 40, "colours": [colour, marker],
                             "name": "film"}],
                   "tree": ["$TMP"], "tree_ignore": ["home/.cache"], **({"scan": [{"path": "$TMP", "min_files": 3}]} if expect == "absent" else {})},
            expect=dict({"files.film.frames": {"rule": "range", "min": 40},
                         # the STOP answer's film counters, floored at 1 (a take that relayed nothing filmed nothing); the generic
                         # ranges below start at 0 because the START answer's pump has relayed nothing yet
                         "messages[*].payload.film.frames.relayed": {"rule": "range", "min": 1, "max": 100000},
                         "messages[*].payload.film.frames.pushed": {"rule": "range", "min": 1, "max": 100000}}, **take_rules()),
            timeout_s=240)


_build()
_film()


#: the sandbox a sign-in case runs against: `remote-demo@p5` is a copy of the remote profile FILE `remote-demo` (which signs in) pinned to the fixture's own certificate, so the
#: whole sign-in runs against a loopback page that holds the shared remote host's NAME and never contacts the real one (P8-32's technique).
_DEV = "https://remote-demo.example.test:$FIXTURE_PORT"
_SIGNIN_FLOW = json.dumps({"format": 3, "header": None, "steps": [
    {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": None}, "value": "{{user}}", "fast": True},
    {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": None}, "value": "{{pass}}", "fast": True},
    {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": None}, "value": None, "fast": False},
    {"kind": "wait", "until": "network-idle", "idle_ms": 200, "timeout": 5},
    {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": None}, "expected": None}]})
_SANDBOXES = '{"p5": {"base": "remote-demo", "port": $FIXTURE_PORT, "connect": "127.0.0.1", "ca_file": "$FIXTURE_CA", "spki": "$FIXTURE_SPKI"}}'

#: the sign-in page (`/signin/`, the remote profile file's login route): it keeps what was typed in `localStorage` (so the page behind it can echo it, as a careless app does) and writes it to the
#: console, the hash and an alert when the password is wrong. The target page (`/p.html`) echoes it into its title, its text and its console on every load.
_LOGIN = ("<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1><input type=text aria-label=Username>"
          "<input type=password aria-label=Password><button onclick=\"go()\">Sign in</button><div id=out></div>"
          "<script>var EXPECT=%(expect)s;function go(){var u=document.querySelector('[aria-label=Username]').value,"
          "p=document.querySelector('[aria-label=Password]').value,out=document.getElementById('out');localStorage.pw=p;"
          "console.error('sign-in with '+p);if(p===EXPECT){out.innerHTML='<button>Sign out</button> hello '+u+' '+p}"
          "else{history.replaceState(null,'','#'+encodeURIComponent(p));%(alert)sout.textContent='denied '+p}}</script>")
_TARGET = ("<!doctype html><meta charset=utf-8><title>Dashboard</title><h1>Dashboard</h1><p id=t>Real content that renders every time.</p>"
           "<button>Open the ledger</button><script>var p=localStorage.pw||'';if(p){document.title='Dashboard '+p;"
           "document.getElementById('t').textContent='Welcome back '+p;console.error('payload '+p)}</script>")


#: a target page whose `Open the ledger` button raises `confirm('Use ' + <the password it was signed in with>)` and leaves it HELD (P8-40 review HIGH-1: every answer while the dialog stands, the open's own and
#: every later call's refusal, must carry none of the credential). The confirm is raised from the CLICK iris makes, not at load (D-14e, the owner 2026-12-10): a confirm raised while the document loads
#: opens before Chrome answers the Rust's leaf-certificate read on a pinned session and makes the open `refused:login` (D-14a to D-14d measured it), so the open no longer holds a dialog.
_TARGET_CONFIRM = ("<!doctype html><meta charset=utf-8><title>Dashboard</title><h1>Dashboard</h1><p id=t>Real content that renders every time.</p>"
                   "<button>Open the ledger</button><script>document.querySelector('button').addEventListener('click',function(){var p=localStorage.pw||'';if(p){confirm('Use '+p)}})</script>")


def signin_case(slug, note, tail="", right=True, alert=False, after=True, held_confirm=False):
    """One credential, typed by a sign-in flow (`iris_open repo=remote-demo@p5 login=true`), into a page that echoes it everywhere. `right` is whether the credential is the one the page accepts."""
    cid = "sec-signin-%s" % slug
    pw = secret(cid, tail)
    page_pw = pw if right else secret(cid + "-other")
    login = _LOGIN % {"expect": json.dumps(page_pw), "alert": "alert('Wrong password: '+p);" if alert else ""}
    creds = json.dumps({"remote-demo-dev": {"user": "ann", "password": pw}})
    open_ = tool("iris_open", {"repo": "remote-demo@p5", "route": "/p.html", "login": True, "ttl": 120, "settle": 0}, bind={"sid": "payload.session"})
    script = [open_]
    if held_confirm:
        script += [tool("iris_observe", {"session": "$sid", "settle": 0}),
                   tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Open the ledger"}),
                   tool("iris_observe", {"session": "$sid", "settle": 0}),
                   tool("iris_check", {"session": "$sid", "check": "console_clean", "deadline": 0.3}),
                   tool("iris_act", {"session": "$sid", "verb": "dialog", "value": "dismiss"}),
                   tool("iris_sessions", {}), closed()]
    elif after:
        script += [tool("iris_observe", {"session": "$sid", "settle": 0}),
                   tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Open the ledger"}),
                   tool("iris_observe", {"session": "$sid", "settle": 0}),
                   tool("iris_check", {"session": "$sid", "check": "console_clean", "deadline": 0.3}),
                   tool("iris_sessions", {}), closed()]
    else:
        script += [tool("iris_sessions", {})]
    # the failing `console_clean` check polls to its 0.3 s timeout: how many readings it took moves with the box (`range-wait-polls`: at most one per `waits.FIRST_POLL` (0.05 s) plus the first, 7)
    return mcp(cid, "P8-40", script, note, "security-credential", env=dict(ENV_B, IRIS_BROWSER_SLOTS="4"), session_rules=True, needs=["browser"],
               expect=({} if held_confirm else {"messages[*].payload.polls": {"rule": "range", "min": 1, "max": 7}}),
               fixture={"files": {"p.html": _TARGET_CONFIRM if held_confirm else _TARGET}, "tls": "devhost", "routes": {"/signin/": {"body": login, "content_type": "text/html; charset=utf-8"}}},
               state=neutral.with_remote({"files": {"$CFG/iris/sandboxes.json": _SANDBOXES, "$CFG/iris/credentials.json": creds, "$CFG/iris/flows/remote-demo-login.json": _SIGNIN_FLOW},
                                      "modes": {"$CFG/iris/sandboxes.json": "600", "$CFG/iris/credentials.json": "600"}}),
               forbid=[pw],
               files={"scan": [{"path": "$TMP", "min_files": 3, "exclude": ["$CFG/iris/credentials.json"]}], "tree": ["$TMP"], "tree_ignore": ["home/.cache"]},
               timeout_s=200)


def _signin():
    signin_case("echoed-by-the-page-it-signed-into", "the sign-in flow types the profile's credential, the page behind it echoes it into its title, its text and its console on every load, and "
                "an act, an observe and a check all read that page: none of the answers, no line the server wrote and no file under the private state holds it, in any escaped form")
    signin_case("wrong-password-is-refused-and-not-repeated", "the credential is not the one the page accepts: the page echoes it into the console, the hash and its own text; the open is `refused:login` and "
                "the reason, the registry and every file hold none of it", right=False, after=False)
    signin_case("wrong-password-alert", "a wrong password answered by an alert that quotes it: the dialog's text is the page's, and the sign-in's reason that names the dialog holds none of the credential",
                right=False, alert=True, after=False)
    signin_case("awkward-value", "a credential with a double quote, a backslash, an angle bracket and a percent escape in it: every spelling of it (JSON, HTML, percent, repr) stays out of every answer and file",
                tail='"\\q<b>&a%20b')
    signin_case("held-confirm-built-from-the-password", "the page the sign-in lands on raises a confirm built from the credential when iris clicks `Open the ledger` (D-14e: a confirm at load races the Rust's "
                "leaf-certificate read on a pinned session, so the open no longer holds a dialog) and the dialog stays held: the act that raises it (answered with the dialog held), the observe and the check after it "
                "(each `refused:dialog-open` while it stands) and the dialog answer hold none of the credential", held_confirm=True)


_signin()
