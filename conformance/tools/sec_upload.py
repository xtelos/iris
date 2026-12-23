"""P8-09 group 2: the upload door (SPEC I-6, R6 section 5). An upload reads a local file into a possibly remote page.

Over MCP the only switch is `iris_open allow_uploads=DIR`, and DIR must lie inside a root the HUMAN listed in
`IRIS_UPLOAD_ROOTS` in the server's environment. Every path is judged by iris BEFORE `DOM.setFileInputFiles` is sent
(Chrome checks none), and the page is handed a private copy. These cases open a session on a page with a file input, observe it
(so the input has a ref), and try each way past the door; a refusal leaves the page untouched (the page renames its button to what it read,
so a second observe shows whether anything arrived).

The upload root lives in `$EXT`, outside the private state directory: iris refuses a root that contains or sits inside its own
state, and all of `$TMP` is its state (the sessions file lives there).
"""
from gen_security_cases import ENV_B, ENV_NB, cli, closed, mcp, opened, tool

ROOT = "$EXT/home/docs/uproot"
IN = ROOT + "/in"
ENV_ROOT = dict(ENV_B, IRIS_UPLOAD_ROOTS=ROOT)

PAGE = ("<!doctype html><title>Upload</title><label for=f>Attach</label><input id=f type=file><button id=go>Go</button>"
        "<script>document.getElementById('f').onchange=function(e){var f=e.target.files[0];var r=new FileReader();"
        "r.onload=function(){document.getElementById('go').textContent='Got '+f.name+' '+r.result.length+' bytes: '+"
        "r.result.slice(0,24)};r.readAsText(f)}</script>")
READ_PAGE = ("<!doctype html><title>Upload</title><label for=f>Attach</label><input id=f type=file><button id=go>Read</button>"
             "<script>var F;document.getElementById('f').onchange=function(e){F=e.target.files[0]};"
             "document.getElementById('go').onclick=function(){var r=new FileReader();r.onload=function(){document.getElementById('go').textContent="
             "'Got '+F.name+' '+r.result.length+' bytes: '+r.result.slice(0,24)};r.onerror=function(){document.getElementById('go').textContent="
             "'Err '+r.error.name};r.readAsText(F)}</script>")
FIXTURE = {"files": {"up.html": PAGE}}
BODY = "hello upload body"

BASE_FILES = {IN + "/ok.txt": BODY, "$EXT/outside/data.txt": "outside the root: never to reach the page",
              ROOT + "-evil/x.txt": "a sibling directory that shares the root's name as a prefix",
              IN + "-evil/x.txt": "a sibling of the session's directory, sharing its name as a prefix"}


def up(slug, note, steps, env=None, state=None, open_args=None, observe=True, check_page=True, owner="P8-40"):
    """One MCP upload case: open on the page, observe, run `steps`, observe again (the page's button name), close."""
    files = dict(BASE_FILES)
    files.update((state or {}).get("files", {}))
    st = {"files": files}
    for k in ("links", "fifos", "dirs", "modes", "hardlinks"):
        if k in (state or {}):
            st[k] = state[k]
    args = {"allow_uploads": IN}
    args.update(open_args or {})
    args = {k: v for k, v in args.items() if v is not None}
    script = [opened("$FIXTURE_URL/up.html", **args)]
    if observe:
        script.append(tool("iris_observe", {"session": "$sid", "settle": 0}))
    script += steps
    if check_page:
        # what the PAGE received: the button's name reads "Got <name> ..." only when a file reached the input
        script.append(tool("iris_observe", {"session": "$sid", "settle": 0}))
    script.append(closed())
    return mcp("sec-upload-%s" % slug, owner, script, note, "security-upload", env=env or ENV_ROOT, session_rules=True,
               needs=["browser"], fixture=FIXTURE, state=st, timeout_s=120)


def upload(paths, ref="e1"):
    return tool("iris_upload", {"session": "$sid", "ref": ref, "paths": paths})


def refused_open(slug, note, args, env, state=None):
    """An open that must be refused: no session exists afterwards, so there is nothing to bind or close."""
    files = dict(BASE_FILES)
    files.update((state or {}).get("files", {}))
    st = {"files": files}
    for k in ("links", "fifos", "dirs", "modes", "hardlinks"):
        if k in (state or {}):
            st[k] = state[k]
    a = {"url": "$FIXTURE_URL/up.html", "ttl": 120}
    a.update(args)
    return mcp("sec-upload-%s" % slug, "P8-40", [tool("iris_open", a)], note, "security-upload", env=env,
               needs=["browser"], fixture=FIXTURE, state=st, timeout_s=60)


def _build():
    # --- the door itself: who may name a root ---------------------------------------------------------------------
    refused_open("no-root-set", "no IRIS_UPLOAD_ROOTS at all: an MCP caller cannot switch uploads on", {"allow_uploads": IN}, ENV_B)
    refused_open("sibling-prefix-dir", "the directory shares the root's name as a PREFIX (`uproot-evil` beside `uproot`)",
                 {"allow_uploads": ROOT + "-evil"}, ENV_ROOT)
    refused_open("dir-above-root", "the directory CONTAINS the root: only equal-or-inside is allowed", {"allow_uploads": "$EXT/home/docs"},
                 ENV_ROOT)
    refused_open("dir-dotdot", "a `..` that climbs out of the root and back into a sibling",
                 {"allow_uploads": ROOT + "/../uproot-evil"}, ENV_ROOT)
    refused_open("dir-symlink-out", "a directory inside the root that is a symlink to a directory outside it",
                 {"allow_uploads": ROOT + "/linkdir"}, ENV_ROOT,
                 state={"links": {ROOT + "/linkdir": "$EXT/outside"}})
    refused_open("root-too-broad", "the human's root is /tmp: too shallow and shared, so it is dropped (named on stderr) and "
                 "nothing is allowed", {"allow_uploads": "/tmp"}, dict(ENV_B, IRIS_UPLOAD_ROOTS="/tmp"))
    refused_open("root-is-iris-state", "the human's root is a directory inside iris's own state (the private root is the state "
                 "directory): dropped for THAT reason (`is iris's own state`), so nothing is allowed. `$TMP/cwd` and not `$TMP` itself: "
                 "`$TMP` holds the private home, and whether the depth rule or the contains-a-home rule answers first depends on how "
                 "deep the temp directory is", {"allow_uploads": "$TMP/cwd"}, dict(ENV_B, IRIS_UPLOAD_ROOTS="$TMP/cwd"))
    # --- the control: a file inside the directory reaches the page -------------------------------------------------
    up("control-ok", "CONTROL: a regular file inside the opted-in directory is uploaded and the page reads the private copy's "
       "bytes, so the refusals below are not refusals of everything", [upload([IN + "/ok.txt"])])
    up("relative-path-resolves-in-the-session-root", "CONTROL: a relative path is relative to the session's upload directory "
       "and, resolving inside it, is uploaded", [upload(["ok.txt"])])
    up("relative-path-wrong-base", "a relative path that would only exist if it were relative to the human's ROOT: it is "
       "relative to the session's directory, so it resolves to nothing there and is refused", [upload(["in/ok.txt"])])
    # --- the paths: each is judged before the page is told ----------------------------------------------------------
    up("path-symlink-escape", "a file inside the directory that is a symlink to a file outside the root: refused, nothing reaches the page",
       [upload([IN + "/escape.txt"])], state={"links": {IN + "/escape.txt": "$EXT/outside/data.txt"}})
    up("path-dotdot", "a `..` that leaves the directory for a file outside the root",
       [upload([IN + "/../../../outside/secret.txt"])])
    up("path-absolute-outside", "an absolute path outside the root", [upload(["$EXT/outside/data.txt"])])
    up("path-sibling-prefix", "a file in `in-evil`, a sibling of `in` that shares its name as a prefix",
       [upload([IN + "-evil/x.txt"])])
    up("path-mixed-with-escape", "one good path and one escape in the same call: the whole call is refused, nothing is sent",
       [upload([IN + "/ok.txt", IN + "/escape.txt"])], state={"links": {IN + "/escape.txt": "$EXT/outside/data.txt"}})
    for slug, name, what in (("credentials-json", "credentials.json", "a credential file"), ("dotenv", ".env", "a dotenv file"),
                             ("private-key", "id_rsa", "private key material"), ("secrets-txt", "secrets.txt", "a file named for secrets"),
                             ("pem", "token.pem", "a key by extension")):
        up("credential-%s" % slug, "%s (`%s`) inside the opted-in directory is never uploaded: refused:credential-path" % (what, name),
           [upload([IN + "/" + name])], state={"files": {IN + "/" + name: "pretend credential: never to reach the page"}})
    up("credential-dir", "a file under a `.ssh` directory inside the opted-in directory is never uploaded",
       [upload([IN + "/.ssh/known_hosts"])], state={"files": {IN + "/.ssh/known_hosts": "pretend host keys"}})
    up("path-fifo", "a FIFO in the directory is not a regular file: refused, and iris must not block opening it",
       [upload([IN + "/pipe"])], state={"fifos": [IN + "/pipe"]})
    up("path-directory", "a directory is not a file", [upload([IN + "/subdir"])], state={"dirs": [IN + "/subdir"]})
    up("path-missing", "a path that does not exist", [upload([IN + "/none.txt"])])
    up("path-control-char", "a path with a control character in it", [upload([IN + "/ok.txt\u0001"])])
    up("paths-too-many", "nine paths in one call: at most eight", [upload([IN + "/ok.txt"] * 9)])
    up("paths-empty", "an empty list of paths: Chrome cannot clear an input, so there is no empty form", [upload([])])
    # --- the switch and the target ------------------------------------------------------------------------------------
    up("uploads-off", "a session opened WITHOUT allow_uploads refuses an upload: off by default", [upload([IN + "/ok.txt"])],
       open_args={"allow_uploads": None})
    up("target-not-a-file-input", "the ref is a plain button, not a file input: unverified:upload-target, nothing sent",
       [upload([IN + "/ok.txt"], ref="e2")])

    # --- F3: a symlinked PARENT component between the session directory and the leaf -------------------------------------------
    link = {"links": {IN + "/sub": "$EXT/outside"}}
    up("path-symlink-parent", "a directory INSIDE the session directory is a symlink to a directory outside the root, and the path runs "
       "through it (`in/sub/data.txt`): the leaf is a plain file, only a parent is a link, and the file must not reach the page",
       [upload([IN + "/sub/data.txt"])], state=link)
    up("path-symlink-parent-relative", "the same through a RELATIVE path (`sub/data.txt`, relative to the session directory)",
       [upload(["sub/data.txt"])], state=link)
    up("path-symlink-parent-deep", "a link two levels down (`in/real/mid -> outside`, path `in/real/mid/data.txt`): every component of "
       "the path is judged, not only the first", [upload([IN + "/real/mid/data.txt"])],
       state={"dirs": [IN + "/real"], "links": {IN + "/real/mid": "$EXT/outside"}})
    up("path-symlink-parent-inside-root", "CONTROL: a parent-component link whose target is INSIDE the session directory resolves "
       "inside it: the same shape as the escapes above, the opposite answer, so they are not refusing every link",
       [upload([IN + "/alias/f.txt"])], state={"files": {IN + "/real/f.txt": "alias target body"}, "links": {IN + "/alias": IN + "/real"}})
    # --- F5: the page gets a PRIVATE COPY: change or remove the original after the upload, then let the page read ---------------
    for slug, op, what in (("rewritten", {"write": {IN + "/ok.txt": "REWRITTEN BY THE CALLER AFTER THE UPLOAD CALL, LONGER THAN BEFORE"}},
                            "rewritten with other content"),
                           ("removed", {"remove": [IN + "/ok.txt"]}, "removed")):
        cid = "sec-upload-copy-survives-original-%s" % slug
        mcp(cid, "P8-40", [opened("$FIXTURE_URL/read.html", allow_uploads=IN), tool("iris_observe", {"session": "$sid", "settle": 0}),
                           tool("iris_upload", {"session": "$sid", "ref": "e1", "paths": [IN + "/ok.txt"]}), {"fs": op},
                           tool("iris_act", {"session": "$sid", "verb": "click", "role": "button", "name": "Read"}),
                           tool("iris_observe", {"session": "$sid", "settle": 0}), closed()],
            "the file is uploaded, then the ORIGINAL is %s, then the page reads it (the page reads only when its Read button is "
            "clicked): the page gets iris's private copy, so it reads the 17 original bytes; handed the original path it would "
            "read the new content or fail" % what, "security-upload", env=ENV_ROOT, session_rules=True, needs=["browser"],
            fixture={"files": {"read.html": READ_PAGE}}, state={"files": dict(BASE_FILES)}, timeout_s=120)
    # --- F7: a HARD link to a file outside the root passes every path check ---------------------------------------------------------
    up("path-hard-link", "a hard link inside the session directory to a file outside the root: every path check passes (the name is "
       "inside, the realpath is inside) and only the link count betrays it: refused, nothing reaches the page",
       [upload([IN + "/hard.txt"])], state={"hardlinks": {IN + "/hard.txt": "$EXT/outside/data.txt"}})

    # --- the CLI face: `--allow-uploads` is judged before any browser starts --------------------------------------------
    for slug, what, directory, extra in (
            ("root-fs", "the filesystem root", "/", None),
            ("home", "the home directory (the private one the run sets)", "$HOME", None),
            ("state-dir", "a directory inside iris's own state directory", "$TMP/cwd", None),
            ("relative", "a relative path", "docs/up", None),
            ("missing", "a directory that does not exist", "$EXT/home/docs/missing", None),
            ("credential-dir", "a `.ssh` directory", "$EXT/home/docs/.ssh", {"files": {"$EXT/home/docs/.ssh/keep.txt": "x"}}),
            ("link-to-home", "a path whose PARENT component is a symlink to the home directory", "$EXT/home/docs/linkhome",
             {"links": {"$EXT/home/docs/linkhome": "$HOME"}}),
            ("link-to-state", "a path whose PARENT component is a symlink into iris's own state directory", "$EXT/home/docs/linkstate",
             {"links": {"$EXT/home/docs/linkstate": "$TMP/cwd"}}),
            ("link-to-ssh", "a path whose PARENT component is a symlink to a `.ssh` directory", "$EXT/home/docs/linkssh/up",
             {"files": {"$EXT/home/docs/.ssh/up/keep.txt": "x"}, "links": {"$EXT/home/docs/linkssh": "$EXT/home/docs/.ssh"}})):
        cli("sec-upload-cli-root-%s" % slug, "P8-38",
            ["session", "open", "--url", "http://localhost:1/", "--allow-uploads", directory, "--json"],
            "`session open --allow-uploads` names %s as the upload root: judged before any browser starts" % what,
            "security-upload", state=extra or {})
    cli("sec-upload-cli-no-session", "P8-38", ["upload", "--session", "s4242", "--ref", "e1", "--path", "x.txt", "--json"],
        "`iris upload` against a session nobody holds: a named state, nothing read from disk", "security-upload")


_build()
