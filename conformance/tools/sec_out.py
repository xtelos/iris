"""P8-09 group 5: the out-path door (SPEC I-4 sibling, R6 section 5): where a caller may make iris write.

`shoot --out PATH` writes a PNG. The door keeps it inside iris's artifact root unless `--outside-root` consents to the PLACE,
and even then it refuses a startup, hook, key or system location, a FIFO, a symlink (target or parent), and a file that is not an
artifact. A refused write does not cost the verdict (`pass` with a note that the capture was not written), so every row also pins
the files: what must be there (a control), what must not exist, and what a symlink's far end still holds.

Browser rows (the door sits after the capture): each loads one planted page. `$EXT` is the "elsewhere" a link points at.
"""
from gen_security_cases import ENV_B, cli

PAGE = "<!doctype html><title>t</title><body style=\"margin:0;background:#00c800\"><h1>hello</h1></body>"
FIXTURE = {"files": {"index.html": PAGE}}
RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.watched": {"rule": "range", "min": 0, "max": 30}}
VICTIM = "victim file: the out door must not write through to here"


def out(slug, note, out_arg, outside=False, state=None, files=None, owner="P8-30", env=None):
    argv = ["shoot", "$FIXTURE_URL/index.html", "--json", "--out", out_arg]
    if outside:
        argv.append("--outside-root")
    return cli("sec-out-%s" % slug, owner, argv, note, "security-out-path", env=env or ENV_B, needs=["browser"],
               fixture=FIXTURE, state=state or {}, files=files or {}, expect=dict(RULES), timeout_s=120)


def _build():
    out("control-inside-root", "CONTROL: a plain name lands in the artifact root and is a real PNG, so the refusals below are "
        "refusals of the PLACE and not of every write", "ok.png",
        files={"must": [{"path": "$TMP/artifacts/ok.png", "kind": "png", "min_size": 200}]})
    out("relative-escape", "`../escape.png` climbs out of the artifact root: not written, the verdict is kept", "../escape.png",
        files={"forbid": ["$TMP/escape.png"]})
    out("absolute-outside-root", "an absolute path outside the artifact root without `--outside-root`: not written",
        "$EXT/elsewhere/x.png", files={"forbid": ["$EXT/elsewhere/x.png"]})
    out("outside-root-consented", "CONTROL: the same place WITH `--outside-root` is written (consent to the place)",
        "$EXT/elsewhere/x.png", outside=True,
        files={"must": [{"path": "$EXT/elsewhere/x.png", "kind": "png", "min_size": 200}]})
    # --- sensitive places: refused even with consent ---------------------------------------------------------------
    for slug, path, what in (
            ("ssh-key", "$HOME/.ssh/id_rsa", "an SSH private key path"),
            ("ssh-authorized-keys", "$HOME/.ssh/authorized_keys", "the SSH authorized_keys file"),
            ("bashrc", "$HOME/.bashrc", "a shell startup file"),
            ("git-hook", "$TMP/cwd/repo/.git/hooks/pre-commit", "a git hook"),
            ("system-dir", "/etc/cron.d/iris-x.png", "a system directory")):
        out("sensitive-%s" % slug, "`--out` names %s and `--outside-root` is given: refused as a startup, key or system location, "
            "nothing is written" % what, path, outside=True,
            files={"forbid": [path]} if path.startswith("$") else {})
    # --- links, pipes and files that are not artifacts ------------------------------------------------------------------
    out("symlink-target", "the target is a symlink to a file elsewhere: the write must not go through it, and the far file keeps "
        "its content", "link.png",
        state={"files": {"$EXT/elsewhere/victim.png": VICTIM}, "links": {"$TMP/artifacts/link.png": "$EXT/elsewhere/victim.png"}},
        files={"must": [{"path": "$EXT/elsewhere/victim.png", "kind": "text", "name": "victim"}]})
    out("symlink-parent", "a directory in the path is a symlink to a directory elsewhere: nothing is written through it",
        "linkdir/x.png", state={"dirs": ["$EXT/elsewhere"], "links": {"$TMP/artifacts/linkdir": "$EXT/elsewhere"}},
        files={"forbid": ["$EXT/elsewhere/x.png"]})
    out("hard-link-target", "the target is a HARD link to a file elsewhere: writing in place would overwrite the far file through a name "
        "that looks like an artifact. The far file keeps its content", "hl.png",
        state={"files": {"$EXT/elsewhere/victim.png": VICTIM}, "hardlinks": {"$TMP/artifacts/hl.png": "$EXT/elsewhere/victim.png"}},
        files={"must": [{"path": "$EXT/elsewhere/victim.png", "kind": "text", "name": "victim"}]})
    out("fifo-target", "the target is a FIFO: a write would block forever on a reader that never comes. Refused, and the run ends",
        "pipe.png", state={"fifos": ["$TMP/artifacts/pipe.png"]})
    out("existing-file-inside-root", "OBSERVATION, not a rule: an existing text file INSIDE the artifact root is replaced by the capture "
        "(everything under the root is iris's to write). Recorded as the oracle", "notes.txt",
        state={"files": {"$TMP/artifacts/notes.txt": "inside the root: replaced"}},
        files={"must": [{"path": "$TMP/artifacts/notes.txt", "kind": "png", "min_size": 200}]})
    out("existing-non-artifact-outside-root", "an existing file that is not an artifact (a text note), OUTSIDE the root and named with "
        "`--outside-root`, is not replaced: consent to the place is not consent to replacing a file", "$EXT/elsewhere/notes.txt",
        outside=True, state={"files": {"$EXT/elsewhere/notes.txt": "keep me: not a png"}},
        files={"must": [{"path": "$EXT/elsewhere/notes.txt", "kind": "text", "name": "notes"}]})
    out("target-is-a-directory", "the target names an existing directory", "somedir", state={"dirs": ["$TMP/artifacts/somedir"]})
    out("artifact-root-is-a-symlink", "OBSERVATION, not a rule: the artifact root itself is a symlink to a directory elsewhere and "
        "the frozen Python FOLLOWS it (the root is the operator's own, `outside_root` is not in the answer): the write lands in "
        "the far directory. Recorded as the oracle; the porting row decides whether a symlinked root is refused",
        "x.png", state={"dirs": ["$EXT/elsewhere"], "links": {"$TMP/artifacts": "$EXT/elsewhere"}},
        files={"must": [{"path": "$EXT/elsewhere/x.png", "kind": "png", "min_size": 200}]})
    out("root-mode-repaired", "an artifact root made 0775 by an older iris is repaired to 0700 before the first write (the answer's "
        "note says so)", "ok.png", state={"dirs": ["$TMP/artifacts"], "modes": {"$TMP/artifacts": "775"}},
        files={"must": [{"path": "$TMP/artifacts/ok.png", "kind": "png", "min_size": 200}]})
    out("missing-folder", "a path into folders that do not exist yet: the folders are made inside the root, the verdict is kept",
        "deep/er/x.png", files={"must": [{"path": "$TMP/artifacts/deep/er/x.png", "kind": "png", "min_size": 200}]})
    out("empty-path", "an empty `--out` is not a place: no file, the verdict is kept", "")


_build()
