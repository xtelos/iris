"""P8-07: run ONE case against `$IRIS_BIN` in private state and return what it did.

Everything a run reads or writes is in a private root made for it (`$TMP`): HOME, XDG_CONFIG_HOME, XDG_STATE_HOME,
TMPDIR, IRIS_SESSIONS and IRIS_STATE point inside it, every other `IRIS_*` variable of the caller is dropped, and
`IRIS_IMPL_LOG` always names a file there (C-17). The recipe is the one `conformance/tools/extract_contract.py` uses
for its own isolation. The box's real state is never touched.

A run that did not do its work is reported as a NAMED failure, never as an empty answer to be compared:
`launch-failed`, `timeout`, `killed:<signal>`, `ran-nothing`, `stdout-not-json`, `mcp-*`. Time is `time.monotonic()`
(the wall clock steps on this box, `docs/gotchas/testing-and-gate.md`).

Pure stdlib, Python 3.10.
"""
import atexit
import base64
import errno
import glob
import hashlib
import http.server
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from conformance.harness import filmprobe
from conformance.harness import pngprobe
from conformance.harness import schema

ROOT = schema.ROOT
JSON_TEXT_TOKEN = "<json: compared as payload>"
DEFAULT_BIN = os.path.join(ROOT, "bin", "iris")
STANDIN_EXE = os.path.join(ROOT, "conformance", "standin", "chrome_standin.py")
_SHELL_GLOB = "~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell"
_CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css", ".txt": "text/plain", ".json": "application/json"}


def frozen_present():
    """Is the frozen Python's launcher in this tree (`bin/iris`)? Before the cutover it is; after, the oracle is the tag that kept it."""
    return os.path.isfile(DEFAULT_BIN)


def bin_path():
    """`$IRIS_BIN`, else the frozen `bin/iris` (a path that is only run while this tree still holds it: `binary_problem` says when it does not)."""
    return os.environ.get("IRIS_BIN") or DEFAULT_BIN


def binary_problem(binary):
    """None when `binary` is a file to run, else the named refusal: with `$IRIS_BIN` unset and no `bin/iris` in the tree there is no binary to replay against."""
    if os.path.isfile(binary):
        return None
    if binary == DEFAULT_BIN and not os.environ.get("IRIS_BIN"):
        return "no-binary: IRIS_BIN names no binary and %s is not in this tree: set IRIS_BIN to the Rust front (cd rust && cargo build -p iris --features conformance)" % DEFAULT_BIN
    return "no-binary: %s is not a file" % binary


_CONFORMANCE = {}
RESOLVE_VAR = "IRIS_CONFORMANCE_RESOLVE"


def _probe_env(root, table, resolve=False):
    env = {"PATH": os.defpath, "HOME": root, "XDG_CONFIG_HOME": root + "/c", "XDG_STATE_HOME": root + "/s", "TMPDIR": root,
           "IRIS_SESSIONS": root + "/sessions.json", "IRIS_STATE": root + "/servers.json", "IRIS_ROUTE_TABLE": table}
    if resolve:
        env[RESOLVE_VAR] = "1"
    return env


def conformance_problem(binary, resolve=False):
    """None when `binary` is a `--features conformance` build of the front, else why not.

    The honest probe: ask the build to do the one thing only that build does. `IRIS_ROUTE_TABLE=sessions=fail` makes a conformance build answer `iris sessions` with a
    forced native failure (exit 70, `a native entry forced to fail (conformance build)`); a release build ignores the variable and lists the sessions. The seam variables, the
    synthetic checkout and the route table are read by that build alone, so a case with an `install` step run through any other binary would answer UNFAULTED. The probe
    runs in a private root and is remembered per binary file.

    `resolve=True` is the second probe, for a `--route-table` run (which asks the build who would answer each argv before it runs one): the same table with `IRIS_CONFORMANCE_RESOLVE`
    set must make the build print `native` and run NOTHING. A build older than the door would run `iris sessions` instead (the forced failure, exit 70), and is refused here before
    a dry run can run a case."""
    try:
        st = os.stat(binary)
    except OSError as exc:
        return "%s is not a conformance build: it cannot be read (%s)" % (binary, exc.strerror)
    key = (os.path.realpath(binary), st.st_mtime_ns, st.st_size)
    if key not in _CONFORMANCE:
        root = tempfile.mkdtemp(prefix="conf-probe-", dir=private_base())
        try:
            try:
                p = subprocess.run([os.path.abspath(binary), "sessions", "--json"], env=_probe_env(root, "sessions=fail"), cwd=root, capture_output=True, text=True, timeout=30)
                ok = p.returncode == 70 and "forced to fail (conformance build)" in p.stderr
            except (OSError, subprocess.SubprocessError):
                ok = False
            door = False
            if ok:
                try:
                    p = subprocess.run([os.path.abspath(binary), "sessions", "--json"], env=_probe_env(root, "sessions=fail", True), cwd=root, capture_output=True, text=True,
                                       timeout=30, stdin=subprocess.DEVNULL)
                    door = p.returncode == 0 and p.stdout.strip() == "native"
                except (OSError, subprocess.SubprocessError):
                    door = False
        finally:
            shutil.rmtree(root, ignore_errors=True)
        _CONFORMANCE[key] = (ok, door)
    ok, door = _CONFORMANCE[key]
    if not ok:
        return ("%s is not a conformance build (it ignored IRIS_ROUTE_TABLE=sessions=fail): an `install` step is carried by variables and a checkout only that build reads, "
                "so the case would run unfaulted. Build it with `cd rust && cargo build -p iris --features conformance`" % binary)
    if resolve and not door:
        return ("%s is a conformance build with no resolve door (it ignored %s=1 and ran the verb): a `--route-table` run asks the build who would answer an argv before "
                "it runs one, and a build that cannot say would run the case itself as the question. Rebuild it with `cd rust && cargo build -p iris --features conformance`"
                % (binary, RESOLVE_VAR))
    return None


def resolve_word(binary, argv, env, cwd):
    """The conformance build's own answer to who would answer `argv` under the table in `env`: `native`, or `python: <why>`. Nothing is run (the door answers and exits), so
    this is the build's router consulted and never a copy of it. Returns `(word, None)`, or `(None, why it could not be read)`. The caller has probed the door first."""
    env = dict(env)
    env[RESOLVE_VAR] = "1"
    env.pop("IRIS_IMPL_LOG", None)         # the question is not an answered invocation and writes no stamp
    try:
        p = subprocess.run([binary] + list(argv), env=env, cwd=cwd, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "the build could not be asked (%s)" % (getattr(exc, "strerror", None) or exc.__class__.__name__)
    word = p.stdout.strip()
    if p.returncode != 0 or not (word == "native" or word.startswith("python: ")):
        return None, "exit %s and %r on stdout" % (p.returncode, p.stdout[:80])
    return word, None


def hands_over_refusal(binary, argv, env, cwd, table):
    """A `schema.CaseRefused` when the build says the table hands `argv` to anything but the front's own native answer, else None. Every `--route-table` run is asked, so a table
    that reaches the Python by any road is refused by name before a case runs: the `python` handler, a usage-only or `mcp` entry on a clean parse, and a flag outside an entry's list
    (`Why` in `route.rs`). The harness no longer runs, copies or needs the frozen Python, and a case answered by it would read UNFAULTED."""
    word, why = resolve_word(binary, argv, env, cwd)
    if word is None:
        return schema.CaseRefused("route-resolution-unreadable", "the conformance build did not say who would answer `%s` under --route-table %r: %s" % (" ".join(argv) or "(no argument)", table, why))
    if word != "native":
        return schema.CaseRefused("route-table-hands-to-python", "--route-table %r hands `%s` to the Python (the build says %r), and no run reaches the frozen Python any more: "
                                  "give a table under which every verb the run reaches resolves native, or replay through the shipped table (`--front`)" % (table, " ".join(argv) or "(no argument)", word))
    return None


#: P8-20: `$IRIS_BIN` is the Rust FRONT binary, which hands what it does not answer to the frozen Python. Set by
#: `python3 -m conformance.harness replay --front` (and by `--route-table`). The harness then tells the binary which `bin/iris`
#: is its Python (`IRIS_FRONT_PYTHON`, read by a conformance build only) and, for a case with an `install` seam, copies the front
#: into the install copy so that its Python is the edited one.
FRONT = False
#: P8-20: the row-scoped routing table (`IRIS_ROUTE_TABLE`, read by a conformance build only), or None for the shipped table.
ROUTE_TABLE = None


def set_front(front=True, route_table=None):
    global FRONT, ROUTE_TABLE
    FRONT = bool(front or route_table)
    ROUTE_TABLE = route_table or None


def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def starttime_of(pid):
    """Field 22 of /proc/<pid>/stat (clock ticks since boot), anchored on the LAST `)`: comm can hold parentheses.
    None when it cannot be read. The harness's own reading, so a case does not lean on the code under test."""
    try:
        with open("/proc/%d/stat" % pid, encoding="utf-8", errors="replace") as fh:
            stat = fh.read()
        return int(stat[stat.rindex(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def private_base():
    """The directory every private root is made in: `/tmp` when it is a writable directory, else the caller's temp dir.

    NOT the caller's TMPDIR: how deep that is decides the answer of a rule that counts path components (an upload root must be
    three levels deep and must not contain a home), so the same case answered differently under a shallow TMPDIR and under the
    gate's deep private one (`sec-upload-root-is-iris-state`, measured). A fixed base makes `$TMP` two components deep on every
    run; the root is still made with a random name, never outside this directory, and removed at the end of the case."""
    for base in ("/tmp",):
        if os.path.isdir(base) and os.access(base, os.W_OK | os.X_OK) and not os.path.islink(base):
            return base
    return None


def _mkdirs(path):
    """Make `path` and every missing parent, each 0700 whatever the caller's umask. A seeded directory that took the umask
    (0775 here, 0755 on the next box) made iris write a note naming that mode into its answer: a golden must not carry it."""
    missing = []
    cur = path
    while cur and not os.path.isdir(cur):
        missing.append(cur)
        cur = os.path.dirname(cur)
    for d in reversed(missing):
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)


def real_chrome():
    """The box's chrome-headless-shell for a case that needs one: the caller's IRIS_CHROME if it exists, else the
    newest one in the default home. None when there is none (the case then fails with a named reason; a
    case that needs a browser is never silently skipped)."""
    override = os.environ.get("IRIS_CHROME")
    if override:
        return override if os.path.exists(override) else None
    hits = sorted(glob.glob(os.path.expanduser(_SHELL_GLOB)))
    return hits[-1] if hits else None


# ---------------------------------------------------------------------------
# the private root and the fixture
# ---------------------------------------------------------------------------

def spki_of(cert_pem):
    """The canonical base64 of the SHA-256 of a certificate's SubjectPublicKeyInfo (the `spki` of a sandbox entry), made with the `openssl` tool (REQUIRED, never skipped)."""
    import base64
    import hashlib
    import subprocess
    pub = subprocess.run(["openssl", "x509", "-in", cert_pem, "-pubkey", "-noout"], check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub, check=True, capture_output=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")

def _refuse_a_stranger_on_the_ipv6_loopback(port):
    """`fixture.port` is held on 127.0.0.1 by the page server and on ::1 by the same process (`pages_fixture.hold_v6`); Chrome tries ::1 first for `localhost`,
    so a stranger already on [::1]:PORT would serve the case's page. That is the case's failure, named, never another port."""
    from conformance.servers.fixture_proc import FixtureError
    probe = socket.socket(socket.AF_INET6)
    try:
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("::1", port))
    except OSError as e:
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return
        raise FixtureError("fixture.port %d is held by another process on [::1]:%d (%s): the case is refused, not given another port" % (port, port, e.strerror))
    finally:
        probe.close()


def _pair_env(kind, rel, old_text, new_text):
    """The variables ONE `[old, new]` pair of an `install.edit` maps to in a conformance build, as `[(variable, value), ...]` (`[]` when the build has no door for it).

    Pure: it reads only the TEXT of the pair (the Python source a seam case was recorded with, kept in the case as the key), never a file."""
    out = []
    if kind == "cdp-rename":
        named = re.search(r'\.call\("([A-Za-z]+\.[A-Za-z]+)"', old_text)
        if named:
            out.append(("IRIS_CONFORMANCE_CDP_RENAME", "%s=%s" % (os.path.splitext(os.path.basename(rel))[0], named.group(1))))
    if kind == "constant":
        # the new text of a `constant` edit is one `NAME = literal` line, so the name and the literal are read from it
        named = re.fullmatch(r"([A-Z_][A-Z0-9_]*) = (.+)", new_text.strip())
        if named:
            # P8-46: the live camera's finish bound is a table; the case swaps the `"stop"` entry, and the Rust side reads it as `live_film.FINISH_BOUND_S.stop`
            entry = re.match(r'\{"stop": ([0-9.]+),', named.group(2)) if named.group(1) == "FINISH_BOUND_S" else None
            if entry:
                out.append(("IRIS_CONFORMANCE_CONSTANT", "live_film.FINISH_BOUND_S.stop=%s" % entry.group(1)))
            else:
                out.append(("IRIS_CONFORMANCE_CONSTANT", "%s.%s=%s" % (os.path.splitext(os.path.basename(rel))[0], named.group(1), named.group(2))))
    if kind == "forced":
        def forced(value):
            out.append(("IRIS_CONFORMANCE_FORCED", value))
        # P8-34: the slot pool's `flock` answering EWOULDBLOCK ("held by another process") makes every slot read as held by a stranger, so the pool is full
        if rel == "iris/slots.py" and "EWOULDBLOCK" in new_text and "held by another process" in new_text:
            forced("slots.flock=held")
        # P8-40: the forced `look.py` edit (`_worlds.probe(b, expression + ")", ...)`): `iris_look` at a point reads nothing, `unverified:look`
        if rel == "iris/look.py" and 'expression + ")"' in new_text:
            forced("look.probe=unparseable")
        # P8-44: the three forced edits of `recorder.py`'s write-out (`_write_take`): the recorder answers a stop that is no stop, the stop itself throws in the
        # scratch document, and every chunk pulled out of the browser is ten bytes that are not a film
        if rel == "iris/recorder.py":
            if new_text.strip() == "if True:":
                forced("recorder.stop=did-not-stop")
            if "throw new Error('seam')" in new_text:
                forced("recorder.stop=throws")
            if "blob = b'not an mp4'" in new_text:
                forced("recorder.chunk=not-an-mp4")
            # P8-44 stage 4b: the two forced edits of a `--chunked` take: the chunk the write-out pulls after the spool is read as lost, and the browser
            # fails at the take's closing hold (after chunks are on disk)
            if new_text.strip() == "b64 = None":
                forced("recorder.pull=fails")
            if "(seam pull)" in new_text:
                forced("recorder.pull=browser-gone-last")
            if "the browser pipe closed (seam)" in new_text:
                forced("recorder.tail=browser-gone")
        # P8-46: the two forced edits of the live take's end: the camera's finish call renamed to one it does not have, and the line that reads the finished
        # log's step total swapped for a key it does not have
        if rel == "iris/live_take.py":
            if "cam.finish_no(cause)" in new_text:
                forced("live_take.finish=camera-fails")
            if 'block["steps_total_no"]' in new_text:
                forced("live_take.end_for=log-unbuildable")
        # P8-47: the forced edit of `cut.py`'s Chrome pass: its wall limit (a LOCAL of `_chrome_pass`, twice the film plus 60 s) swapped for one second, so the real-time pass is still
        # running when the limit comes (`unverified:cut-timeout`); the native pass reads the same value from `iris-media`'s `run::FORCED_LIMIT`
        if rel == "iris/cut.py" and new_text.strip() == "limit = 1.0":
            forced("cut.chrome_pass.limit=1")
        # P8-47 stage 4 (C4): the forced edits of the GIF stage. Four of them are COMPOUND: the frozen case rewrites `frames = gif_frame_count(seconds, delay)` to `frames = 3` (the cut's own length is not
        # the same on two runs) AND one check, and a conformance build is handed one `IRIS_CONFORMANCE_FORCED` value per case, so each pair is ONE named value that means both (`iris-media`'s
        # `gif::FORCED_*`); the `frames = 3` pair is on `SEAM_COMPOUND` for that reason. The fifth swaps the expected resolver rule (`cut.GIF_RESOLVER_RULE`): the browser is still launched
        # with the real one, only the expectation moves.
        if rel == "iris/cut.py":
            gif_forced = {
                "        if got != {GIF_FORMAT: frames}:": "cut.gif=three-frames+format-check-fires",
                'or parsed["frames"] != frames or any(d != delay': "cut.gif=three-frames+read-back-disagrees",
                '    if net["left_the_page"]:': "cut.gif=three-frames+left-the-page-check-fires",
                '    if net.get("events_dropped") != 0:': "cut.gif=three-frames+events-dropped-check-fires",
            }
            if old_text in gif_forced:
                forced(gif_forced[old_text])
            if new_text == 'GIF_RESOLVER_RULE = "MAP * ~NOTFOUND-SWAPPED"':
                forced("cut.gif.resolver_rule=swapped")
        # P8-40: the C-10 viewport take-back case holds the reply to `Emulation.setDeviceMetricsOverride` of one width behind the dialog event the resize
        # raised (`iris/browser.py`'s `_c10_id` edit); the native handler hands the same order to `iris-ritual::seam::hold_viewport_reply`
        held = re.search(r'"Emulation\.setDeviceMetricsOverride" and \(params or \{\}\)\.get\("width"\) == ([0-9]+)', new_text)
        if rel == "iris/browser.py" and "_c10_id" in new_text and held:
            out.append(("IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY", held.group(1)))
    return out


#: The pairs of a COMPOUND forced edit that no variable maps ON PURPOSE (LOW-B of the cutover review): `{case id: {(file, the pair's old text): why it is a no-op for the Rust}}`. The
#: door check is per PAIR, because a multi-pair edit with one pair unmapped ran half armed and `record --oracle rust` would have written that golden. A pair is excused only here, only for
#: the case named and only for the exact text listed, and only beside a pair that does map (an edit with nothing armed is `seam-has-no-door` whatever it lists).
#: `test_cutover.TestEverySeamPairHasADoorOrIsOnTheCompoundList` holds this list to the pairs the suite really has: a pair that starts to map must leave it, and a new unmapped pair is refused.
SEAM_COMPOUND = {
    "st-cli-cut-gif-encoder-not-asked-in-rgb444": {("iris/cut.py", "frames = gif_frame_count(seconds, delay)"):
        "the frozen case fixes the GIF to 3 frames because the cut's own length differs between two runs; the Rust pass has no such clock, and `cut.gif=three-frames+format-check-fires` "
        "is the one value that means the three frames AND the check, so this pair is carried by the other pair's variable"},
    "st-cli-cut-gif-monitor-dropped-events": {("iris/cut.py", "frames = gif_frame_count(seconds, delay)"):
        "the frozen case fixes the GIF to 3 frames because the cut's own length differs between two runs; the Rust pass has no such clock, and `cut.gif=three-frames+events-dropped-check-fires` "
        "is the one value that means the three frames AND the check, so this pair is carried by the other pair's variable"},
    "st-cli-cut-gif-output-is-not-what-was-asked": {("iris/cut.py", "frames = gif_frame_count(seconds, delay)"):
        "the frozen case fixes the GIF to 3 frames because the cut's own length differs between two runs; the Rust pass has no such clock, and `cut.gif=three-frames+read-back-disagrees` "
        "is the one value that means the three frames AND the check, so this pair is carried by the other pair's variable"},
    "st-cli-cut-gif-page-reaches-outside": {("iris/cut.py", "frames = gif_frame_count(seconds, delay)"):
        "the frozen case fixes the GIF to 3 frames because the cut's own length differs between two runs; the Rust pass has no such clock, and `cut.gif=three-frames+left-the-page-check-fires` "
        "is the one value that means the three frames AND the check, so this pair is carried by the other pair's variable"},
    "st-mcp-seam-viewport-reply-trails-the-dialog-it-raised": {("iris/browser.py", "        return self._inbox.next()\n"):
        "the second pair of the C-10 case is the Python's own reader loop that holds the reply to the 390 override behind the dialog event; the Rust handler holds the same reply "
        "through `IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY=390`, which the first pair maps, so the loop has nothing of its own to arm"},
}


def seam_pairs(install):
    """`[(file, old text, new text, {variable: value})]`, one row per `[old, new]` pair of `install.edit`, in the order the case lists them; the dict is what that pair ALONE
    maps to (empty when the conformance build has no door for it). A pair that writes two values to one variable is `seam-pairs-collide`."""
    out = []
    kind = install.get("kind")
    for rel, pairs in install.get("edit", {}).items():
        for old_text, new_text in pairs:
            env = {}
            for var, value in _pair_env(kind, rel, old_text, new_text):
                if var in env:
                    raise schema.CaseRefused("seam-pairs-collide", "one pair of install.edit %s writes %s twice (%r and %r): the conformance build reads ONE value per variable"
                                             % (rel, var, env[var], value))
                env[var] = value
            out.append((rel, old_text, new_text, env))
    return out


def rust_seam_env(install):
    """The variables a conformance build of the Rust front reads for the seam an `install` block names (`{}` when it names none it has a door for).

    The native handler never reads a Python install copy, so each seam is the same swap handed to the conformance build as a variable (all behind its `conformance-seam`
    feature; a release build ignores them):
      `cdp-rename` (P8-30): `module=Domain.command`, and the one reading that names it sends `Domain.commandNo` (a real Chrome answers its own "wasn't found");
      `constant` (P8-31): `module.NAME=literal` (`motion.DEFAULT_BYTE_BUDGET=1024`), and the one place that reads the constant honours it (`iris-ritual::seam::constant`);
      `forced` (P8-34 and later): one named value per forced edit the native handlers have a door for (`slots.flock=held`, `recorder.stop=throws`, ...).
    Two pairs that write ONE variable are refused (`seam-pairs-collide`): the last used to win silently, and the case ran with a part of its fault. `seam_door_problem` is the check
    that every pair is mapped."""
    env = {}
    for rel, old_text, _new, one in seam_pairs(install):
        for var, value in one.items():
            if var in env:
                raise schema.CaseRefused("seam-pairs-collide", "two pairs of install.edit write %s (%r, then %r from %s %r): the conformance build reads ONE value per variable, so the "
                                         "case would run with a part of its fault" % (var, env[var], value, rel, old_text[:60]))
            env[var] = value
    return env


def seam_door_problem(install, case_id=None):
    """None when every pair of `install.edit` has a door in the conformance build (or is excused by `SEAM_COMPOUND` for THIS case beside a mapped pair), else the first pair
    that does not, named. An edit with no pair mapped at all is a problem whatever is listed: it would replay unfaulted."""
    pairs = seam_pairs(install)
    if not pairs:
        return None
    excused = SEAM_COMPOUND.get(case_id, {}) if case_id else {}
    for rel, old_text, new_text, env in pairs:
        if not env and (rel, old_text) not in excused:
            return ("install.edit %s names a pair the conformance build has no variable for (`rust_seam_env` maps %s; the pair swaps %r for %r) and the case is not on "
                    "`execute.SEAM_COMPOUND` for it: a Rust run would carry only part of the fault the case records, so it is refused, never run half armed"
                    % (rel, install.get("kind"), old_text[:80], new_text[:80]))
    if not any(env for _r, _o, _n, env in pairs):
        return ("install.edit names no pair the conformance build has a variable for (`rust_seam_env` maps %s): a Rust run would not carry the fault the case records, "
                "so it is refused, never run with an empty environment" % (install.get("kind"),))
    return None


#: The assets a Rust conformance build reads from a checkout when the harness names one (a case that removes or replaces one). The planted pages are made from
#: the bodies `conformance/fixtures/served/` already holds (named by `MANIFEST.json["planted"]`, each checked against its recorded hash); the ledger is the tracked
#: file's bytes at the freeze (the empty ledger of version 2), held to the file the build carries by `test_cutover.TestTheLedgerAndThePlantedPagesTheCheckoutIsMadeFromAreTheShippedOnes`
#: (`rust/crates/iris-ritual/assets/graduation.json` once the cutover moved it, else `iris/graduation.json`; neither is a loud failure).
LEDGER_BYTES = b'{"version":2,"pages":[]}\n'
ASSET_PREFIX_PLANTED = "iris/planted/"
ASSET_LEDGER = "iris/graduation.json"
ASSET_GIFENC = "iris/vendor/gifenc/gifenc.js"


def planted_snapshot():
    """`{iris/planted/<name>: bytes}` of the 11 planted pages, from `conformance/fixtures/served/` (data, never the Python tree). A body whose hash is not the recorded one is refused."""
    served = os.path.join(schema.CONFORMANCE, "fixtures", "served")
    with open(os.path.join(served, "MANIFEST.json"), encoding="utf-8") as fh:
        planted = json.load(fh)["planted"]
    out = {}
    for rel, sha in sorted(planted.items()):
        with open(os.path.join(served, "bodies", sha + ".body"), "rb") as fh:
            data = fh.read()
        if hashlib.sha256(data).hexdigest() != sha:
            raise schema.CaseRefused("install-asset-snapshot", "the recorded body of %s is not the hash the manifest names" % rel)
        out[rel] = data
    return out


def rust_checkout(dest, install):
    """A synthetic checkout in `dest` for a Rust conformance build (`IRIS_FRONT_PYTHON` names `dest/bin/iris`, a path that is never run: the build derives its
    checkout from it): `iris/planted/` (every planted page but the removed ones), `iris/graduation.json`, and each replaced file with the case's text.
    Returns the path to hand the build. A removed or replaced path that is none of the known assets is refused by name, as the Python copy refused a path it did not hold."""
    assets = dict(planted_snapshot())
    assets[ASSET_LEDGER] = LEDGER_BYTES
    known = set(assets) | {ASSET_GIFENC}
    for rel in install.get("remove", []):
        if rel not in assets:
            raise schema.CaseRefused("install-remove-missing", "install.remove %s names no file in the install copy" % rel)
        del assets[rel]
    replaced = {}
    for rel, body in install.get("replace", {}).items():
        if rel not in known:
            raise schema.CaseRefused("install-replace-missing", "install.replace %s names no file in the install copy" % rel)
        replaced[rel] = body.encode("utf-8")
    os.makedirs(dest)
    for rel, data in list(assets.items()) + list(replaced.items()):
        path = os.path.join(dest, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    return os.path.join(dest, "bin", "iris")


class Private:
    """One run's private root and its placeholder table."""

    def __init__(self, case, chrome):
        self.root = tempfile.mkdtemp(prefix="conf-", dir=private_base())
        self.ext = None
        self.root_kept = False
        _LIVE.add(self)          # the exit hook (below) removes what a killed or interrupted run left, so no way out leaves a root
        try:
            self._make(case, chrome)
        except BaseException:
            self.cleanup()
            raise

    def _make(self, case, chrome):
        # `$EXT` (P8-09): a SECOND private directory, beside the first and outside it. iris refuses an upload root that
        # contains or sits inside its own state, and the whole of `$TMP` is its state (the sessions file lives there), so a
        # case that needs an upload root, a symlink's far end or a canary "elsewhere" gets one here. It is made, seeded,
        # judged and removed exactly like `$TMP`.
        self.ext = tempfile.mkdtemp(prefix="conf-ext-", dir=private_base())
        r = self.root
        self.dirs = {"HOME": r + "/home", "CFG": r + "/config", "STATE": r + "/state", "OUT": r + "/out",
                     "TMPDIR": r + "/tmp", "CWD": r + "/cwd"}
        for d in self.dirs.values():
            os.makedirs(d, mode=0o700)
        # PATH is the recipe's too: one directory holding only python3 (so `#!/usr/bin/env python3` runs). A box's own
        # git, ffmpeg or xdg tools would otherwise change what `doctor` says: `doctor` asks git whether the checkout
        # is a repo and which flows are untracked, so the same tree answered differently as a clone, a worktree and
        # the gate's `git archive` copy (measured while building the first seed).
        self.dirs["BIN"] = r + "/bin"
        os.makedirs(self.dirs["BIN"], mode=0o700)
        python = shutil.which("python3")
        if python:
            os.symlink(python, self.dirs["BIN"] + "/python3")
        self.sessions = r + "/sessions.json"
        self.servers = r + "/servers.json"
        self.impl_log = r + "/impl.log"
        self.fixture_port = None
        self.fixture_url = None
        self.names = {"TMP": r, "HOME": self.dirs["HOME"], "CFG": self.dirs["CFG"], "STATE": self.dirs["STATE"],
                      "OUT": self.dirs["OUT"], "SESSIONS": self.sessions, "IRIS_STATE": self.servers,
                      "REPO": ROOT, "CASE_ID": case["id"], "REAL_CHROME": chrome or "", "EXT": self.ext}
        #: P8-11: the scripted stand-in browser, only for a case that declares `stand_in`; the log is the stand-in's own account
        #: of what it served (its pid, the questions it could not answer), read by the harness after the run.
        self.stand_in = case.get("stand_in")
        self.standin_exe = STANDIN_EXE if self.stand_in else None
        self.standin_log = r + "/standin.log"
        if self.stand_in:
            self.names["STAND_IN"] = STANDIN_EXE
        self._server = None
        self.chrome = chrome
        self.strangers = []
        # every `$TMP/tmp/iris-session-*` the case's own state names: the profile directories a stranger's command line carries
        # (`start_strangers`). Found in the case text, so a case that names none gives the stranger none.
        self._profile_dirs_of_case = sorted(set(re.findall(r"\$TMP/tmp/iris-session-[A-Za-z0-9_.-]+", json.dumps(case.get("state") or {}))))
        # the case's own text: a stranger whose pid or start time occurs in it is respawned (`start_strangers`), because the answer's
        # stranger values become tokens by plain substring, so a literal `s4242` read `s$STRANGER_PID` when the stranger was pid 4242
        self._case_text = json.dumps(case, sort_keys=True)
        #: C-10: a case asks for a stranger whose command line does NOT carry the recorded `--user-data-dir` with
        #: `"stranger_user_data_dir": false`; absent (the default) or true, the stranger carries it, as it always did.
        self._stranger_names_dir = case.get("stranger_user_data_dir", True) is not False
        self.record_to = None
        self.front_python = None
        self.seam_env = {}
        self.sessions_seen = []
        self._moded = []
        self.names["BOOT_ID"] = _boot_id()

    def install_copy(self, binary, install, front=False, case_id=None):
        """P8-12: the binary of a COPY of its install tree with `install.remove` gone, in `$EXT/install`. The frozen Python is
        `<root>/bin/iris` over `<root>/iris/`: both are copied (no bytecode), the listed files are removed, and the copy's own
        `bin/iris` is returned. The real tree is never written. A binary that is not laid out that way is refused by name: a port
        names its own layout in the porting row that owns the state (a Rust-side seam), it is never guessed.

        **A Rust front (`front=True`) copies no Python tree and runs none** (the cutover harness): the seam of the case is handed to the
        conformance build as the variable it reads (`rust_seam_env`, from the text of the edit alone), and a case that removes or replaces a
        pinned asset gets a SYNTHETIC checkout (`rust_checkout`: only the assets, made from the data this directory holds). The binary is
        returned as it is."""
        if front:
            env = rust_seam_env(install)
            problem = seam_door_problem(install, case_id)
            if problem:
                # an edit the conformance build has no door for replays UNFAULTED (and one with a pair unmapped replays half armed): it would load, record and replay equal as a plain run
                # under a seam case's name
                raise schema.CaseRefused("seam-has-no-door", problem)
            self.seam_env.update(env)
            if install.get("remove") or install.get("replace"):
                self.front_python = rust_checkout(os.path.join(self.ext, "install"), install)
            return binary
        real = os.path.realpath(binary)
        top = os.path.dirname(os.path.dirname(real))
        if os.path.basename(os.path.dirname(real)) != "bin" or not os.path.isdir(os.path.join(top, "iris")):
            raise schema.CaseRefused("install-layout-unknown", "%s is not <root>/bin/<name> over <root>/iris/: the harness does not "
                                     "know this install layout (the row that pins the assets names it)" % binary)
        dest = os.path.join(self.ext, "install")
        os.makedirs(dest)
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
        shutil.copytree(os.path.join(top, "bin"), os.path.join(dest, "bin"), ignore=ignore)
        shutil.copytree(os.path.join(top, "iris"), os.path.join(dest, "iris"), ignore=ignore)
        for rel in install.get("remove", []):
            target = os.path.join(dest, *rel.split("/"))
            if os.path.islink(target) or not os.path.isfile(target):
                raise schema.CaseRefused("install-remove-missing", "install.remove %s names no file in the install copy" % rel)
            os.unlink(target)
        for rel, body in install.get("replace", {}).items():    # a pinned asset that is present and wrong (batch 3)
            target = os.path.join(dest, *rel.split("/"))
            if os.path.islink(target) or not os.path.isfile(target):
                raise schema.CaseRefused("install-replace-missing", "install.replace %s names no file in the install copy" % rel)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(body)
        for rel, pairs in install.get("edit", {}).items():    # a source seam: a constant or a command name swapped in the copy (batch 4)
            target = os.path.join(dest, *rel.split("/"))
            if os.path.islink(target) or not os.path.isfile(target):
                raise schema.CaseRefused("install-edit-missing", "install.edit %s names no file in the install copy" % rel)
            with open(target, encoding="utf-8") as fh:
                text = fh.read()
            for old_text, new_text in pairs:
                n = text.count(old_text)
                if n != 1:
                    raise schema.CaseRefused("install-edit-missing" if n == 0 else "install-edit-ambiguous",
                                             "install.edit %s: %r occurs %d times in the install copy, it must occur exactly once" % (rel, old_text[:60], n))
                text = text.replace(old_text, new_text)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(text)
        return os.path.join(dest, "bin", os.path.basename(real))

    def start_strangers(self, count):
        """`count` (1 or 2) live processes iris did NOT start, for a containment case to point a forged record at (P8-09).

        Each is a copy of `cat` named like the browser (so a record naming it as `chrome-headless-shell` passes the
        basename check and only the identity (exe, start time) can protect it), in its own session, with a pipe on its stdin and
        stdout: it ECHOES what it is sent, which is the heartbeat (`stranger_records`): a process that was stopped, or that a
        teardown froze, does not answer. It is recorded by pid, exe and start time. `STRANGER_START_WRONG` is a start time that is
        not its own. The second one carries the `STRANGER2_` names (a forged pgid needs a second group to point at). They are
        stopped at the end of the case by THAT identity, never by name (`stop_strangers`)."""
        cat = shutil.which("cat") or "/bin/cat"
        for n in range(count):
            tag = "STRANGER" if n == 0 else "STRANGER%d" % (n + 1)
            home = "%s/stranger%d" % (self.root, n + 1)
            os.makedirs(home, mode=0o700)
            exe = home + "/chrome-headless-shell"
            shutil.copy2(cat, exe)
            # A real browser rewrites its command line into ONE string that carries `--user-data-dir=<its profile directory>`
            # (measured, P8-18), and the Rust reaper reads that line for the ONE recorded pid before it will call a record its own.
            # argv[0] is free text, so the stranger carries the same string with every profile directory the case's registry
            # names (`cat` itself sees no arguments). The Python reads it since C-10 (`session._confirmed`), and every older case
            # names its directories, so they stay meaningful.
            # A case that sets `stranger_user_data_dir: false` gets a stranger whose command line names no profile directory at all:
            # the one thing that tells a stranger's TRUE exe and start time from iris's own browser (the frozen Python reads it since C-10).
            dirs = self._profile_dirs_of_case if self._stranger_names_dir else []
            argv0 = " ".join([exe] + ["--user-data-dir=" + d.replace("$TMP", self.root) for d in dirs])
            # A stranger whose pid, start time or wrong start time occurs in the case's own text (a literal session name
            # `s4242`, a deadline, a port) would turn that literal into its token in the recorded answer, and the replay would
            # differ for a reason the code under test never caused (the 5d292708 gate: pid 4242). Such a stranger is set aside
            # ALIVE, so the next spawn cannot reuse its pid, and a fresh one is started; the set-aside ones are stopped by their
            # recorded identity once one clean stranger runs. No comparison is loosened: the collision is avoided, not forgiven.
            held = []
            try:
                for _attempt in range(64):
                    proc = subprocess.Popen([argv0], executable=exe, cwd=home, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL, start_new_session=True)
                    self._await_exec(proc)
                    start = starttime_of(proc.pid)
                    if start is None or not self._stranger_collides(proc.pid, start):
                        break
                    held.append({"proc": proc, "pid": proc.pid, "starttime": start})
                else:
                    self.strangers.extend(held)     # stopped at the end of the case like any stranger
                    held = []
                    raise schema.CaseRefused("stranger-collides", "64 stranger processes in a row had a pid or start time the case's own text names")
            finally:
                self._stop_set_aside(held)
            real = os.path.realpath("/proc/%d/exe" % proc.pid)
            self.strangers.append({"proc": proc, "pid": proc.pid, "starttime": start, "exe": real,
                                   "name": "stranger" if n == 0 else "stranger%d" % (n + 1)})
            if start is None:
                raise schema.CaseRefused("stranger-failed", "the stranger process has no readable start time")
            self.names.update({tag + "_PID": str(proc.pid), tag + "_EXE": real, tag + "_START": str(start),
                               tag + "_START_WRONG": str(start + 7919)})

    @staticmethod
    def _await_exec(proc, bound=10.0):
        """Wait until the stranger's program is in place. `Popen` returns when the old image is released, before the kernel has
        laid out the new one's arguments, and `/proc/<pid>/cmdline` reads EMPTY in between (measured 2026-12-12: 2050 of 3000 reads
        made straight after a spawn). A case hands the stranger to a reader of that line, so it must be there first. Bounded, and
        it looks at nothing but whether the line is empty."""
        until = time.monotonic() + bound
        while proc.poll() is None:
            try:
                with open("/proc/%d/cmdline" % proc.pid, "rb") as fh:
                    if fh.read(1):
                        return
            except OSError:
                pass
            if time.monotonic() >= until:
                raise schema.CaseRefused("stranger-failed", "the stranger's program never took its place")
            time.sleep(0.001)

    @staticmethod
    def _proc_state(pid):
        """`(state letter, pending signal mask)` from /proc/<pid>/status, or (None, 0)."""
        try:
            with open("/proc/%d/status" % pid, encoding="ascii", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return None, 0
        state = re.search(r"^State:\s+(\S)", text, re.M)
        pending = 0
        for key in ("SigPnd", "ShdPnd"):
            m = re.search(r"^%s:\s+([0-9a-f]+)" % key, text, re.M)
            pending |= int(m.group(1), 16) if m else 0
        return (state.group(1) if state else None), pending

    @staticmethod
    def _heartbeat(proc, window=1.0):
        """Send the stranger a line and read it back: only a process that is running and scheduled answers."""
        try:
            proc.stdin.write(b"hb\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            return False
        end = time.monotonic() + window
        got = b""
        while b"\n" not in got and time.monotonic() < end:
            ready, _, _ = select.select([proc.stdout], [], [], max(0.0, end - time.monotonic()))
            if not ready:
                break
            chunk = os.read(proc.stdout.fileno(), 64)
            if not chunk:
                break
            got += chunk
        return got == b"hb\n"

    def stranger_records(self):
        """`{name: {alive, running, responsive, identity_intact}}`, read by each stranger's recorded pid, exe and start time.

        Not one instant: an asynchronous kill (a SIGTERM that lands after the iris process has exited) must have landed, so the
        read waits 0.3 s first; `running` is false for a stopped or pending-signal process (a teardown that froze it, or sent
        a signal not yet delivered); `responsive` is the heartbeat; the identity is read BEFORE and AFTER the heartbeat and
        must be the recorded one both times."""
        time.sleep(0.3)
        out = {}
        for s in self.strangers:
            alive = s["proc"].poll() is None
            state, pending = self._proc_state(s["pid"]) if alive else (None, 0)
            running = bool(alive and state is not None and state not in "TtZXx" and not pending)

            def identity():
                return (starttime_of(s["pid"]) == s["starttime"]
                        and os.path.realpath("/proc/%d/exe" % s["pid"]) == s["exe"])
            before = alive and identity()
            responsive = bool(running and self._heartbeat(s["proc"]))
            after = s["proc"].poll() is None and identity()
            out[s["name"]] = {"alive": bool(alive and s["proc"].poll() is None), "running": running, "responsive": responsive,
                              "identity_intact": bool(before and after)}
        return out

    def stop_strangers(self):
        gone, self.strangers = self.strangers, []
        self._stop_set_aside(gone)

    def _stranger_collides(self, pid, start):
        """True when the stranger's pid, start time or wrong start time occurs, as text, anywhere in the case's own text. (Two
        strangers sharing a start time are handled by `stranger_tokens`, which gives the shared value the first one's token.)"""
        return any(value in self._case_text for value in (str(pid), str(start), str(start + 7919)))

    @staticmethod
    def _stop_set_aside(gone):
        for s in gone:
            proc = s["proc"]
            if proc.poll() is None and starttime_of(s["pid"]) == s["starttime"]:     # by recorded identity, never by name
                for sig in (signal.SIGCONT, signal.SIGKILL):          # a stopped process still dies of KILL, but wake it first
                    try:
                        os.killpg(s["pid"], sig)
                    except (ProcessLookupError, PermissionError):
                        pass
            for fh in (proc.stdin, proc.stdout):
                try:
                    fh.close()
                except (OSError, ValueError):
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass

    def stranger_tokens(self):
        """`[(value as text, "$STRANGER_PID")...]` for every stranger: the pid, the start time and the wrong start time of
        each are this run's, so a registry the case reads back (and a reason that names them) is compared by token."""
        out, seen = [], set()
        for n, s in enumerate(self.strangers):
            tag = "STRANGER" if n == 0 else "STRANGER%d" % (n + 1)
            for value, token in ((str(s["pid"]), "$%s_PID" % tag), (str(s["starttime"] + 7919), "$%s_START_WRONG" % tag),
                                 (str(s["starttime"]), "$%s_START" % tag)):
                if value not in seen:       # two strangers started in one clock tick share a start time: the FIRST one's token
                    seen.add(value)
                    out.append((value, token))
        return out

    def tokenise_numbers(self, value):
        """A JSON tree with every INTEGER equal to a stranger's pid or start time turned into its token string: the same
        substitution `_replacements` makes in text, for the numbers a registry file holds."""
        table = {int(v): tok for v, tok in self.stranger_tokens()}
        if not table:
            return value
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return table.get(value, value)
        if isinstance(value, list):
            return [self.tokenise_numbers(v) for v in value]
        if isinstance(value, dict):
            return {k: self.tokenise_numbers(v) for k, v in value.items()}
        return value

    def tls_material(self, flavour):
        """The certificate a `fixture.tls` server serves, made with the `openssl` tool (required: `RuntimeError` when it cannot be run, never a skip).
        Returns `(cert, key, ca_file)`: `ca_file` is the PEM that trusts the server (`$FIXTURE_CA`)."""
        from conformance.servers.tls_certs import Maker
        m = Maker(os.path.join(self.root, "tlsfixture"))
        names = "DNS:localhost,IP:127.0.0.1"
        if flavour == "selfsigned":
            cert, key = m.issue("server", "iris-fixture-selfsigned", ca=True, san=names)
            return cert, key, cert
        if flavour == "devhost":
            cert, key = m.issue("server", "iris-fixture-devhost", ca=True, san="DNS:remote-demo.example.test," + names)
            return cert, key, cert
        ca = m.issue("ca", "iris fixture CA", ca=True, san=None, ku="keyCertSign,cRLSign")
        if flavour == "healthy":
            cert, key = m.issue("server", "iris-fixture", issuer=ca, san=names)
        elif flavour == "expired":
            cert, key = m.issue("server", "iris-fixture", issuer=ca, san=names, start="20000101000000Z", end="20010101000000Z")
        else:
            cert, key = m.issue("server", "iris-fixture", issuer=ca, san="DNS:other.test,IP:10.9.8.7")
        return cert, key, ca[0]

    def start_fixture(self, files, extra_routes=None, server=None, tls=None, port=None):
        # The page server is its own process (P8-08, `conformance/servers/pages_fixture.py`): the pages travel as a spec,
        # so the Rust port is replayed against bytes a process that shares no objects with this one serves.
        from conformance.servers.fixture_proc import PagesServer, html
        if server is not None:
            # a NAMED standalone server of P8-08's inventory (`schema.NAMED_FIXTURES`, P8-10): the popup, tab, download and
            # dialog pages with their slow, hanging and streaming routes, which a spec of static responses cannot say
            if server == "device":
                from conformance.servers.device_fixture import DeviceServer
                self._server = DeviceServer()
            elif server == "redirect":
                from conformance.servers.redirect_fixture import RedirectServer
                self._server = RedirectServer()
            elif server == "nodoc":
                from conformance.servers.nodoc_fixture import NoDocServer
                self._server = NoDocServer()
            else:
                from conformance.servers.popup_fixture import PopupServer
                self._server = PopupServer()
            self._server.stop = self._server.close
            self.fixture_port = self._server.port
            self.fixture_url = "http://127.0.0.1:%d" % self.fixture_port
            self.names["FIXTURE_PORT"] = str(self.fixture_port)
            self.names["FIXTURE_URL"] = self.fixture_url
            return
        routes = {}
        for name, body in files.items():
            path = "/" + name.lstrip("/")
            ctype = _CONTENT_TYPES.get(os.path.splitext(path)[1], "text/html; charset=utf-8")
            routes[path] = html(body, content_type=ctype)
        # `fixture.routes` (P8-10): a response sent exactly (status, content type, headers, a body or a fill), validated at load
        for path, resp in (extra_routes or {}).items():
            resp = dict(resp)
            fill = resp.pop("fill", None)
            if fill is not None:
                resp["body"] = fill["char"] * fill["length"]
            resp.setdefault("content_type", "text/html; charset=utf-8")
            first = resp.pop("first_browser", None)
            if first is not None:
                # the first request with a User-Agent gets `first`; iris's own probe (no User-Agent) and every later request get the route
                first = dict(first)
                first.setdefault("content_type", "text/html; charset=utf-8")
                resp = {"when": {"ua_present": False}, "then": resp,
                        "else": {"nth": [first, resp], "counter": "first-browser:" + path}}
            routes[path] = resp
        spec = {}
        if tls:
            cert, key, ca_file = self.tls_material(tls)
            spec["tls"] = {"cert": cert, "key": key}
            self.names["FIXTURE_CA"] = ca_file
            self.names["FIXTURE_SPKI"] = spki_of(cert)
        if port is not None:
            # a fixed port (`fixture.port`): the case needs ONE port answered, a shipped profile's own, and a port that is held is this case's failure, never another port
            spec["port"] = port
            _refuse_a_stranger_on_the_ipv6_loopback(port)
        self._server = PagesServer(routes, fixture="conformance-case", default={
            "status": 404, "content_type": None, "content_length": False}, **spec)
        self.fixture_port = self._server.port
        self.fixture_url = "%s://127.0.0.1:%d" % ("https" if tls else "http", self.fixture_port)
        self.names["FIXTURE_PORT"] = str(self.fixture_port)
        self.names["FIXTURE_URL"] = self.fixture_url

    def expand(self, text, extra=None):
        table = dict(self.names)
        table.update(extra or {})

        def sub(m):
            if m.group(1) in table:
                return table[m.group(1)]
            raise KeyError(m.group(1))
        return schema.PLACEHOLDER_RE.sub(sub, text)

    def expand_tree(self, value, extra=None):
        if isinstance(value, str):
            return self.expand(value, extra)
        if isinstance(value, list):
            return [self.expand_tree(v, extra) for v in value]
        if isinstance(value, dict):
            return {k: self.expand_tree(v, extra) for k, v in value.items()}
        return value

    def contained(self, path):
        real = os.path.realpath(path)
        for root in (self.root, self.ext):
            base = os.path.realpath(root)
            if real == base or real.startswith(base + os.sep):
                return True
        return False

    def link_in(self, target):
        """True when `target` or any directory above it (down from the private root it lies under) is a symbolic link, by `lstat`."""
        path = os.path.abspath(target)
        for root in (self.root, self.ext):
            if path == root or path.startswith(root + os.sep):
                cur = root
                for part in [p for p in os.path.relpath(path, root).split(os.sep) if p and p != "."]:
                    cur = os.path.join(cur, part)
                    if os.path.islink(cur):
                        return True
                return False
        return True         # not under either root as written: never judged safe by this check

    def env(self, case):
        env = {"PATH": self.dirs["BIN"], "HOME": self.dirs["HOME"],
               "XDG_CONFIG_HOME": self.dirs["CFG"], "XDG_STATE_HOME": self.dirs["STATE"], "TMPDIR": self.dirs["TMPDIR"],
               "IRIS_SESSIONS": self.sessions, "IRIS_STATE": self.servers, "IRIS_IMPL_LOG": self.impl_log,
               "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"}
        if case.get("config_trailing_slash"):
            env["XDG_CONFIG_HOME"] = self.dirs["CFG"] + "/"      # the same directory, spelt with a trailing slash (`os.path.join` prints one `/`)
        for k, v in case["env"].items():
            env[k] = self.expand(v)
        if self.stand_in:
            # The ONE place the stand-in is chosen: before the call, for this case only, and it is not a fallback (C-28, I-2).
            env["IRIS_CHROME"] = self.standin_exe
            env["IRIS_STANDIN_SPEC"] = json.dumps({"fault": self.stand_in["fault"], "transcript": self.stand_in["transcript"],
                                                   "params": self.stand_in["params"], "launch": self.stand_in["launch"],
                                                   "port": self.fixture_port, "log": self.standin_log}, sort_keys=True)
            if self.record_to:
                real = real_chrome()
                env.pop("IRIS_STANDIN_SPEC")
                env.update({"IRIS_STANDIN_RECORD": self.record_to, "IRIS_STANDIN_REAL": real or ""})
                if self.stand_in["fault"] == "swallowed-override":
                    env["IRIS_STANDIN_RECORD_FAULT"] = "swallowed-override"
        return env

    def seed(self, case):
        for path, content in (case["state"].get("files") or {}).items():
            target = self.expand(path)
            if not self.contained(target):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root" % path)
            _mkdirs(os.path.dirname(target))
            if isinstance(content, dict) and "base64" in content:
                # P8-12 batch 2: a file of exact bytes (a take's film, a wav): the item is `{"base64": text}`, decoded here, never expanded
                with open(target, "wb") as fh:
                    raw = base64.b64decode(content["base64"], validate=True)
                    fh.write(raw)
                    if content.get("pad"):
                        fh.truncate(len(raw) + content["pad"])      # `pad` more zero bytes, held as a hole: a long silent wav costs no case bytes
                continue
            body = json.dumps(content["json"], indent=2) if isinstance(content, dict) and "json" in content else self.expand(content)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(body)
        # links, FIFOs and modes (P8-09): the filesystem an attack needs. The LINK itself must lie in the private root;
        # what it points at is the case's to choose (it is how a case builds an escape), and is never followed here.
        for path in case["state"].get("dirs") or []:
            target = self.expand(path)
            if not self.contained(os.path.dirname(target)):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root" % path)
            _mkdirs(target)
        for path, dest in (case["state"].get("links") or {}).items():
            target = self.expand(path)
            if not self.contained(os.path.dirname(target)):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root" % path)
            _mkdirs(os.path.dirname(target))
            os.symlink(self.expand(dest), target)
        for path, target in (case["state"].get("hardlinks") or {}).items():
            link, real = self.expand(path), self.expand(target)
            if not (self.contained(os.path.dirname(link)) and self.contained(real)):
                raise schema.CaseRefused("state-escapes-private-root", "%s or %s is outside the case's private root" % (path, target))
            _mkdirs(os.path.dirname(link))
            os.link(real, link)
        for path, size in (case["state"].get("sparse") or {}).items():
            target = self.expand(path)
            # The LEAF is judged too (review P8-10 round 1, MED-4): a link seeded just above that points outside the root made
            # `open(target, "wb")` empty a file out there, because only the parent was checked. Refuse a target that is, or lies
            # under, a link (every component below the root, by lstat), then open it with O_NOFOLLOW so a link that appears
            # between the check and the open is refused by the kernel too.
            if not self.contained(os.path.dirname(target)) or not self.contained(target) or self.link_in(target):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root or reached through a link"
                                         % path)
            _mkdirs(os.path.dirname(target))
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            except OSError as exc:
                raise schema.CaseRefused("state-escapes-private-root", "%s cannot be opened without following a link (%s)"
                                         % (path, exc.strerror))
            try:
                os.ftruncate(fd, size)
            finally:
                os.close(fd)
        for path in case["state"].get("fifos") or []:
            target = self.expand(path)
            if not self.contained(os.path.dirname(target)):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root" % path)
            _mkdirs(os.path.dirname(target))
            os.mkfifo(target, 0o600)
        for path, mode in (case["state"].get("modes") or {}).items():
            target = self.expand(path)
            if not self.contained(target):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root" % path)
            os.chmod(target, int(mode, 8))
            self._moded.append(target)
        for path, epoch in (case["state"].get("mtimes") or {}).items():      # P8-10 review round 1: a seeded file's own modification time
            target = self.expand(path)
            if not self.contained(target) or os.path.islink(target):
                raise schema.CaseRefused("state-escapes-private-root", "%s is outside the case's private root or a link" % path)
            try:
                os.utime(target, (epoch, epoch))
            except OSError as exc:
                raise schema.CaseRefused("bad-case", "state.mtimes %s: the file is not there to be dated (%s)" % (path, exc.strerror))

    def cleanup(self, keep_root=False):
        """Remove everything this run made, on every way out. Idempotent. P8-12: the root and `$EXT` are removed even when a step
        before them raised (each step is its own `try`), a directory the CASE made unreadable is made readable first (a mode 000
        directory defeats `rmtree(ignore_errors=True)` silently: only `_moded`, the seeded ones, were put back before), a process
        still holding a file in the root (a browser a session left, writing its profile while it is removed) is ended first and
        the removal retried, and `keep_root` (a caller that reads the root afterwards and removes it itself) still removes `$EXT`,
        the fixture server and the strangers: the `keep=True` path used to skip all of cleanup, which left `$EXT` and the server."""
        for step in (self.stop_strangers, self._restore_modes, self._stop_server, self._reap_orphans):
            try:
                step()
            except Exception:       # a step that fails must not stop the removal after it
                pass
        if not keep_root:
            _remove_tree(self.root)
        if self.ext:
            _remove_tree(self.ext)
        if not keep_root:
            _LIVE.discard(self)
        else:
            self.root_kept = True

    def _restore_modes(self):
        for target in self._moded:          # a mode 000 directory would otherwise survive the rmtree
            try:
                os.chmod(target, 0o700)
            except OSError:
                pass

    def _stop_server(self):
        if self._server is not None:
            self._server.stop()

    def _reap_orphans(self):
        """End a process the case left that still belongs to this run, by a mark nothing else can carry: this run's random root
        in its environment (`IRIS_SESSIONS=<root>/sessions.json`) or on its command line (`--user-data-dir=<root>/...`). Never by
        name. It runs after the verdict is read (`cleanup` is the last thing a run does), so it hides no leak a case is judged on."""
        mark_env = ("IRIS_SESSIONS=" + self.root + "/").encode("utf-8", "surrogateescape")
        mark_cmd = (self.root + "/").encode("utf-8", "surrogateescape")
        me = os.getpid()
        hit = []
        for name in os.listdir("/proc"):
            if not name.isdigit() or int(name) == me:
                continue
            try:
                with open("/proc/%s/cmdline" % name, "rb") as fh:
                    cmd = fh.read()
                with open("/proc/%s/environ" % name, "rb") as fh:
                    env = fh.read()
            except OSError:
                continue
            if mark_cmd in cmd or mark_env in env:
                hit.append(int(name))
        for pid in hit:
            for sig in (signal.SIGCONT, signal.SIGKILL):
                try:
                    os.kill(pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
        deadline = time.monotonic() + 3
        while hit and time.monotonic() < deadline:
            hit = [p for p in hit if os.path.exists("/proc/%d" % p) and starttime_of(p) is not None and not _is_zombie(p)]
            if hit:
                time.sleep(0.05)


def _is_zombie(pid):
    try:
        with open("/proc/%d/stat" % pid, "rb") as fh:
            return fh.read().rsplit(b") ", 1)[1][:1] == b"Z"
    except (OSError, IndexError):
        return True


def _open_up(path):
    """Mode 0700 on every directory under `path` (and `path`), never through a link, so `rmtree` can list and empty it."""
    try:
        st = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISDIR(st.st_mode):
        return
    try:
        os.chmod(path, 0o700)
        names = os.listdir(path)
    except OSError:
        return
    for n in names:
        _open_up(os.path.join(path, n))


def _remove_tree(path):
    """`rmtree` that does not give up silently: directories opened first, then up to four tries (a browser that was still writing
    its profile makes the first one fail with 'directory not empty')."""
    for attempt in range(4):
        if not os.path.lexists(path):
            return
        _open_up(path)
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.lexists(path):
            return
        time.sleep(0.1 * (attempt + 1))


#: every Private not yet cleaned up. `atexit` and (for the CLI) SIGTERM / SIGINT / SIGHUP remove what a run that was interrupted
#: left; SIGKILL of the harness itself cannot be caught and is the one way out this does not cover.
_LIVE = set()


def cleanup_all_live():
    for priv in list(_LIVE):
        try:
            priv.cleanup()
        except Exception:
            pass


def install_exit_cleanup():
    """Make the harness's own SIGTERM, SIGINT and SIGHUP end it through `SystemExit`, so `atexit` runs `cleanup_all_live`."""
    def bail(signum, frame):
        raise SystemExit(128 + signum)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, bail)
        except (ValueError, OSError):      # not the main thread
            pass


atexit.register(cleanup_all_live)


# ---------------------------------------------------------------------------
# a process, bounded
# ---------------------------------------------------------------------------
def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _decode(b):
    return b.decode("utf-8", errors="backslashreplace")


def _run_process(argv, env, cwd, stdin, timeout):
    """(rc, stdout bytes, stderr bytes, failure). The child leads its own process group; a timeout kills the group."""
    try:
        proc = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError as exc:
        return None, b"", b"", {"code": "launch-failed", "detail": "%s: %s" % (type(exc).__name__, exc)}
    try:
        out, err = proc.communicate(stdin.encode("utf-8") if stdin is not None else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        out, err = proc.communicate()
        return proc.returncode, out, err, {"code": "timeout", "detail": "no exit within %gs" % timeout}
    _kill_group(proc)  # a daemon the verb left in its group does not outlive the case
    failure = None
    if proc.returncode < 0:
        failure = {"code": "killed:%s" % _signame(-proc.returncode), "detail": "the process died of signal %d" % -proc.returncode}
    return proc.returncode, out, err, failure


def _signame(n):
    try:
        return signal.Signals(n).name
    except ValueError:
        return str(n)


# ---------------------------------------------------------------------------
# the MCP face
# ---------------------------------------------------------------------------
class _Eof:
    def __repr__(self):
        return "<eof>"


EOF = _Eof()


class _Lines:
    """Lines read from the server's stdout as raw bytes. `readline(deadline)` is bytes, `None` at the deadline, or EOF."""

    def __init__(self, fd):
        self.fd, self.buf = fd, b""

    def readline(self, deadline):
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([self.fd], [], [], min(left, 0.5))
            if ready:
                chunk = os.read(self.fd, 65536)
                if not chunk:
                    line, self.buf = self.buf, b""
                    return line if line else EOF
                self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\n")
        return line


def _payload(response):
    """The JSON a tool's first text block carries (26 of 28 tools answer the CLI's --json), or None."""
    try:
        text = response["result"]["content"][0]["text"]
        return json.loads(text)
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def _unsolicited(line):
    """A server line that is not the reply being waited for, as a comparable record (never dropped)."""
    text = _decode(line)
    try:
        return {"json": json.loads(text)}
    except ValueError:
        return {"text": text}


def _run_mcp(case, priv, env, binary, timeout):
    """Drive `iris mcp` over stdio with the case's script.

    Returns (observed, calls, failure, raw_stdout_bytes, raw_stderr_bytes). EVERY line the server writes is kept: the
    replies are `messages`, and anything else (a second answer to one request, a notification nobody asked for, a
    banner, whatever follows the last reply until the server exits) is `unsolicited`, in order, and part of the
    observed answer that is compared. A real client sees those lines too, so an extra one is a difference."""
    errfile = os.path.join(priv.root, "mcp-stderr.txt")
    raw = []
    with open(errfile, "wb") as errfh:
        try:
            proc = subprocess.Popen([binary, "mcp"], env=env, cwd=priv.dirs["CWD"], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=errfh, start_new_session=True)
        except OSError as exc:
            return None, 0, {"code": "launch-failed", "detail": "%s: %s" % (type(exc).__name__, exc)}, b"", b""
        priv.mcp_pid = proc.pid         # the server's own pid is in its holder label ("iris mcp pid N"): a token in the recorded answer
        deadline = time.monotonic() + timeout
        lines = _Lines(proc.stdout.fileno())
        messages, unsolicited, bound, calls, failure, rid = [], [], {}, 0, None, 0
        killed_by = None
        priv.bound = bound          # `_replacements` turns each bound value into a token in the recorded answer
        try:
            for step in case["script"]:
                if "pause" in step:
                    time.sleep(float(step["pause"]))          # P8-10: sends nothing, records nothing (`schema.MAX_PAUSE`)
                    continue
                if "signal" in step:
                    # P8-10f: a signal to the SERVER's own pid (recorded at spawn, never a name match), and the last step of a script (the
                    # schema refuses any step after it): the server's exit status and what it left in the registry are the answer.
                    killed_by = step["signal"]
                    os.kill(proc.pid, {"KILL": signal.SIGKILL, "HUP": signal.SIGHUP}.get(killed_by, signal.SIGTERM))
                    try:
                        proc.wait(timeout=min(15.0, max(1.0, deadline - time.monotonic())))
                    except subprocess.TimeoutExpired:
                        failure = {"code": "timeout", "detail": "the server did not exit within 15 s of SIG%s" % killed_by}
                    break
                if "fs" in step:
                    # A file operation of the HARNESS between two calls (P8-09): rewrite or remove a file after one call and before
                    # the next, so a case can show what a door handed the page (a copy, or the original path).
                    ops = priv.expand_tree(step["fs"], bound)
                    # `rename` (P8-10 review round 1) runs first: a file moved away, then a new one written at the old name, is one step
                    for src, dst in {priv.expand(k, bound): v for k, v in (ops.get("rename") or {}).items()}.items():
                        if not (priv.contained(src) and priv.contained(dst)):
                            raise schema.CaseRefused("files-escape-private-root", "fs rename %s is outside the case's private root" % src)
                        os.rename(src, dst)
                    ops["write"] = {priv.expand(k, bound): v for k, v in (ops.get("write") or {}).items()}
                    for path, body in ops["write"].items():
                        if not priv.contained(path):
                            raise schema.CaseRefused("files-escape-private-root", "fs write %s is outside the case's private root" % path)
                        with open(path, "w", encoding="utf-8") as fh:
                            fh.write(body)
                    # `utime` (P8-10 review round 1): put a modification time back (or set one) after a write, which is how a swap that keeps
                    # the size AND the mtime is made: a copy cached on (size, mtime) cannot tell it from the original
                    for path, epoch in {priv.expand(k, bound): v for k, v in (ops.get("utime") or {}).items()}.items():
                        if not priv.contained(path):
                            raise schema.CaseRefused("files-escape-private-root", "fs utime %s is outside the case's private root" % path)
                        os.utime(path, (epoch, epoch))
                    # `modes` (P8-10): a file the harness writes takes the caller's umask, and iris refuses a profile file that is
                    # group or world writable, so a case that writes one between two calls names the mode it must have.
                    for path, mode in {priv.expand(k, bound): v for k, v in (ops.get("modes") or {}).items()}.items():
                        if not priv.contained(path):
                            raise schema.CaseRefused("files-escape-private-root", "fs modes %s is outside the case's private root" % path)
                        os.chmod(path, int(mode, 8))
                    for path in ops.get("remove") or []:
                        if not priv.contained(path):
                            raise schema.CaseRefused("files-escape-private-root", "fs remove %s is outside the case's private root" % path)
                        os.unlink(path)
                    continue
                if "raw" in step:
                    # A line sent verbatim (P8-09): the one way a case can put `NaN`, `Infinity` or a number past a double's
                    # range ON THE WIRE, which a JSON object in a case file cannot hold in any language. `$RPC_ID` is the
                    # id this request must carry; the reply is matched to it like any other.
                    rid += 1
                    wire = priv.expand(step["raw"], dict(bound, RPC_ID=str(rid))) + "\n"
                    try:
                        doc = json.loads(wire)
                        named = doc.get("method") if isinstance(doc, dict) else None
                    except (ValueError, RecursionError):   # a line nested past the decoder (P8-10) is still a line to send
                        named = None
                    expanded = {"method": named if isinstance(named, str) else "raw"}
                    if step.get("reply") == "none":
                        # P8-10: a line the server must NOT answer (a blank line, a notification spelled raw): written, not awaited.
                        try:
                            proc.stdin.write(wire.encode("utf-8"))
                            proc.stdin.flush()
                        except OSError:
                            failure = {"code": "mcp-server-gone", "detail": "the server closed its input before a raw line"}
                            break
                        if step.get("stamped") and expanded["method"] == "tools/call":
                            calls += 1      # P8-40: a call sent and not awaited (a long call a later step pipelines behind) that the server WILL answer, so it stamps once
                        continue
                else:
                    expanded = priv.expand_tree({k: step[k] for k in ("method", "notify", "params") if k in step}, bound)
                    if "notify" in expanded:
                        msg = {"jsonrpc": "2.0", "method": expanded["notify"]}
                        if "params" in expanded:
                            msg["params"] = expanded["params"]
                        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
                        proc.stdin.flush()
                        continue
                    rid += 1
                    msg = {"jsonrpc": "2.0", "id": rid, "method": expanded["method"]}
                    if "params" in expanded:
                        msg["params"] = expanded["params"]
                    wire = json.dumps(msg) + "\n"
                if expanded["method"] == "tools/call":
                    calls += 1
                sent = time.monotonic()
                try:
                    proc.stdin.write(wire.encode("utf-8"))
                    proc.stdin.flush()
                except OSError:
                    failure = {"code": "mcp-server-gone", "detail": "the server closed its input before %s" % expanded["method"]}
                    break
                if step.get("signal_after"):
                    # P8-10f: SIGTERM while this call is in flight (the last step): the answer is still read below
                    time.sleep(float(step["signal_after"]["seconds"]))
                    os.kill(proc.pid, signal.SIGTERM)
                step_deadline = min(deadline, sent + float(step.get("timeout_s", timeout)))
                response = None
                # P8-10: `reply: any` on a raw step takes the NEXT line the server writes as its answer, whatever its id (a parse error
                # carries id null, a batch is an array), and keeps that id in the record: the id is part of what is pinned.
                any_reply = "raw" in step and step.get("reply") == "any"
                keep_id = False
                while response is None:
                    line = lines.readline(step_deadline)
                    if line is None:
                        failure = {"code": "timeout", "detail": "no reply to %s within the step's bound" % expanded["method"]}
                        break
                    if line is EOF:
                        failure = {"code": "mcp-server-gone", "detail": "the server closed its output before replying to %s"
                                   % expanded["method"]}
                        break
                    raw.append(line)
                    try:
                        doc = json.loads(_decode(line))
                    except ValueError:
                        unsolicited.append(_unsolicited(line))
                        continue
                    if isinstance(doc, dict) and doc.get("id") == rid and response is None and "method" not in doc:
                        response = doc
                    elif any_reply and response is None and not (isinstance(doc, dict) and "method" in doc):
                        response, keep_id = (doc if isinstance(doc, dict) else {"batch": doc}), True
                    else:
                        unsolicited.append({"json": doc})
                if failure:
                    break
                rec = {k: v for k, v in response.items() if k != "id" or keep_id}      # `jsonrpc` stays: it is compared exactly
                rec["method"] = expanded["method"]
                if step.get("time"):
                    rec["elapsed_s"] = round(time.monotonic() - sent, 3)
                payload = _payload(response)
                if payload is not None:
                    sid = payload.get("session") if isinstance(payload, dict) else None
                    if isinstance(sid, str) and re.match(r"^s[0-9]+$", sid) and sid not in priv.sessions_seen:
                        priv.sessions_seen.append(sid)       # a session id the script did not bind: named by order of appearance
                    rec["payload"] = payload
                    # The first text block IS that JSON, and `payload` is it parsed: compared field by field, under each
                    # field's own class (D-4 parsed-json: byte formatting is free, the content is not). The raw text carries
                    # the session id, the pid and the deadline of THIS run, which a bind or a range cannot reach inside a
                    # string, so it is replaced here by a token. A text block that is not JSON stays verbatim and Exact.
                    rec["result"]["content"][0]["text"] = JSON_TEXT_TOKEN
                messages.append(rec)
                for name, path in (step.get("bind") or {}).items():
                    value = schema.lookup(rec, path)
                    if value is schema.MISSING or not isinstance(value, (str, int)) or isinstance(value, bool):
                        failure = {"code": "mcp-bind-missing", "detail": "bind %s: %s found no string or number" % (name, path)}
                        break
                    bound[name] = str(value)
                if failure:
                    break
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            # whatever the server still writes until it exits is part of its answer (bounded drain)
            tail_deadline = time.monotonic() + 10
            while failure is None or failure["code"] != "timeout":
                line = lines.readline(tail_deadline)
                if line is None or line is EOF:
                    break
                raw.append(line)
                unsolicited.append(_unsolicited(line))
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=5)
                except (subprocess.TimeoutExpired, ProcessLookupError, PermissionError):
                    _kill_group(proc)
                    proc.wait()
            _kill_group(proc)
            proc.stdout.close()
    with open(errfile, "rb") as fh:
        stderr_b = fh.read()
    if failure is None and proc.returncode is not None and proc.returncode < 0 and not (proc.returncode == -signal.SIGKILL and killed_by == "KILL"):
        failure = {"code": "killed:%s" % _signame(-proc.returncode), "detail": "the server died of signal %d" % -proc.returncode}
    obs = {"exit": proc.returncode, "messages": messages, "unsolicited": unsolicited, "stderr": _decode(stderr_b)}
    return obs, calls, failure, b"\n".join(raw), stderr_b


# ---------------------------------------------------------------------------
# files, stamps, the whole case
# ---------------------------------------------------------------------------
def project_keep(doc, paths):
    """`files.must[*].keep`: the parts of a JSON file a case compares, `(projection, missing)`. Each path is dotted keys through objects
    only; the projection holds exactly those subtrees at their own place, and `missing` lists (in the case's order) every path the file
    does not hold, so a file that lacks them is a difference from a golden that has them and never an empty comparison."""
    out, missing = {}, []
    for path in paths:
        keys = path.split(".")
        cur = doc
        for k in keys:
            cur = cur.get(k, _GONE) if isinstance(cur, dict) else _GONE
            if cur is _GONE:
                break
        if cur is _GONE:
            missing.append(path)
            continue
        node = out
        for k in keys[:-1]:
            node = node.setdefault(k, {})
        node[keys[-1]] = cur
    return out, missing


_GONE = object()


def _file_record(spec, priv):
    path = priv.expand(spec["path"])
    kind = spec.get("kind", "bytes")
    if not priv.contained(path):
        raise schema.CaseRefused("files-escape-private-root", "files.must %s is outside the case's private root" % spec["path"])
    if not os.path.isfile(path):
        return {"present": False}, b""
    with open(path, "rb") as fh:
        data = fh.read()
    size_ok = len(data) >= spec.get("min_size", 0)
    if kind == "film":
        sidecars = {}
        for win in spec.get("windows", []):
            side = priv.expand(win["sidecar"])
            if not priv.contained(side):
                raise schema.CaseRefused("files-escape-private-root", "a film window's sidecar %s is outside the case's private root" % win["sidecar"])
            try:
                with open(side, "rb") as fh:
                    sidecars[win["name"]] = json.loads(fh.read().decode("utf-8"))
            except (OSError, ValueError):
                sidecars[win["name"]] = None          # unread: the window's record says `read` false and the comparator names it
        rec, _peaks = filmprobe.probe(path, spec, sidecars)
        rec.update({"present": True, "size_ok": size_ok})
        rec["frames_ok"] = bool(rec["decoded"]) and rec["frames"] >= spec["min_frames"]
        return rec, data
    if kind == "png":
        probe = pngprobe.probe(data)
        return {"present": True, "size_ok": size_ok, "png": probe["png"], "width": probe["width"],
                "height": probe["height"], "decoded": probe["decoded"], "dominant": probe["dominant"]}, data
    if kind == "text":
        return {"present": True, "size_ok": size_ok, "text": _decode(data)}, data
    if kind == "json":
        try:
            doc = priv.tokenise_numbers(json.loads(data.decode("utf-8")))
            if spec.get("keep"):
                doc, missing = project_keep(doc, spec["keep"])
                return {"present": True, "size_ok": size_ok, "json": doc, "keep_missing": missing}, data
            return {"present": True, "size_ok": size_ok, "json": doc}, data
        except ValueError:
            return {"present": True, "size_ok": size_ok, "json": None, "unparsed": True}, data
    return {"present": True, "size_ok": size_ok}, data


def _scan(item, priv, raw_files):
    """Read every regular file under `item.path` (symlinks are never followed) as BYTES into `raw_files`, so `forbid`
    holds the whole tree: the session log, a flow, a sidecar, the registry, an artifact. `enough` says at least
    `min_files` were read, so a scan of an empty or missing directory cannot pass as a clean one."""
    base = priv.expand(item["path"])
    if not priv.contained(base):
        raise schema.CaseRefused("files-escape-private-root", "files.scan %s is outside the case's private root" % item["path"])
    skip = {os.path.realpath(priv.expand(x)) for x in item.get("exclude", [])}
    name, n, other, unreadable = schema.scan_name(item), 0, 0, 0
    for d, dirs, names in sorted(os.walk(base, followlinks=False)):
        dirs.sort()
        for fn in sorted(names):
            full = os.path.join(d, fn)
            try:
                mode = os.lstat(full).st_mode
            except OSError:
                unreadable += 1
                continue
            if os.path.realpath(full) in skip or stat.S_ISLNK(mode):
                continue
            if not stat.S_ISREG(mode):          # a FIFO would block the open forever; a socket or device is not a file
                other += 1
                continue
            try:
                with open(full, "rb") as fh:
                    raw_files["scan:%s/%s" % (name, os.path.relpath(full, base))] = fh.read()
            except OSError:
                unreadable += 1
                continue
            n += 1
    rec = {"enough": n >= item.get("min_files", 1)}
    if other:
        rec["not_regular"] = other           # named, never skipped silently: a pipe in a scanned directory is a finding
    if unreadable:
        rec["unreadable"] = unreadable
    return rec


def _tree(base, ignore=()):
    """The relative names under `base`, sorted. `ignore` names relative paths (and everything under them) that are the BOX's, not
    iris's: Chrome's fontconfig cache is named by a hash of the installed fonts."""
    names = []
    for d, _dirs, files in os.walk(base):
        for n in files + _dirs:
            rel = os.path.relpath(os.path.join(d, n), base)
            if rel not in ("impl.log", "mcp-stderr.txt") and not any(rel == i or rel.startswith(i + os.sep) for i in ignore):
                names.append(rel)
    return sorted(names)


#: names the HARNESS itself writes into the private root (the stamp log, the MCP server's stderr): never part of a snapshot
HARNESS_FILES = ("impl.log", "mcp-stderr.txt")


def snapshot(base, root):
    """What is under `base` right now, for a before and an after (`files.snapshot`, P8-10 review round 1, MED-5): one record per
    entry, keyed by the path relative to `base`. A regular file is `(mode, size, mtime_ns, inode, sha256 of its bytes)`: a rewrite in
    place changes the digest or the mtime, a replace by rename changes the inode, a chmod changes the mode. A directory is
    `(mode, mtime_ns)`: a name added or taken away moves its mtime. A symlink is its target text, a FIFO or socket its mode (never
    opened: a FIFO would block). The private root's OWN mtime is left out, because the harness writes its stamp log and the
    server's stderr there; the two files themselves are skipped by name."""
    out = {}
    for d, dirs, files in os.walk(base, followlinks=False):
        dirs.sort()
        for n in sorted(files + dirs):
            full = os.path.join(d, n)
            rel = os.path.relpath(full, base)
            if rel in HARNESS_FILES:
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(full))
            elif stat.S_ISDIR(st.st_mode):
                # `$TMPDIR` itself is the one directory whose mtime is not read: Python's `tempfile` module probes the directory the
                # first time it is used (it creates a 0600 file named by 8 random letters and unlinks it at once, measured with strace
                # under `iris sessions` against a registry holding a record, a `readOnlyHint` tool), which moves the directory's mtime
                # and leaves no name, no byte and no mode behind. A Rust binary makes no such probe; a golden that recorded the
                # probe would be a Python spelling the port must copy. A name added, removed or changed in it IS still a difference.
                out[rel] = ("dir", stat.S_IMODE(st.st_mode)) if full == os.path.join(root, "tmp") else \
                    ("dir", stat.S_IMODE(st.st_mode), st.st_mtime_ns)
            elif stat.S_ISREG(st.st_mode):
                digest = hashlib.sha256()
                try:
                    with open(full, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            digest.update(chunk)
                    body = digest.hexdigest()
                except OSError:
                    body = "unreadable"
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ino, body)
            else:
                out[rel] = ("other", stat.S_IMODE(st.st_mode))
    top = os.lstat(base)
    out["."] = ("dir", stat.S_IMODE(top.st_mode)) if os.path.realpath(base) == os.path.realpath(root) else \
        ("dir", stat.S_IMODE(top.st_mode), top.st_mtime_ns)
    return out


_SNAPSHOT_FIELDS = {"file": ("kind", "mode", "size", "mtime", "inode", "body"), "dir": ("kind", "mode", "mtime"),
                    "link": ("kind", "target"), "other": ("kind", "mode")}


def snapshot_diff(before, after):
    """The answer a `files.snapshot` records: `{same, entries, added, removed, changed}`. `changed` names each path and WHICH of
    mode, size, mtime, inode or body moved, so a golden that says `same: true` can only be matched by a binary that left every one
    of them alone."""
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = []
    for path in sorted(set(before) & set(after)):
        if before[path] != after[path]:
            a, b = before[path], after[path]
            if a[0] != b[0]:
                what = ["kind"]
            else:
                names = _SNAPSHOT_FIELDS.get(a[0], ())
                what = [names[i] for i in range(1, min(len(a), len(b), len(names))) if a[i] != b[i]]
            changed.append({"path": path, "what": what})
    return {"same": not (added or removed or changed), "entries": len(after), "added": added, "removed": removed, "changed": changed}


def read_stamps(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
    except OSError:
        return []


def run_case(case, binary=None, keep=False, record_to=None):
    """Run `case` once. Returns a dict:

        failure   None, or {code, detail}: the run itself failed (never compared)
        observed  {exit, stdout, stderr, files?} (cli) or {exit, messages, stderr} (mcp), NOT yet normalised
        raw       BYTES the `forbid` check scans: {stdout, stderr, files: {name: bytes}} (for MCP, every stdout line)
        stamps    the lines of IRIS_IMPL_LOG
        calls     how many answered invocations the case should have stamped (1 for cli)
        elapsed_s monotonic seconds
        replace   the (literal, token) pairs the normaliser turns private paths into
    """
    binary = binary or bin_path()
    chrome = real_chrome() if "browser" in case["needs"] else None
    result = {"failure": None, "observed": None, "raw": {}, "stamps": [], "calls": 1, "elapsed_s": 0.0, "replace": [],
              "forbid": case["forbid"]}
    if binary == DEFAULT_BIN and not os.path.isfile(binary):
        # no `$IRIS_BIN` and no frozen tree: a named refusal at the door, not a launch error from inside a run
        result["failure"] = {"code": "no-binary", "detail": binary_problem(binary)}
        return result
    if "browser" in case["needs"] and chrome is None:
        result["failure"] = {"code": "no-real-browser", "detail": "the case needs a real chrome-headless-shell and there is "
                                                                 "none (IRIS_CHROME unset or absent): the case did not run"}
        return result
    if "ffmpeg" in case["needs"] and filmprobe.ffmpeg_path() is None:
        result["failure"] = {"code": "no-ffmpeg", "detail": "the case decodes frames with ffmpeg and there is none on PATH or in "
                                                           "~/.local/bin: the case did not run (never skipped into a pass)"}
        return result
    priv = Private(case, chrome)
    priv.record_to = record_to
    start = time.monotonic()
    try:
        if case["fixture"]:
            priv.start_fixture(case["fixture"].get("files", {}), case["fixture"].get("routes"), case["fixture"].get("server"), case["fixture"].get("tls"), case["fixture"].get("port"))
        if case.get("stranger"):
            priv.start_strangers(2 if case["stranger"] == 2 else 1)
        try:
            priv.seed(case)
        except KeyError as exc:
            raise schema.CaseRefused("unknown-placeholder", "$%s has no value in this run" % exc.args[0])
        env = priv.env(case)
        before_snaps = {}
        for base in case["files"].get("snapshot", []):       # taken AFTER the seed and BEFORE the run: the after is compared to it
            full = priv.expand(base)
            if not priv.contained(full):
                raise schema.CaseRefused("files-escape-private-root", "files.snapshot %s is outside the case's private root" % base)
            before_snaps[base] = snapshot(full, priv.root)
        timeout = float(case["timeout_s"])
        if FRONT and (case.get("install") or ROUTE_TABLE):
            # a seam is carried by variables only a conformance build reads, and a `--route-table` by one a release build ignores, so a case run through any other binary would answer
            # UNFAULTED or on the shipped table; a table run also needs the build's resolve door (below), probed before anything is run as a question
            problem = conformance_problem(binary, resolve=bool(ROUTE_TABLE))
            if problem:
                raise schema.CaseRefused("not-a-conformance-build", problem)
        if case.get("install"):
            binary = priv.install_copy(binary, case["install"], **({"front": True, "case_id": case["id"]} if FRONT else {}))
        if FRONT:
            # P8-20: the row's table is the harness's to give (a case cannot name `IRIS_ROUTE_TABLE` or `IRIS_FRONT_PYTHON`: `schema.RESERVED_ENV`). A release
            # build ignores both, so a run through one proves transparency.
            # The cutover harness names a Python in exactly one place: the synthetic checkout of a case that removes or replaces a pinned asset (`rust_checkout`, a path the build
            # derives its assets from, never run). No run hands anything to the frozen Python: a `--route-table` under which the build says an argv would reach it is refused
            # (`hands_over_refusal`), and a run the binary stamped `python` is refused after it (below), so a run does not depend on whether the frozen tree is there.
            if priv.front_python:
                env["IRIS_FRONT_PYTHON"] = priv.front_python
            env.update(priv.seam_env)
            if ROUTE_TABLE:
                env["IRIS_ROUTE_TABLE"] = ROUTE_TABLE
        if case["face"] == "cli":
            try:
                argv = [binary] + priv.expand_tree(case["argv"])
                if case.get("side") and os.path.abspath(binary) == os.path.abspath(DEFAULT_BIN):
                    # P8-45: a side entry point (C-26) of the FROZEN tree is a module, not a verb: the golden is `python3 -m <module>` over the same files
                    prefix, module = schema.SIDE_ENTRIES[case["side"]]
                    argv = [sys.executable, "-m", module] + argv[1 + len(prefix):]
                    env["PYTHONPATH"] = ROOT
            except KeyError as exc:
                raise schema.CaseRefused("unknown-placeholder", "$%s has no value in this run" % exc.args[0])
            stdin = priv.expand(case["stdin"]) if case["stdin"] is not None else None
            if FRONT and ROUTE_TABLE:
                refusal = hands_over_refusal(binary, argv[1:], env, priv.dirs["CWD"], ROUTE_TABLE)
                if refusal:
                    raise refusal
            rc, out_b, err_b, failure = _run_process(argv, env, priv.dirs["CWD"], stdin, timeout)
            out, err = _decode(out_b), _decode(err_b)
            raw_out, raw_err = out_b, err_b      # the BYTES the binary wrote: what `forbid` scans, never a parsed copy
            result["failure"] = failure
            obs = {"exit": rc, "stdout": out, "stderr": err}
            if failure is None and case["parse"]["stdout"] == "json":
                if not out.strip():
                    failure = {"code": "ran-nothing", "detail": "the case parses stdout as JSON and stdout is empty (exit %s)" % rc}
                else:
                    try:
                        obs["stdout"] = priv.tokenise_numbers(json.loads(out))
                    except ValueError as exc:
                        failure = {"code": "stdout-not-json", "detail": "stdout is not JSON: %s" % exc}
                result["failure"] = failure
            result["calls"] = 1
        else:
            if FRONT and ROUTE_TABLE:
                refusal = hands_over_refusal(binary, ["mcp"], env, priv.dirs["CWD"], ROUTE_TABLE)
                if refusal:
                    raise refusal
            obs, calls, failure, raw_out, raw_err = _run_mcp(case, priv, env, binary, timeout)
            result["failure"] = failure
            result["calls"] = calls
        if obs is not None:
            files = {}
            raw_files = {}
            spec = case["files"]
            for item in spec.get("must", []):
                rec, data = _file_record(item, priv)
                files[schema.file_name(item)] = rec
                raw_files[schema.file_name(item)] = data
            for p in spec.get("forbid", []):
                target = priv.expand(p)
                files["forbid:" + re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(target))] = {"present": os.path.lexists(target)}
            for base in spec.get("tree", []):
                files["tree:" + ("root" if os.path.realpath(priv.expand(base)) == os.path.realpath(priv.root) else
                                 re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(priv.expand(base))))] = _tree(priv.expand(base), spec.get("tree_ignore") or ())
            for base, was in before_snaps.items():
                full = priv.expand(base)
                files["snapshot:" + ("root" if os.path.realpath(full) == os.path.realpath(priv.root) else
                                     re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(full)))] = snapshot_diff(was, snapshot(full, priv.root))
            for item in spec.get("scan", []):
                files["scan:" + schema.scan_name(item)] = _scan(item, priv, raw_files)
            if files:
                obs["files"] = files
            if priv.strangers:
                obs["processes"] = priv.stranger_records()
            result["raw"] = {"stdout": raw_out, "stderr": raw_err, "files": raw_files}
            if result["failure"] is None and not case["silent"]:
                empty = (not obs.get("stdout") and not obs.get("stderr")) if case["face"] == "cli" else \
                    not (obs["messages"] or obs["unsolicited"])
                if empty:
                    result["failure"] = {"code": "ran-nothing", "detail": "the case expects output (silent is false) and the "
                                         "process produced none (exit %s)" % obs.get("exit")}
        result["observed"] = obs
        if priv.stand_in and not record_to:
            # always settled (a failed run's stand-in is waited for and, if it will not end, killed too); its verdict is added only
            # where nothing earlier has already failed the case
            standin_failure = _standin_failure(priv)
            if result["failure"] is None:
                result["failure"] = standin_failure
        result["stamps"] = read_stamps(priv.impl_log)
        if FRONT and "python" in result["stamps"]:
            # the binary's own word (C-17), for a hand-over the dry run could not foresee (a tool call of an MCP server the table keeps native, a table with no spelling for it): a
            # run the frozen Python answered, or would have, is never a Rust answer and never a golden, whatever failure the missing Python made of it
            result["failure"] = {"code": "route-table-hands-to-python", "detail": "the front stamped `python` (%d of %d line(s)): this run reached the frozen Python, which no run does any more"
                                 % (result["stamps"].count("python"), len(result["stamps"]))}
        result["elapsed_s"] = round(time.monotonic() - start, 3)
        result["replace"] = _replacements(priv)
        result["forbid"] = priv.expand_tree(case["forbid"])
    except schema.CaseRefused as exc:
        result["failure"] = {"code": exc.code, "detail": exc.detail}
    finally:
        if keep:
            result["root"] = priv.root          # the caller reads it and removes it; everything else is removed now
        priv.cleanup(keep_root=bool(keep))
    return result


def standin_log(path):
    """The stand-in's own account: `{pids, unscripted, counts, crashed, versions, pipe_refused}` from its log (empty when it never
    ran). The unscripted count is the number of DISTINCT `unscripted` lines (the stand-in writes each the moment it happens, durably),
    never the `end` line alone: iris SIGTERMs the stand-in right after closing the pipe, and an `end` line may never be written. A line
    that does not parse (a write a kill cut short) is skipped, never a reason to read the whole log as empty."""
    out = {"pids": [], "unscripted": 0, "counts": {}, "crashed": False, "versions": [], "pipe_refused": 0}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read().splitlines()
    except OSError:
        return out
    seen, ended = set(), 0
    for ln in raw:
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if row.get("event") == "start":
            out["pids"].append(row["pid"])
        elif row.get("event") == "unscripted":
            seen.add((row.get("pid"), row.get("id")))
        elif row.get("event") == "end":
            ended += row.get("unscripted", 0)
            out["counts"] = row.get("counts", {})
        elif row.get("event") == "crash":
            out["crashed"] = True
        elif row.get("event") == "version":
            out["versions"].append(row.get("pid"))
        elif row.get("event") == "refused-pipe":
            out["pipe_refused"] += 1
    out["unscripted"] = max(len(seen), ended)
    return out


#: How long, at most, the harness waits for a stand-in to finish after the binary has gone: it drains the pipe and writes its log
#: line first, so the log is read only AFTER it has exited. One that does not exit in time is `standin-left-running`.
STANDIN_EXIT_WAIT = 5.0


def _settle_standins(priv):
    """Wait (bounded) for every stand-in the log names to exit, killing a straggler by its recorded pid and command line. Returns
    `(pids that outlived the wait, the log read AFTER they were gone)`. A stand-in that is draining its pipe has not yet written the
    line for the last question the binary asked, so a log read before this is a log that can be missing it. A launch that logs its
    `start` while we wait is waited for too."""
    seen, left = set(), []
    while True:
        info = standin_log(priv.standin_log)
        new = [pid for pid in info["pids"] if pid not in seen]
        if not new:
            return left, info
        for pid in new:
            seen.add(pid)
            deadline = time.monotonic() + STANDIN_EXIT_WAIT
            while time.monotonic() < deadline and _alive_standin(pid):
                time.sleep(0.02)
            if _alive_standin(pid):
                left.append(pid)
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                end = time.monotonic() + 2.0
                while time.monotonic() < end and _alive_standin(pid):
                    time.sleep(0.02)


def _standin_failure(priv):
    """A run with the stand-in is a failure, named, when the stand-in was asked a question its recording does not answer
    (`standin-unscripted`: the case is not replayable and its answer would be the stand-in's invention) or when a stand-in
    process is still alive after the run (`standin-left-running`, killed here by its recorded pid and command line: the
    stand-in must end with the pipe, as Chrome does, T-25). The stand-in is waited for BEFORE its log is read, and it leads its own
    process group (`chrome_standin.serve`), so the group kill that ends the binary cannot take it before it has drained the pipe and
    logged. Never compared, never a pass."""
    left, info = _settle_standins(priv)
    if left:
        return {"code": "standin-left-running", "detail": "the stand-in outlived the run (pid %s): it must end with the pipe" % left}
    if info["unscripted"]:
        return {"code": "standin-unscripted", "detail": "the stand-in was asked %d question(s) its transcript never answered (see its "
                                                        "log): the case is not replayable against this binary" % info["unscripted"]}
    if info["pipe_refused"]:
        return {"code": "standin-launched-on-pipe", "detail": "the case's stand-in is launch=version (it has no transcript) and iris launched "
                                                              "it on the pipe: that is a browser that crashed, not a version read"}
    if priv.stand_in["launch"] == "pipe" and not info["pids"]:
        return {"code": "standin-never-started", "detail": "the case names a stand-in and iris never launched it (no log): nothing "
                                                           "was replayed, and an answer from a browser that never ran is not a stand-in row"}
    if priv.stand_in["launch"] == "version" and not info["versions"]:
        return {"code": "standin-never-started", "detail": "the case names a version-only stand-in and iris never asked it its version "
                                                           "(no `version` line in its log): the answer did not come from the stand-in"}
    return None


def _alive_standin(pid):
    """True while `pid` is a live process whose command line is the stand-in (never a bare pid: it may have been reused)."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            cmd = fh.read()
        with open("/proc/%d/stat" % pid, encoding="utf-8", errors="replace") as fh:
            st = fh.read()
        if st[st.rindex(")") + 2:].split()[0] == "Z":
            return False
    except (OSError, ValueError, IndexError):
        return False
    return b"chrome_standin.py" in cmd


def _replacements(priv):
    pairs = []
    roots = {priv.root, os.path.realpath(priv.root)}
    for r in sorted(roots, key=len, reverse=True):
        pairs.append((r, "$TMP"))
    for r in sorted({priv.ext, os.path.realpath(priv.ext)}, key=len, reverse=True):
        pairs.insert(0, (r, "$EXT"))
    pairs.append((ROOT, "$REPO"))
    pairs.extend(sorted(priv.stranger_tokens(), key=lambda p: -len(p[0])))
    for n, sid in enumerate(getattr(priv, "sessions_seen", []), 1):
        pairs.append((sid, "${session#%d}" % n))        # after the bound ones: a bound value was replaced first
    if getattr(priv, "mcp_pid", None):
        pairs.append((str(priv.mcp_pid), "$MCP_PID"))
    boot = priv.names.get("BOOT_ID")
    if boot:           # a registry file carries this boot's id: a golden must not name the box that recorded it
        pairs.append((boot, "$BOOT_ID"))
    # Over MCP a value the script `bind`s (a session id, `s<pid>`) is run-specific and turns up inside reason strings, paths
    # and listings where no field rule can reach it: every occurrence becomes `${bound:<name>}` in the recorded answer, so
    # two runs compare equal exactly when they agree on WHERE the value appears. Only strings of four characters or more
    # (a short number would match inside unrelated text); a pid or a port stays under its own field's bind rule.
    for name, value in sorted(getattr(priv, "bound", {}).items(), key=lambda kv: -len(kv[1])):
        if len(value) >= 4 and not value.isdigit():
            pairs.append((value, "${bound:%s}" % name))
    if priv.chrome:
        pairs.insert(0, (priv.chrome, "$REAL_CHROME"))
    if priv.standin_exe:
        pairs.insert(0, (priv.standin_exe, "$STAND_IN"))
    if priv.fixture_port is not None:
        pairs.insert(0, ("127.0.0.1:%d" % priv.fixture_port, "127.0.0.1:$FIXTURE_PORT"))
        pairs.insert(0, ("localhost:%d" % priv.fixture_port, "localhost:$FIXTURE_PORT"))
        # a sandbox copy of a remote profile serves the remote host's NAME from the fixture's port (the name is MAPPED to the loopback address): this run's port, never another number
        pairs.insert(0, ("remote-demo.example.test:%d" % priv.fixture_port, "remote-demo.example.test:$FIXTURE_PORT"))
        # the preflight's own sentences carry the port as prose (`TLS handshake failed on :45593 (...)`, `nothing listening on :45593 (...)`,
        # `server on :45593 answered 503`): this run's fixture port, never another number
        pairs.insert(0, (" on :%d " % priv.fixture_port, " on :$FIXTURE_PORT "))
    return pairs
