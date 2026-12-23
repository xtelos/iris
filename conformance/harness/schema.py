"""P8-07: the case format, the field classes, the allowed-differences list and the loader that refuses.

This module is the whole of C-18 (SPEC): which fields are Exact, which rules exist, and the ONE list through which a
field is ever relaxed (`conformance/ALLOWED-DIFFERENCES.md`). The comparator imports its decisions from here, so
there is no second place that can disagree.

THE CLASSES (SPEC "What D-4 means, field by field"):

  exact     the default for EVERY field. Key sets, list lengths, types and values.
  bind      session id, pid, holder, port, temp and artifact paths: the first value seen binds and must recur.
  range     timings, frame counts, film durations, fps: a floor and/or cap the CASE declares, never one recording.
  property  pixel-derived values: by a named property (a colour within a stated tolerance of a planted one), never by byte.
  listed    the rules an ALLOWED-DIFFERENCES entry grants (free-text, any-string, prefix, one-of, parsed-json) plus two
            normalisers (mask-regex, drop-rows).

WHAT A CASE MAY NOT DO (each is a named `CaseRefused` code, each has a negative control in
`tests/test_conformance_harness.py`):

  no-owner, two-owners, bad-owner, mcp-before-p8-40     the owning-row tag (C-16, standing rule 8)
  stand-in-counted-as-browser, stand-in-env, unknown-fault, bad-stand-in, no-transcript, bad-transcript, fault-not-in-transcript,
  fault-names-no-command     a `stand_in` block that is not the one explicit, closed choice of P8-11
  exact-field-weakened     a rule other than exact on an Exact field (C-18)
  unlisted-widening        a rule other than exact on any other field with no entry that covers it (rule 2)
  bad-allowed-entry        an entry that names an Exact field, or that is malformed
  normaliser-touches-exact a normaliser whose scope names an Exact field, or that changes an Exact value
  bad-quarantine-entry, quarantine-unknown-case     a quarantine entry with no field, evidence or reason, or naming no case (rule 6)

Pure stdlib, Python 3.10.
"""
import ast
import functools
import hashlib
import json
import math
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONFORMANCE = os.path.join(ROOT, "conformance")
ALLOWED_PATH = os.path.join(CONFORMANCE, "ALLOWED-DIFFERENCES.md")
CONTRACT_DIR = os.path.join(CONFORMANCE, "contract")

FACES = ("cli", "mcp")
LANES = ("parallel", "serial")
NEEDS = ("browser", "ffmpeg")
#: A row id as an owner: two digits and, for a row the map added beside a numbered one (`P8-48c`), one lower-case letter. The digits alone are the row's number (the MCP rule reads them).
OWNER_RE = re.compile(r"^P8-([0-9][0-9])[a-z]?\Z")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DECISION_RE = re.compile(r"^(D|C)-\d+[a-z]?$")
ROW_RE = re.compile(r"^P8-\d\d[a-z]?$")
FIRST_MCP_ROW = 40
STATE_KEYS = frozenset({"files", "links", "fifos", "modes", "dirs", "hardlinks", "sparse", "mtimes"})
#: The latest modification time a seeded file may be given (`state.mtimes`, `fs.utime`): the year 2100, as seconds.
MAX_EPOCH = 4102444800
#: The largest file `state.sparse` may make (P8-10: a flow over the 16 MiB read cap, which a case file cannot carry as text). It is a
#: hole, so it takes no disk; the cap keeps a case from naming a size no filesystem under /tmp is meant to hold.
MAX_SPARSE = 1 << 30
FILM_KEYS = frozenset({"name", "colour", "tolerance", "expect", "min_pixels", "min_frames", "within"})
WINDOW_KEYS = frozenset({"name", "from", "where", "sidecar", "inset_s", "min_frames", "outside_min"})

#: A rule an `expect` entry may name. `exact` is the default and needs no entry; every other one needs an
#: ALLOWED-DIFFERENCES entry that covers the path (standing rule 2).
RULES = ("exact", "bind", "range", "property", "free-text", "any-string", "prefix", "one-of", "parsed-json")
NORMALISER_OPS = ("mask-regex", "drop-rows", "argparse-signature")
PROPERTIES = ("colour-near",)
#: The widest per-channel tolerance a planted colour may be given. Chrome writes a flat colour exactly; a tolerance is
#: for the one-step rounding of a colour space, and at 255 any two colours are equal.
MIN_WINDOW_INSET_S = 0.2
MAX_WINDOW_INSET_S = 2.0
MAX_COLOUR_TOLERANCE = 32

CASE_KEYS = frozenset({
    "id", "face", "owner", "owners", "tag", "argv", "script", "fixture", "state", "env", "stdin", "expect",
    "files", "forbid", "lane", "stand_in", "needs", "parse", "timeout_s", "note", "silent", "stranger", "stranger_user_data_dir", "held_on", "install", "config_trailing_slash", "side"})

#: The side entry points of C-26 a case may run (P8-45): `iris timeline validate ...` is the Rust spelling of `python3 -m iris.timeline_schema ...`. The value is the argv prefix the Rust
#: binary is given and the module the frozen Python is run as, so a golden is recorded from the module and a replay of the Rust binary is read against it. (`iris checks` and `iris graduation`
#: have no case: their frozen answers depend on a browser and a ledger the harness does not seed, and `rust/crates/iris/tests/side_pair.rs` holds them.)
SIDE_ENTRIES = {"timeline": (("timeline", "validate"), "iris.timeline_schema")}

#: Placeholders a case may use in argv, env values, state files, fixture-free strings and `forbid`.
STATIC_PLACEHOLDERS = frozenset({
    "TMP", "HOME", "CFG", "STATE", "OUT", "SESSIONS", "IRIS_STATE", "FIXTURE_URL", "FIXTURE_PORT", "REPO",
    "FIXTURE_CA", "FIXTURE_SPKI", "REAL_CHROME", "CASE_ID", "BOOT_ID", "STRANGER_PID", "STRANGER_EXE", "STRANGER_START", "STRANGER_START_WRONG",
    "STRANGER2_PID", "STRANGER2_EXE", "STRANGER2_START", "STRANGER2_START_WRONG", "RPC_ID", "EXT"})
PLACEHOLDER_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")

#: Set by the harness for every run; a case cannot name them (the recipe is the harness's, not the case's).
RESERVED_ENV = frozenset({
    "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR", "IRIS_SESSIONS", "IRIS_STATE", "IRIS_IMPL_LOG",
    "IRIS_BIN", "IRIS_ROUTE_TABLE", "IRIS_FRONT_PYTHON", "IRIS_CONFORMANCE_CDP_RENAME", "IRIS_CONFORMANCE_CONSTANT", "IRIS_CONFORMANCE_FORCED", "PATH", "PYTHONDONTWRITEBYTECODE"})

#: The two variables that are not `IRIS_*` a case may set (P8-32): where OpenSSL, and so the frozen Python's `ssl`, looks for the trust of an `https`
#: target (`SSL_CERT_FILE`, `SSL_CERT_DIR`). They say what a preflight trusts, which is the thing a TLS case is about, and nothing else of the
#: environment reaches a run, so a case cannot hand the iris process any other variable.
TRUST_ENV = frozenset({"SSL_CERT_FILE", "SSL_CERT_DIR"})

#: `fixture.tls` (P8-32): the page server speaks TLS with a certificate the harness makes with the `openssl` tool (REQUIRED, never skipped: a case whose
#: certificate was not made proves nothing). `healthy` is signed by a CA, `selfsigned` is a self-signed leaf marked `CA:TRUE` (the shape `openssl req -x509`
#: makes), `expired` is signed by the CA and ended in 2001, `wrongname` is signed by the CA and names `other.test` and 10.9.8.7. All but `selfsigned`
#: name `localhost` and 127.0.0.1 too, except `wrongname`. `$FIXTURE_CA` is the PEM file that trusts the server: the CA, or the self-signed certificate itself.
#: `devhost` (P8-32 slice C) is `selfsigned` that also names the shared remote host (`remote-demo.example.test`), the certificate a SANDBOX copy of a remote profile
#: pins: the sandbox's `ca_file` is the certificate itself and its `spki` is `$FIXTURE_SPKI`, the base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo (what Chrome is told
#: to accept by `--ignore-certificate-errors-spki-list`).
TLS_FLAVOURS = ("healthy", "selfsigned", "devhost", "expired", "wrongname")


#: The keys of a fixture route (P8-10): a response the page server sends exactly, so a case can name a download (a
#: `Content-Disposition`), a status or a content type that a plain file cannot carry.
ROUTE_KEYS = frozenset({"status", "content_type", "body", "headers", "fill", "first_browser", "declared_length"})
#: `declared_length` (P8-12 batch 5) is the number the route's `Content-Length` header says, which must be LARGER than the body it sends (a
#: positive integer up to MAX_FILL): the server writes the shorter body and closes, so the client sees a response that ended early. It
#: is how a case reaches a download Chrome reports as cancelled; a length SMALLER than the body would be a framing error, not that fault.
#: `first_browser` is a response (status, content type, body, headers: no `fill`, no nesting) the route sends to the FIRST request that
#: carries a User-Agent, which only a browser's does (iris's own preflight probe sends none); that request and every other one get
#: the route's own response. It is how a page disagrees with itself between two runs of one command (P8-10e, `shoot --repeat`):
#: every run is a new browser with a new profile, so the SERVER is what remembers. A fresh server counts from zero for each run of a case.
FIRST_BROWSER_KEYS = frozenset({"status", "content_type", "body", "headers"})
#: `fill` is `{"char": "x", "length": n}`, a body of n copies of one printable ASCII character, so a case can hand the browser
#: a file past a cap (a MiB or two) that a case file could not carry as text. The bound is the harness's, never the case's.
MAX_FILL = 64 << 20
#: The standalone servers of P8-08's inventory (`conformance/servers/popup_fixture.py`) a case may name instead of listing pages:
#: `fixture: {"server": "popup"}` serves the popup, tab, download and dialog pages with their slow, hanging and streaming
#: routes. A closed set, so a typo is refused at load rather than run against nothing.
NAMED_FIXTURES = frozenset({"popup", "device", "redirect", "nodoc"})
#: `device` (P8-10e) is `conformance/servers/device_fixture.py`: `/responsive` (a box the SERVER paints by user agent), `/plain`, `/hover`, `/contrast`, `/wide`,
#: `/resizeask`, `/reactive`, `/loadonly` and `/pulse`; its pages answer by the request's user agent, which a spec of static responses cannot say.
#: `redirect` and `nodoc` (P8-10f) are `conformance/servers/redirect_fixture.py` (pages that MOVE: server redirects, a `/flip` that changes after the first browser
#: request, a client-side `replaceState`, a random-state login redirect) and `conformance/servers/nodoc_fixture.py` (routes that produce NO document: a PDF, an
#: attachment, a 204, a redirect to a file); each keeps per-process state (a hit counter) a spec of static responses cannot say.
#: `{pause: seconds}` is an MCP step the harness takes between two calls (P8-10): it sends nothing and compares nothing, so a
#: popup or a download that is still arriving has landed before the next call asks about it. Bounded; never a way to wait for a
#: value (a case that needs one polls with the server's own `iris_wait`).
MAX_PAUSE = 10.0


def _check_route(path, resp, source, nested=False):
    bad = lambda why: CaseRefused("bad-case", "fixture route %r: %s" % (path, why), source)
    if not (isinstance(path, str) and path.startswith("/") and "?" not in path):
        raise bad("the path starts with / and carries no query")
    keys = FIRST_BROWSER_KEYS if nested else ROUTE_KEYS
    if not (isinstance(resp, dict) and set(resp) <= keys):
        raise bad("a %sresponse has only %s" % ("first_browser " if nested else "", ", ".join(sorted(keys))))
    if "first_browser" in resp:
        _check_route(path, resp["first_browser"], source, nested=True)
    st = resp.get("status", 200)
    if not (isinstance(st, int) and not isinstance(st, bool) and 100 <= st <= 599):
        raise bad("status is an integer from 100 to 599")
    ct = resp.get("content_type")
    if ct is not None and not (isinstance(ct, str) and "\n" not in ct and "\r" not in ct):
        raise bad("content_type is one line of text")
    if "body" in resp and "fill" in resp:
        raise bad("body and fill are exclusive")
    if "body" in resp and not isinstance(resp["body"], str):
        raise bad("body is text")
    fill = resp.get("fill")
    if fill is not None:
        if not (isinstance(fill, dict) and set(fill) == {"char", "length"} and isinstance(fill["char"], str)
                and len(fill["char"]) == 1 and 32 <= ord(fill["char"]) < 127 and isinstance(fill["length"], int)
                and not isinstance(fill["length"], bool) and 0 < fill["length"] <= MAX_FILL):
            raise bad("fill is {char: one printable ASCII character, length: 1 to %d}" % MAX_FILL)
    if "declared_length" in resp:
        dl = resp["declared_length"]
        have = len(resp.get("body", "").encode("utf-8")) if "fill" not in resp else fill["length"]
        if not (isinstance(dl, int) and not isinstance(dl, bool) and have < dl <= MAX_FILL):
            raise bad("declared_length is an integer larger than the body's length and at most %d" % MAX_FILL)
    hdrs = resp.get("headers", [])
    if not (isinstance(hdrs, list) and all(isinstance(h, list) and len(h) == 2 and all(
            isinstance(x, str) and "\n" not in x and "\r" not in x for x in h) for h in hdrs)):
        raise bad("headers is a list of [name, value] pairs of one-line text")


#: What an `install` case may remove from the install copy: the pinned assets of the frozen Python tree.
INSTALL_ROOTS = ("iris",)

#: The kinds an `install.edit` declares (P8-12 review round 1). Only the first two make a state REACHED: a bound moved or a command refused
#: is a real run of the real code reading a real failure, and a rewritten condition is not (it claims a failure that did not happen).
EDIT_KINDS = ("constant", "cdp-rename", "forced")
CREDITED_EDIT_KINDS = ("constant", "cdp-rename")
_CDP_NAME = re.compile(r"^[A-Z][A-Za-z]*\.[a-z][A-Za-z]*$")
_CONST_NAME = re.compile(r"^_?[A-Z][A-Z0-9_]*$")


def real_source(rel):
    """The text of `rel` (`iris/cut.py`) in THIS checkout, or None: the original an `install.edit` is read against."""
    try:
        with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


INSTALL_EDITS_PINS = os.path.join(CONFORMANCE, "contract", "install-edits.json")


def edit_pin(kind, edit):
    """The pin of an `install.edit`: the SHA-256 of its kind and its edit as canonical JSON. Two cases with the same edit share one."""
    return hashlib.sha256(json.dumps([kind, edit], sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def pinned_edits():
    """The set of pins `conformance/contract/install-edits.json` holds, or the empty set when it is missing or malformed (then nothing is accepted without the tree)."""
    try:
        with open(INSTALL_EDITS_PINS, encoding="utf-8") as fh:
            return set(json.load(fh)["edits"])
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def _literal_only(node):
    """True for a literal number, or a dict (string keys), tuple or list of them, with `+ - * / //` and a sign between numbers: no name, no call, no string value, no boolean."""
    if isinstance(node, ast.Constant):
        return type(node.value) in (int, float)
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, (ast.USub, ast.UAdd)) and _literal_only(node.operand)
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv)) and _literal_only(node.left) and _literal_only(node.right)
    if isinstance(node, ast.Dict):
        return all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys) and all(_literal_only(v) for v in node.values)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_literal_only(v) for v in node.elts)
    return False


def _shape(value):
    """`(type, ...)` of an evaluated literal, or None for a non-finite float (`1e999`, which is how a number is written to be infinity)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return ("int",)
    if isinstance(value, float):
        return ("float",) if math.isfinite(value) else None
    if isinstance(value, dict):
        parts = [(k, _shape(v)) for k, v in value.items()]
        return None if any(sh is None for _k, sh in parts) else ("dict", tuple(parts))
    if isinstance(value, (tuple, list)):
        parts = [_shape(v) for v in value]
        return None if None in parts else (type(value).__name__, tuple(parts))
    return None


def _fold(node):
    """The SHAPE two values of one type share (`("float",)`, `("int",)`, a dict's keys with each value's shape), or None when `node` is not a literal number (or a dict, tuple or list of
    them) or does not evaluate to a finite one: `1/0` raises, `1e999` is infinity, a name or a call is not a literal. A constant is a number a person wrote, never a computation on a name."""
    if not _literal_only(node):
        return None
    try:
        value = eval(compile(ast.Expression(node), "<edit>", "eval"), {"__builtins__": {}})   # noqa: S307 - only the literal nodes `_literal_only` admits
    except Exception:  # noqa: BLE001 - ZeroDivisionError, OverflowError: not a value
        return None
    return _shape(value)


def _parse(text):
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError):
        return None


@functools.lru_cache(maxsize=None)
def _constant_swap_problem(src, old, new):
    """None when swapping `old` for `new` in `src` changes ONE module-level assignment of an UPPER_CASE name to a literal number (or a dict, tuple or list of numbers) of the same
    type and nothing else, else why not. Both texts are parsed and the two trees compared, so a local variable, a deleted guard, an injected statement, a string and a second line
    each read as what they are."""
    if "\n" in old or "\n" in new:
        return "a constant swap is one line of source"
    if src.count(old) != 1:
        return "`old` occurs %d times in the source (it must occur once)" % src.count(old)
    at = src.index(old)
    if at and src[at - 1] != "\n":
        return "`old` does not start at column 0 (a constant is a module-level name; a line inside a function or a class is not one)"
    before, after = _parse(src), _parse(src[:at] + new + src[at + len(old):])
    if before is None:
        return "the source does not parse"
    if after is None:
        return "the edited source does not parse"
    if len(before.body) != len(after.body):
        return "the edit adds or removes a statement"
    diff = [i for i, (x, y) in enumerate(zip(before.body, after.body)) if ast.dump(x) != ast.dump(y)]
    if len(diff) != 1:
        return "the edit changes %d module-level statements, not one" % len(diff)
    x, y = before.body[diff[0]], after.body[diff[0]]
    for node in (x, y):
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            return "the statement it changes is not an assignment to one name"
    if x.targets[0].id != y.targets[0].id:
        return "the edit renames the name it assigns"
    if not _CONST_NAME.match(x.targets[0].id):
        return "%s is not an UPPER_CASE constant" % x.targets[0].id
    fx, fy = _fold(x.value), _fold(y.value)
    if fx is None or fy is None:
        return "%s is not a literal number (or a dict, tuple or list of numbers) both before and after" % x.targets[0].id
    if fx != fy:
        return "the new value of %s is not the same type and shape as the old one (%s to %s)" % (x.targets[0].id, fx, fy)
    return None


def _cdp_calls(tree):
    """Every first-argument string of an `X.call("Domain.command", ...)` in `tree`, in walk order, each BLANKED in the tree so two dumps compare what else changed."""
    out = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "call" and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and _CDP_NAME.match(node.args[0].value)):
            out.append(node.args[0].value)
            node.args[0].value = ""
    return out


@functools.lru_cache(maxsize=None)
def _cdp_rename_problem(src, old, new):
    """None when the edit changes the command named by ONE `X.call("Domain.command", ...)` to `"Domain.commandNo"` (a name Chrome has no command for) and nothing else, else why not.
    The two trees are compared with every command string blanked, so a renamed comparison, a changed argument or a second edit read as what they are."""
    if src.count(old) != 1:
        return "`old` occurs %d times in the source (it must occur once)" % src.count(old)
    before, after = _parse(src), _parse(src.replace(old, new, 1))
    if before is None or after is None:
        return "the source or the edited source does not parse"
    names_before, names_after = _cdp_calls(before), _cdp_calls(after)
    if ast.dump(before) != ast.dump(after):
        return "the edit changes something besides the name of a CDP command"
    changed = [(a, b) for a, b in zip(names_before, names_after) if a != b]
    if len(names_before) != len(names_after) or len(changed) != 1 or changed[0][1] != changed[0][0] + "No":
        return "the edit does not rename exactly one `X.call(\"Domain.command\", ...)` to `Domain.commandNo`"
    return None


def edit_kind_problem(edit, kind, read=None):
    """None when `edit` (`{path: [[old, new], ...]}`) is what `kind` says it is, else why not. `read(path)` is the text of the ORIGINAL file (default: this checkout's `iris/`).
    A `forced` edit is anything, and is never credited. A credited kind is ONE pair, read against the source as syntax: `constant` is one module-level UPPER_CASE number given another
    number of the same type, `cdp-rename` is one command renamed `Domain.commandNo`. A case cannot call a rewritten condition, a local, a string or a second edit either."""
    if kind not in EDIT_KINDS:
        return "`kind` is one of %s, not %r" % (", ".join(EDIT_KINDS), kind)
    if kind == "forced":
        return None
    pairs = [(rel, old, new) for rel, prs in edit.items() for old, new in prs]
    if len(pairs) != 1:
        return "a %s is ONE swap of ONE text (this edit has %d pairs): the other kind is `forced`" % (kind, len(pairs))
    rel, old, new = pairs[0]
    src = (read or real_source)(rel)
    if src is None:
        # The frozen tree is gone (the cutover): a credited edit is accepted when it is PINNED, that is when it is exactly one that was read against the real source
        # while the tree was here (`conformance/contract/install-edits.json`, written by `tools/pin_install_edits.py`). Never when a caller passed its own reader.
        if read is None and edit_pin(kind, edit) in pinned_edits():
            return None
        return "%s is not a file of the tree, so the edit cannot be read against it" % rel
    why = (_constant_swap_problem if kind == "constant" else _cdp_rename_problem)(src, old, new)
    return None if why is None else "the edit of %s is not a %s: %s (%r to %r)" % (rel, kind, why, old[:50], new[:50])


def _check_install(case, source):
    """P8-12: `install: {"remove": ["iris/planted/occluded.must-fail.html"]}` runs the binary from a COPY of its install tree with those
    files gone (the withdrawal rule: a check with a planted file missing may not report `fail:`). `install.replace` (batch 3) is
    `{"iris/vendor/gifenc/gifenc.js": "text"}`: the file is written with exactly that text instead (a pinned asset that is present and
    WRONG: `cut --gif` refuses `refused:vendor-mismatch`). `install.edit` (batch 4) is `{"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}`:
    a SOURCE SEAM, each `old` text must occur exactly once in the copy and is swapped for `new`. The edit DECLARES its `kind` (`install.kind`, required
    with `edit`): `constant` (a named bound given another number: `USE_TIMEOUT = 300.0` to `USE_TIMEOUT = 2.0`), `cdp-rename` (a CDP command named something a real
    Chrome has no command for: `"Page.captureScreenshot"` to `"Page.captureScreenshotNo"`, nothing else changed) or `forced` (anything else: a deciding condition
    rewritten, an exception or bytes injected). `edit_kind_problem` holds the edit to the kind it declares (a credited kind is ONE pair, read against the real source as syntax: one module-level UPPER_CASE number given another of the same
    type, or one `X.call("Domain.command", ...)` renamed `Domain.commandNo`, and nothing else), and the coverage report credits a state to a case only
    for the first two (a forced state is not a state a real run reached). It names the Python layout: a Rust binary is refused until the porting row that owns the
    state names a Rust-side seam. Any of the three, at least one.
    The CLI face takes all three, an MCP case takes `edit` alone. A path is relative, has no `..`,
    and is inside `iris/` (the package and its pinned assets); the real tree is never touched."""
    inst = case.get("install")
    if inst is None:
        return
    bad = lambda why: CaseRefused("bad-case", "install: %s" % why, source)
    rem = inst.get("remove", []) if isinstance(inst, dict) else None
    rep = inst.get("replace", {}) if isinstance(inst, dict) else None
    edi = inst.get("edit", {}) if isinstance(inst, dict) else None
    if not (isinstance(inst, dict) and set(inst) <= {"remove", "replace", "edit", "kind"} and isinstance(rem, list) and isinstance(rep, dict)
            and isinstance(edi, dict) and (rem or rep or edi)):
        raise bad('is {"remove": [relative paths], "replace": {relative path: text}, "edit": {relative path: [[old, new], ...]}, "kind": ...}, '
                  "at least one of the first three non-empty")
    if bool(edi) != ("kind" in inst):
        raise bad("`kind` names an `edit` and an `edit` names its `kind` (one of %s)" % ", ".join(EDIT_KINDS))
    if case.get("face") != "cli" and not (edi and not rem and not rep):
        raise bad("only a CLI case runs from an install copy with files removed or replaced (an MCP case may carry `edit` alone)")
    if len(set(rem) | set(rep) | set(edi)) != len(rem) + len(rep) + len(edi):
        raise bad("a path is removed, replaced or edited, not two of them")
    if not all(isinstance(v, str) for v in rep.values()):
        raise bad("a replacement is the text of the file")
    for rel, pairs in edi.items():
        if not (isinstance(pairs, list) and pairs and all(
                isinstance(pr, list) and len(pr) == 2 and all(isinstance(t, str) for t in pr) and pr[0] and pr[0] != pr[1] for pr in pairs)):
            raise bad("an edit of %r is a non-empty list of [old, new] text pairs, old non-empty and different from new" % rel)
    if edi:
        why = edit_kind_problem(edi, inst["kind"])
        if why:
            raise bad(why)
    for rel in list(rem) + list(rep) + list(edi):
        parts = rel.split("/") if isinstance(rel, str) else []
        if not (parts and parts[0] in INSTALL_ROOTS and len(parts) > 1 and all(p not in ("", ".", "..") for p in parts)):
            raise bad("%r is not a path inside %s/ (relative, no .., no empty part)" % (rel, "/".join(INSTALL_ROOTS)))


class CaseRefused(Exception):
    """A case, a rule or an allowed-differences entry the loader refuses. `code` is the named reason."""

    def __init__(self, code, detail, source=None):
        self.code = code
        self.detail = detail
        self.source = source
        super().__init__("%s: %s%s" % (code, detail, (" [%s]" % source) if source else ""))


# ---------------------------------------------------------------------------
# Which fields are Exact
# ---------------------------------------------------------------------------
#: Field NAMES that no case, entry or normaliser can weaken (SPEC D-4 "Exact"). The last named segment of the
#: path is looked up lowercased. `exit` is the exit code's path. The MCP names cover tool names, schemas,
#: annotations and error codes (`code`), and `description` is the static prose of a tool or a flag.
EXACT_NAMES = frozenset({
    "verdict", "state", "arm", "exit", "exit_code", "returncode", "count", "code", "tool", "tools",
    "annotations", "inputschema", "schema", "description", "required", "enum", "type", "properties",
    "additionalproperties", "readonlyhint", "destructivehint", "idempotenthint", "openworldhint",
    "protocolversion", "jsonrpc", "method"})
#: A suffix that makes a name Exact: `chrome_shell_state` is an enum, `held_count` a count.
EXACT_SUFFIXES = ("_state", "_arm", "_verdict", "_count")

_CLASSED = re.compile(r"^(unverified|fail|refused|unverifiable):[a-z][a-z0-9-]*")


def leaf_name(path):
    """The last NAMED segment of a path: `stdout.sessions[0].state` is `state`, `stdout.tags[2]` is `tags`."""
    base = re.sub(r"(\[(?:\d+|\*)\])+$", "", path)
    return base.rsplit(".", 1)[-1].lower()


def is_exact_name(name):
    name = name.lower()
    return name in EXACT_NAMES or name.endswith(EXACT_SUFFIXES)


def is_exact_path(path):
    return is_exact_name(leaf_name(path))


def is_exact_leaf(path, value):
    """Is this VALUE at this path Exact? By its name, or by what it is (is_exact_value). One refinement, measured on
    `doctor --json`: `sessions_state` and `servers_state` end in `_state` and hold a PATH, not an enum. A suffix-named
    field whose value is an absolute path string is a path (bound, normalised); a field named exactly `state`,
    `arm`, `verdict` or `count` is Exact whatever it holds."""
    name = leaf_name(path)
    if name in EXACT_NAMES:
        return True
    if name.endswith(EXACT_SUFFIXES) and not (isinstance(value, str) and (value.startswith("/") or value.startswith("$"))):
        return True
    return is_exact_value(value)


_VOCAB = None


def vocabulary():
    """Every verdict word, success word, plain non-pass word and `class:name` state of the frozen contract
    (P8-06's JSON). A string equal to one is Exact wherever it appears, whatever its field is called."""
    global _VOCAB
    if _VOCAB is None:
        words = set()
        with open(os.path.join(CONTRACT_DIR, "states.json"), encoding="utf-8") as fh:
            states = json.load(fh)
        for row in states["classed_states"]:
            words.add(row["state"])
        for key in ("success_words", "plain_non_pass_words", "verdict_words"):
            for row in states[key]:
                words.add(row["word"])
        with open(os.path.join(CONTRACT_DIR, "arms.json"), encoding="utf-8") as fh:
            arms = json.load(fh)
        words.update(arms["arm_order"])
        words.update(arms["verdict_words"])
        words.add("pass")
        _VOCAB = frozenset(words)
    return _VOCAB


def is_exact_value(value):
    """A boolean, a null, or a string that is a state or a verdict word is Exact in any field."""
    if value is None or isinstance(value, bool):
        return True
    return isinstance(value, str) and value in vocabulary()


def leading_token(text):
    """The leading `refused:x` / `unverified:x` token of a reason, or None."""
    m = _CLASSED.match(text) if isinstance(text, str) else None
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# Path patterns: `a.b[*].c`, `*` one segment, `**` any depth, `[*]` any index
# ---------------------------------------------------------------------------
_PAT_CACHE = {}


def pattern_regex(pattern):
    rx = _PAT_CACHE.get(pattern)
    if rx is None:
        out = []
        for tok in re.split(r"(\*\*|\[\*\]|\*)", pattern):
            if tok == "**":
                out.append(".*")
            elif tok == "[*]":
                out.append(r"\[(?:\d+|\*)\]")
            elif tok == "*":
                out.append(r"[^.\[\]]*")
            else:
                out.append(re.escape(tok))
        rx = _PAT_CACHE[pattern] = re.compile("^" + "".join(out) + "$")
    return rx


def path_matches(pattern, path):
    return pattern_regex(pattern).match(path) is not None


_INDEX_PART = re.compile(r"(\[(?:\d+|\*)\])")


def index_specialises(specific, general):
    """True when the key `specific` is the key `general` with a concrete array index (`[11]`) where `general` has `[*]`, and nothing else
    differs. Only that: a different name, a `*` or a `**` in another place is never a specialisation here. The one reader is the
    comparator's choice among `bind` keys (a document's own bind name, `compare.compare`)."""
    if specific == general:
        return False
    ps, pg = _INDEX_PART.split(specific), _INDEX_PART.split(general)
    if len(ps) != len(pg):
        return False
    narrowed = False
    for s, g in zip(ps, pg):
        if s == g:
            continue
        if g == "[*]" and re.fullmatch(r"\[\d+\]", s):
            narrowed = True
            continue
        return False
    return narrowed


def indexes_of(path):
    return re.findall(r"\[(\d+)\]", path)


def resolve_when_path(when_path, leaf_path):
    """Substitute the leaf's own array indexes, in order, into the `[*]`s of a `when` path."""
    idx = iter(indexes_of(leaf_path))

    def sub(_m):
        try:
            return "[%s]" % next(idx)
        except StopIteration:
            return "[*]"
    return re.sub(r"\[\*\]", sub, when_path)


def lookup(tree, path):
    """The value at a concrete path in an observed tree, or a unique sentinel when it is not there."""
    cur = tree
    for m in re.finditer(r"\.?([^.\[\]]+)|\[(\d+)\]", path):
        key, idx = m.group(1), m.group(2)
        try:
            cur = cur[int(idx)] if idx is not None else cur[key]
        except (KeyError, IndexError, TypeError):
            return MISSING
    return cur


class _Missing:
    def __repr__(self):
        return "<missing>"


MISSING = _Missing()


# ---------------------------------------------------------------------------
# ALLOWED-DIFFERENCES.md
# ---------------------------------------------------------------------------
_FENCE = re.compile(r"^```json allowed-differences\n(.*?)\n```", re.S | re.M)


def _check_fields_not_exact(fields, ident, code):
    if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f for f in fields):
        raise CaseRefused("bad-allowed-entry", "entry %r needs a non-empty list of field patterns" % ident)
    for f in fields:
        name = leaf_name(f)
        if name in ("*", "**", "") or is_exact_name(name):
            raise CaseRefused(code, "entry %r names %r: the last segment %r is an Exact field or a bare wildcard, "
                                    "which no entry can relax (C-18)" % (ident, f, name))


LIST_CLASS_KEYS = frozenset({"id", "kind", "fields", "where", "timing_keys", "max_rows", "min_row_seconds", "slack_s",
                             "seconds_key", "overlap_whys", "when", "decision", "row", "reason"})


def _check_list_class(e, ident, source):
    """A `list-class` entry (P8-10, `film-gaps-no-frames-class`): in a list of rows, the rows `where` selects are a timing-derived
    class (a count bounded by `max_rows`, a position that may split but not move, timing fields in a range) and every other row is
    compared exactly. Like a normaliser it applies to every case, so the loader refuses what could widen it: a selector on an Exact
    name or value (it would put verdicts in the class), an Exact timing key, a floor the slack can swallow."""
    if set(e) - LIST_CLASS_KEYS:
        raise CaseRefused("bad-allowed-entry", "entry %r: unknown key(s) %s" % (ident, sorted(set(e) - LIST_CLASS_KEYS)), source)
    _check_fields_not_exact(e.get("fields"), ident, "bad-allowed-entry")
    where = e.get("where")
    if not isinstance(where, dict) or not where:
        raise CaseRefused("bad-allowed-entry", "entry %r: a list-class entry needs a `where` that selects the class" % ident, source)
    for k, want in where.items():
        if is_exact_name(k) or is_exact_value(want):
            raise CaseRefused("normaliser-touches-exact", "entry %r: the class is selected on %r=%r, an Exact field or value: a "
                              "row filter would equate two verdicts or change a count (C-18)" % (ident, k, want), source)
    tk = e.get("timing_keys")
    if not (isinstance(tk, list) and len(tk) == 2 and all(isinstance(k, str) and k for k in tk) and tk[0] != tk[1]):
        raise CaseRefused("bad-allowed-entry", "entry %r: timing_keys is the two keys that open and close a row" % ident, source)
    for k in tk:
        if is_exact_name(k) or k in where:
            raise CaseRefused("normaliser-touches-exact", "entry %r: timing key %r is an Exact field or the selector" % (ident, k),
                              source)
    mr, floor_s, slack = e.get("max_rows"), e.get("min_row_seconds"), e.get("slack_s")
    if not (isinstance(mr, int) and not isinstance(mr, bool) and 1 <= mr <= 100000):
        raise CaseRefused("bad-allowed-entry", "entry %r: max_rows is a whole number of rows, the documented bound" % ident, source)
    if not (_finite(floor_s) and floor_s > 0 and _finite(slack) and 0 <= slack < 0.01 and floor_s > 2 * slack):
        raise CaseRefused("bad-allowed-entry", "entry %r: min_row_seconds is a positive floor and slack_s a rounding allowance "
                          "(under 0.01 s, under half the floor)" % ident, source)
    ow = e.get("overlap_whys")
    if not (isinstance(ow, list) and all(isinstance(w, str) and w for w in ow) and len(set(ow)) == len(ow)):
        raise CaseRefused("bad-allowed-entry", "entry %r: overlap_whys lists the kinds of row that may overlap the page rows "
                          "(a list of words, possibly empty)" % ident, source)
    for w in ow:
        for k, want in where.items():
            if want == w:
                raise CaseRefused("bad-allowed-entry", "entry %r: the class itself (%r) cannot be one of the overlap_whys" % (ident, w), source)
    sk = e.get("seconds_key")
    if sk is not None and not (isinstance(sk, str) and sk and not is_exact_name(sk)):
        raise CaseRefused("bad-allowed-entry", "entry %r: seconds_key names the sibling that holds the film's length" % ident, source)


NULL_VS_STRING_KEYS = frozenset({"id", "kind", "fields", "up", "object_keys", "decision", "row", "reason"})


def _check_null_vs_string(e, ident, source):
    """A `recorded-null-vs-string` entry (P8-40, `baseline-stamp-browser-build`): at the leaf a `fields` pattern names, the GOLDEN (the frozen Python's
    recording) holds `null` and the REPLAY holds a non-empty string, and nowhere else. A `null` is Exact in every field (`is_exact_value`), which no rule or
    normaliser may relax and none sees both sides at once, so this is its own kind, and it is the narrowest one: the direction is fixed (a replay `null` against a
    golden string, a golden string against another string, and a golden `null` against an empty string or a non-string all still differ), the object `up` levels above
    the leaf must hold EXACTLY the keys `object_keys` names on both sides (a stamp file is recognised by its key set, as `paths._json_kind` does), and the field may not
    be an Exact name. It applies to every case, as a normaliser does, so the loader pins what could widen it."""
    if set(e) - NULL_VS_STRING_KEYS:
        raise CaseRefused("bad-allowed-entry", "entry %r: unknown key(s) %s" % (ident, sorted(set(e) - NULL_VS_STRING_KEYS)), source)
    _check_fields_not_exact(e.get("fields"), ident, "normaliser-touches-exact")
    up = e.get("up")
    if not (isinstance(up, int) and not isinstance(up, bool) and 1 <= up <= 4):
        raise CaseRefused("bad-allowed-entry", "entry %r: up is how many segments above the leaf the keyed object sits (1 to 4)" % ident, source)
    for f in e["fields"]:
        if "**" in f or f.count(".") < up:
            raise CaseRefused("bad-allowed-entry", "entry %r: field %r must name a leaf with at least `up` segments above it and no `**`" % (ident, f), source)
    keys = e.get("object_keys")
    if not (isinstance(keys, list) and len(keys) >= 2 and all(isinstance(k, str) and k for k in keys) and len(set(keys)) == len(keys)):
        raise CaseRefused("bad-allowed-entry", "entry %r: object_keys is the exact key set of the object that holds the field (two or more names)" % ident, source)


def _check_one_of_values(values, ident, source):
    """The list a `one-of` entry holds (the owner, 2026-12-11): the ONLY values the field may read, on either side. A non-empty list of
    distinct JSON scalars, distinct by type as well as by value (`1`, `1.0` and `true` are three). A boolean, a null and a state or
    verdict word are Exact in any field (C-18), so a list that holds one would let the rule equate two verdicts: refused."""
    if not (isinstance(values, list) and values):
        raise CaseRefused("bad-allowed-entry", "entry %r: a one-of rule needs `values`, a non-empty list" % ident, source)
    seen = set()
    for v in values:
        if v is not None and not isinstance(v, (str, int, float, bool)) or (isinstance(v, float) and not math.isfinite(v)):
            raise CaseRefused("bad-allowed-entry", "entry %r: a one-of value is a JSON scalar (a string, a finite number), got %r"
                              % (ident, v), source)
        if is_exact_value(v) or leading_token(v):
            raise CaseRefused("bad-allowed-entry", "entry %r: a one-of value may not be a boolean, a null, a state or verdict word "
                              "or a classed token, which are Exact in any field (C-18): %r" % (ident, v), source)
        key = (type(v).__name__, v)
        if key in seen:
            raise CaseRefused("bad-allowed-entry", "entry %r: the one-of value %r is listed twice" % (ident, v), source)
        seen.add(key)


def parse_allowed(text, source=ALLOWED_PATH):
    """The machine-readable half of the allowed-differences file: ONE fenced block tagged
    `json allowed-differences`. Returns a list of validated entries (dicts). Refuses a malformed file, and an
    entry that names an Exact field (it cannot be allowed to differ)."""
    blocks = _FENCE.findall(text)
    if len(blocks) != 1:
        raise CaseRefused("bad-allowed-entry", "expected exactly one ```json allowed-differences block, found %d"
                          % len(blocks), source)
    try:
        doc = json.loads(blocks[0])
    except ValueError as exc:
        raise CaseRefused("bad-allowed-entry", "the block is not JSON: %s" % exc, source)
    if not isinstance(doc, dict) or doc.get("format") != 1 or not isinstance(doc.get("entries"), list):
        raise CaseRefused("bad-allowed-entry", "the block must be {\"format\": 1, \"entries\": [...]}", source)
    seen = set()
    for e in doc["entries"]:
        if not isinstance(e, dict):
            raise CaseRefused("bad-allowed-entry", "an entry is not an object", source)
        ident = e.get("id")
        if not isinstance(ident, str) or not ID_RE.match(ident) or ident in seen:
            raise CaseRefused("bad-allowed-entry", "entry id %r is missing, malformed or repeated" % (ident,), source)
        seen.add(ident)
        for key in ("decision", "row", "reason"):
            if not isinstance(e.get(key), str) or not e[key]:
                raise CaseRefused("bad-allowed-entry", "entry %r has no %s" % (ident, key), source)
        if not DECISION_RE.match(e["decision"]) or not ROW_RE.match(e["row"]):
            raise CaseRefused("bad-allowed-entry", "entry %r: decision %r or row %r is malformed"
                              % (ident, e["decision"], e["row"]), source)
        kind = e.get("kind", "rule")
        if kind == "rule":
            if e.get("rule") not in RULES or e.get("rule") == "exact":
                raise CaseRefused("bad-allowed-entry", "entry %r: rule %r is not a relaxing rule" % (ident, e.get("rule")),
                                  source)
            if e["rule"] == "prefix" and not (isinstance(e.get("prefix"), str) and e["prefix"]):
                raise CaseRefused("bad-allowed-entry", "entry %r: a prefix rule needs a prefix" % ident, source)
            if e["rule"] == "one-of":
                _check_one_of_values(e.get("values"), ident, source)
            if e["rule"] == "parsed-json":
                if not (isinstance(e.get("fields"), list) and e["fields"] == ["stdout"]):
                    raise CaseRefused("bad-allowed-entry", "entry %r: parsed-json is the entry for `stdout` alone" % ident,
                                      source)
            else:
                _check_fields_not_exact(e.get("fields"), ident, "bad-allowed-entry")
        elif kind == "normaliser":
            if e.get("op") not in NORMALISER_OPS:
                raise CaseRefused("bad-allowed-entry", "entry %r: unknown normaliser op %r" % (ident, e.get("op")), source)
            _check_fields_not_exact(e.get("fields"), ident, "normaliser-touches-exact")
            if e["op"] == "mask-regex":
                try:
                    rx = re.compile(e["pattern"])
                except (KeyError, TypeError, re.error):
                    raise CaseRefused("bad-allowed-entry", "entry %r: mask-regex needs a valid pattern" % ident, source)
                if not isinstance(e.get("replace"), str):
                    raise CaseRefused("bad-allowed-entry", "entry %r: mask-regex needs a replacement" % ident, source)
                # a mask that CAN rewrite a state token is refused here, not only when it fires: probe the pattern
                # against every state, verdict and success word and a bare `class:` prefix, and its replacement for one
                for word in sorted(vocabulary()) + ["refused:x", "unverified:x", "fail:x", "unverifiable:x"]:
                    if rx.search(word):
                        raise CaseRefused("normaliser-touches-exact", "entry %r: the mask pattern matches the Exact word %r, so "
                                          "it could rewrite a state or verdict (C-18)" % (ident, word), source)
                if re.search(r"(?:refused|unverified|fail|unverifiable):", e["replace"]):
                    raise CaseRefused("normaliser-touches-exact", "entry %r: the replacement writes a state token (C-18)" % ident,
                                      source)
            elif e["op"] == "drop-rows":
                if not isinstance(e.get("where"), dict) or not e["where"]:
                    raise CaseRefused("bad-allowed-entry", "entry %r: drop-rows needs a `where`" % ident, source)
                for k, want in e["where"].items():
                    if is_exact_name(k) or is_exact_value(want):
                        raise CaseRefused("normaliser-touches-exact", "entry %r: drop-rows selects on %r=%r, an Exact field or "
                                          "value: a row filter would equate two verdicts or change a count (C-18)"
                                          % (ident, k, want), source)
            elif e["op"] == "argparse-signature":
                if e["fields"] and any(leaf_name(f) not in ("stderr", "stdout") for f in e["fields"]):
                    raise CaseRefused("bad-allowed-entry", "entry %r: argparse-signature reads stderr or stdout text only"
                                      % ident, source)
        elif kind == "list-class":
            _check_list_class(e, ident, source)
        elif kind == "recorded-null-vs-string":
            _check_null_vs_string(e, ident, source)
        else:
            raise CaseRefused("bad-allowed-entry", "entry %r: kind %r is not rule, normaliser, list-class or recorded-null-vs-string" % (ident, kind), source)
        when = e.get("when")
        if when is not None and not (isinstance(when, dict) and isinstance(when.get("path"), str) and "equals" in when):
            raise CaseRefused("bad-allowed-entry", "entry %r: `when` is {path, equals}" % ident, source)
        if "cases" in e:
            # D-17a (P8-46): a rule entry may be scoped to the case ids it names; only those cases may declare its rule
            cs = e["cases"]
            if kind != "rule" or not (isinstance(cs, list) and cs and all(isinstance(c, str) and ID_RE.match(c) for c in cs)
                                      and len(set(cs)) == len(cs)):
                raise CaseRefused("bad-allowed-entry", "entry %r: `cases` is a non-empty list of distinct case ids, on a rule entry" % ident, source)
    return doc["entries"]


_ALLOWED_CACHE = {}


def load_allowed(path=ALLOWED_PATH):
    """The entries of the allowed-differences file. This is the ONLY source of relaxation the harness reads."""
    key = os.path.realpath(path)
    st = os.stat(path)
    stamp = (st.st_mtime_ns, st.st_size)
    hit = _ALLOWED_CACHE.get(key)
    if hit and hit[0] == stamp:
        return hit[1]
    with open(path, encoding="utf-8") as fh:
        entries = parse_allowed(fh.read(), path)
    _ALLOWED_CACHE[key] = (stamp, entries)
    return entries


# ---------------------------------------------------------------------------
# QUARANTINE.md (SPEC standing rule 6)
# ---------------------------------------------------------------------------
QUARANTINE_PATH = os.path.join(CONFORMANCE, "QUARANTINE.md")
QUARANTINE_KEYS = frozenset({"id", "fields", "codes", "evidence", "reason", "row"})
#: The only run-failure codes a quarantine entry may cover (`codes`): a control that did not observe what it is the control FOR.
#: A leak, a containment break or a planted colour that WAS shown is never on it; a code joins only on a measured flake.
QUARANTINABLE_CODES = ("film-colour-missing",)
#: The smallest byte count a PNG file can have: the 8-byte signature (PNG Specification, W3C Recommendation, 5.2) + the IHDR chunk
#: (4 length + 4 type + 13 data + 4 CRC = 25 bytes, 11.2.2) + one IDAT chunk (4 + 4 + at least 0 data + 4 = 12 bytes, 11.2.4, with
#: 5.3's chunk layout) + the IEND chunk (4 + 4 + 0 + 4 = 12 bytes, 11.2.5) = 57. Chrome's own are thousands, so this is a floor the
#: format guarantees, not a recording: it refuses a picture of 0 bytes (or a bare header) and nothing a real shoot writes.
PNG_MIN_BYTES = 8 + 25 + 12 + 12
#: The last component of a quarantine field that names a whole container, not a flaking field (`check_quarantine_entry`).
QUARANTINE_WHOLE = frozenset({"stdout", "stderr", "exit", "messages", "unsolicited", "files", "processes", "observed", "payload", "result",
                              "json", "text", "params"})
#: A reason or evidence shorter than this is a placeholder, not a finding.
MIN_QUARANTINE_TEXT = 20
_QFENCE = re.compile(r"^```json quarantine\n(.*?)\n```", re.S | re.M)


#: Where a verdict, a state, an arm or an exit code lives in an answer, and the whole elements that hold them (P8-10 review round 2,
#: LOW-2): a quarantine field is EVALUATED against these, so `messages[*].*.*` and `stdout.*.*` are refused as the blankets they are.
_QUARANTINE_ROOTS = ("messages[%d].payload", "messages[%d].result", "messages[%d].payload.x", "messages[%d].result.x",
                     "messages[%d]", "stdout", "stdout.x", "unsolicited[%d]", "files.x")
_QUARANTINE_WHOLE_PATHS = ("messages[%d]", "messages[%d].payload", "messages[%d].result", "stdout", "stderr", "exit", "messages",
                           "files", "unsolicited", "processes", "unsolicited[%d]")


def _quarantine_covers_exact(pattern):
    """The path a quarantine field pattern covers that it must not, or None. A pattern covers a WHOLE element or the container
    (`messages[3].payload`, `stdout`, `exit`) never; it covers an Exact leaf (`state`, `verdict`, `arm`, an exit code, `code`) only as
    a concrete path with no wildcard in it, which names one field of one answer (the committed entries do: `messages[8].payload.state`)."""
    rx = pattern_regex(pattern)
    wild = "*" in pattern
    idx = sorted({0, 1, 7} | {int(n) for n in re.findall(r"\[(\d+)\]", pattern)})
    for n in idx:
        for whole in _QUARANTINE_WHOLE_PATHS:
            path = whole % n if "%d" in whole else whole
            if path == "exit" and pattern == "exit":
                continue   # the exit code named by itself, concretely (P8-14; `check_quarantine_entry` says why)
            if rx.match(path):
                return path
        if not wild:
            continue
        for root in _QUARANTINE_ROOTS:
            base = root % n if "%d" in root else root
            for name in sorted(EXACT_NAMES):
                if rx.match("%s.%s" % (base, name)):
                    return "%s.%s" % (base, name)
    return None


def check_quarantine_entry(e, source=None):
    """One entry's shape: exactly the five keys, each a non-blank string, the reason and the evidence long enough to say something,
    the row a row id. Raises `CaseRefused("bad-quarantine-entry")`."""
    if not isinstance(e, dict):
        raise CaseRefused("bad-quarantine-entry", "an entry is not an object", source)
    ident = e.get("id")
    if not isinstance(ident, str) or not ID_RE.match(ident):
        raise CaseRefused("bad-quarantine-entry", "entry id %r is missing or is not a case id" % (ident,), source)
    extra = sorted(set(e) - QUARANTINE_KEYS)
    if extra:
        raise CaseRefused("bad-quarantine-entry", "entry %r has unknown key(s) %s: a quarantine entry is %s and nothing else"
                          % (ident, ", ".join(extra), ", ".join(sorted(QUARANTINE_KEYS))), source)
    for key in ("evidence", "reason", "row"):
        if not isinstance(e.get(key), str) or not e[key].strip():
            raise CaseRefused("bad-quarantine-entry", "entry %r has no %s: a case is quarantined for stated fields, on measured "
                              "evidence and for a written reason, never bare" % (ident, key), source)
    fields = e.get("fields")
    if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f.strip() for f in fields):
        raise CaseRefused("bad-quarantine-entry", "entry %r has no `fields`: a non-empty list of the field paths that flake (a "
                          "difference anywhere else is not the flake and fails the run)" % ident, source)
    for f in fields:
        if re.fullmatch(r"[*\[\].]*", f.strip()):
            raise CaseRefused("bad-quarantine-entry", "entry %r: field %r is a blanket, not a field" % (ident, f), source)
        # P8-10 review round 1, LOW-7: a pattern that covers a WHOLE answer (`messages**`, `stdout.**`, `stdout`, `messages[*]`, a bare
        # `payload`) forgives every difference in its case, verdicts included, which is a blanket in everything but spelling.
        # A quarantine names the FIELDS that flake, as the allowed-differences loader's own bare-wildcard refusal does.
        # The wildcards at the END are stripped first: `film.film_gaps**` is every part of ONE named field (it loads), `messages**`
        # and `stdout.**` are every part of the answer (they do not).
        base = f.strip().rstrip("*").rstrip(".")
        last = base.split(".")[-1]
        # P8-14: the bare top-level `exit` is a CLI answer's exit code, one scalar, not a container. Spelled exactly, with no
        # wildcard, it names that one Exact leaf the way `messages[8].payload.state` names a state, so a case whose verdict and
        # exit code flip together (`st-twin-no-baseline`: pass and 0 against unverified:no-baseline and 1) can be quarantined by
        # name as standing rule 6 requires. Any other spelling that reaches it (`exit*`, `e*t`, `*`) is still refused.
        if f.strip() == "exit":
            continue
        if not base or last.endswith("]") or last in QUARANTINE_WHOLE:
            raise CaseRefused("bad-quarantine-entry", "entry %r: field %r covers a whole answer (a whole element, or the container %s), "
                              "not the field that flakes" % (ident, f, ", ".join(sorted(QUARANTINE_WHOLE))), source)
    for f in fields:
        hit = _quarantine_covers_exact(f.strip())
        if hit:
            raise CaseRefused("bad-quarantine-entry", "entry %r: field %r covers %s, an answer's verdict, state, arm, exit code or a whole "
                              "element, whatever its spelling (a wildcard is evaluated, not read): a quarantine names ONE field that "
                              "flakes, by a path without a wildcard where that field is a state" % (ident, f, hit), source)
    codes = e.get("codes", [])
    if not isinstance(codes, list) or not all(isinstance(c, str) for c in codes) or len(set(codes)) != len(codes):
        raise CaseRefused("bad-quarantine-entry", "entry %r: `codes` is a list of failure codes" % ident, source)
    for c in codes:
        if c not in QUARANTINABLE_CODES:
            raise CaseRefused("bad-quarantine-entry", "entry %r: failure code %r cannot be quarantined (only %s): a leak, a "
                              "containment break or a shown colour is never a flake" % (ident, c, ", ".join(QUARANTINABLE_CODES)),
                              source)
    for key in ("evidence", "reason"):
        if len(e[key].strip()) < MIN_QUARANTINE_TEXT:
            raise CaseRefused("bad-quarantine-entry", "entry %r: the %s is a placeholder (under %d characters)"
                              % (ident, key, MIN_QUARANTINE_TEXT), source)
    if not ROW_RE.match(e["row"]):
        raise CaseRefused("bad-quarantine-entry", "entry %r: row %r is not a row id" % (ident, e["row"]), source)


def check_quarantine(entries, case_ids, source=None):
    """Every entry well formed, each id named once, each naming a case that EXISTS. Returns `{id: entry}`."""
    out = {}
    for e in entries:
        check_quarantine_entry(e, source)
        if e["id"] in out:
            raise CaseRefused("bad-quarantine-entry", "case %r is quarantined twice" % e["id"], source)
        if e["id"] not in case_ids:
            raise CaseRefused("quarantine-unknown-case", "entry names %r, which is not a case: a quarantine cannot name a case "
                              "that is not there" % e["id"], source)
        out[e["id"]] = e
    return out


def parse_quarantine(text, case_ids, source=QUARANTINE_PATH):
    """The machine-readable half of QUARANTINE.md: ONE fenced block tagged `json quarantine`,
    `{"format": 1, "entries": [...]}`. Returns `{case id: entry}` or refuses."""
    blocks = _QFENCE.findall(text)
    if len(blocks) != 1:
        raise CaseRefused("bad-quarantine-entry", "expected exactly one ```json quarantine block, found %d" % len(blocks), source)
    try:
        doc = json.loads(blocks[0])
    except ValueError as exc:
        raise CaseRefused("bad-quarantine-entry", "the block is not JSON: %s" % exc, source)
    if not isinstance(doc, dict) or doc.get("format") != 1 or not isinstance(doc.get("entries"), list):
        raise CaseRefused("bad-quarantine-entry", "the block must be {\"format\": 1, \"entries\": [...]}", source)
    return check_quarantine(doc["entries"], case_ids, source)


def load_quarantine(cases, path=QUARANTINE_PATH):
    """The quarantine of a replay: `{case id: entry}`, checked against the cases that are loaded."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise CaseRefused("bad-quarantine-entry", "cannot read the quarantine list: %s" % exc, path)
    return parse_quarantine(text, {c["id"] for c in cases}, path)


def covering_entries(entries, rule, pattern, case_id=None):
    """Rule entries that grant `rule` on the path pattern `pattern`: the entry's field pattern must match the
    case's pattern string (a case's own `[*]` and `*` count as literal tokens there). An entry that carries `cases`
    (D-17a, P8-46) grants it to those case ids alone: no `case_id`, or another one, is not covered (it fails closed)."""
    return [e for e in entries if e.get("kind", "rule") == "rule" and e["rule"] == rule
            and ("cases" not in e or case_id in e["cases"])
            and any(path_matches(f, pattern) for f in e["fields"])]


# ---------------------------------------------------------------------------
# The loader
# ---------------------------------------------------------------------------
def _owner_of(doc, source):
    if "owners" in doc:
        raise CaseRefused("two-owners", "a case has exactly one owning row; `owners` is not a field", source)
    owner = doc.get("owner")
    if owner is None or owner == "" or owner == []:
        raise CaseRefused("no-owner", "a case needs exactly one owning-row tag (C-16)", source)
    if isinstance(owner, (list, tuple)):
        raise CaseRefused("two-owners" if len(owner) > 1 else "bad-owner",
                          "a case has exactly one owning row, got %r" % (owner,), source)
    if not isinstance(owner, str):
        raise CaseRefused("bad-owner", "owner must be a string like P8-22", source)
    if re.search(r"[\s,;/|]", owner):
        raise CaseRefused("two-owners", "owner %r names more than one row" % owner, source)
    m = OWNER_RE.match(owner)
    if not m:
        raise CaseRefused("bad-owner", "owner %r is not a row id of the form P8-NN or P8-NNx" % owner, source)
    return owner, int(m.group(1))


def _finite(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def validate_rule(pattern, rule, entries, source=None, case_id=None):
    """One `expect` rule. Returns the rule dict unchanged or raises. The order matters: an Exact field is refused
    BEFORE the entry lookup, so no entry, however it is written, can reach one (C-18)."""
    if not isinstance(pattern, str) or not pattern:
        raise CaseRefused("bad-rule", "an expect key is a field path", source)
    if not isinstance(rule, dict) or rule.get("rule") not in RULES:
        raise CaseRefused("bad-rule", "%s: rule must be an object with rule one of %s" % (pattern, ", ".join(RULES)), source)
    kind = rule["rule"]
    if kind == "exact":
        return rule
    if kind == "parsed-json":
        raise CaseRefused("bad-rule", "%s: parsed-json is declared by `parse`, not by an expect rule" % pattern, source)
    if is_exact_path(pattern) or leaf_name(pattern) in ("*", "**", ""):
        raise CaseRefused("exact-field-weakened",
                          "%s: a rule of %r on %r, which is an Exact field (or a wildcard that could cover one); "
                          "no case can weaken it (C-18)" % (pattern, kind, leaf_name(pattern)), source)
    if kind == "one-of" and "values" in rule:
        raise CaseRefused("bad-rule", "%s: the values of a one-of rule are its ALLOWED-DIFFERENCES entry's, never a case's" % pattern,
                          source)
    if kind == "bind" and not (isinstance(rule.get("name"), str) and rule["name"]):
        raise CaseRefused("bad-rule", "%s: a bind rule needs a name" % pattern, source)
    if kind == "range":
        lo, hi = rule.get("min"), rule.get("max")
        if lo is None and hi is None:
            raise CaseRefused("bad-rule", "%s: a range rule needs a declared min or max, never a recording" % pattern, source)
        for b in (lo, hi):
            if b is not None and not _finite(b):
                raise CaseRefused("bad-rule", "%s: a range bound must be a finite number" % pattern, source)
        if lo is not None and hi is not None and lo > hi:
            raise CaseRefused("bad-rule", "%s: min is above max" % pattern, source)
        if leaf_name(pattern) == "png_bytes" and (lo is None or lo < PNG_MIN_BYTES):
            # P8-10 review round 1, LOW-9: a range that starts at 0 let a binary that wrote an EMPTY picture read equal. A picture a
            # shoot wrote is a PNG, and a PNG is at least `PNG_MIN_BYTES`; an answer that may carry 0 (a refusal before any browser) has
            # no range at all and is compared Exact.
            raise CaseRefused("bad-rule", "%s: a range on a PNG's byte count starts at %d at least (the smallest PNG there is), never "
                                          "at %r; a field that may be 0 is Exact" % (pattern, PNG_MIN_BYTES, lo), source)
    if kind == "property":
        if rule.get("property") not in PROPERTIES:
            raise CaseRefused("bad-rule", "%s: property must be one of %s" % (pattern, ", ".join(PROPERTIES)), source)
        # The ONLY property is a colour near a NAMED expected colour. There is no regex form: a character class such as
        # `[0-9a-f]` constrains nothing, and a pattern that anchors one specific value is just `expected` again.
        expected = rule.get("expected")
        if not (isinstance(expected, str) and re.match(r"^#[0-9a-f]{6}$", expected)):
            raise CaseRefused("bad-rule", "%s: colour-near needs `expected`, the planted colour as #rrggbb (lower case)"
                              % pattern, source)
        tol = rule.get("tolerance")
        if not (_finite(tol) and 0 <= tol <= MAX_COLOUR_TOLERANCE):
            raise CaseRefused("bad-rule", "%s: colour-near needs a tolerance from 0 to %d per channel (at 255 any two "
                                          "colours are equal)" % (pattern, MAX_COLOUR_TOLERANCE), source)
    if not covering_entries(entries, kind, pattern, case_id):
        raise CaseRefused("unlisted-widening",
                          "%s: rule %r has no entry in conformance/ALLOWED-DIFFERENCES.md that covers it (standing "
                          "rule 2): add the entry, with its decision and row, before a case uses it" % (pattern, kind), source)
    return rule


def _placeholders(value):
    return set(PLACEHOLDER_RE.findall(value)) if isinstance(value, str) else set()


def _all_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from _all_strings(v)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _all_strings(k)
            yield from _all_strings(v)


def file_name(item):
    """The key a `files.must` item has in the observed record: its `name`, else its basename with every
    character that is not a letter, digit, `_` or `-` turned into `_` (so a path pattern's dots stay separators)."""
    if isinstance(item.get("name"), str):
        return item["name"]
    return re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(item["path"]))


def scan_name(item):
    """The key a `files.scan` item has in the observed record (and in a forbid hit's place): its basename, sanitised."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(item["path"].rstrip("/")) or "root")



def _check_stand_in(case, source):
    """P8-11: a case that drives the scripted stand-in browser (`conformance/standin/chrome_standin.py`) says so in `stand_in`:
    `{fault, transcript, params}`. The harness, not the case, sets `IRIS_CHROME` for it, so the stand-in is an explicit choice
    made before the call (SPEC C-28, I-2) and never something reached for after a failure. A stand-in case is NEVER a real-browser
    row: it may not say `needs: [browser]` (the replay would count it as one), may not name `IRIS_CHROME` or `IRIS_STANDIN_*` in
    its env, and an unknown fault, a missing transcript or a fault the transcript cannot honour is refused here, at load."""
    from conformance.standin import chrome_standin as standin
    if "browser" in case["needs"]:
        raise CaseRefused("stand-in-counted-as-browser", "a case that drives the stand-in is not a real-browser row: it must not say "
                          "needs [browser] (the summary lists it apart, and a golden carries the stand-in, not a chrome build)", source)
    for k in case["env"]:
        if k == "IRIS_CHROME" or k.startswith("IRIS_STANDIN"):
            raise CaseRefused("stand-in-env", "a stand-in case may not set %s: the harness chooses the browser, once, from `stand_in`" % k, source)
    try:
        case["stand_in"] = standin.check_spec(case["stand_in"])
    except standin.StandinRefused as exc:
        raise CaseRefused(exc.code, exc.detail, source)


def _check_film(item, needs, source):
    """A `film` item is judged by the pixels of its decoded frames (P8-09): the colours it names, each `absent` (a
    planted colour that must NOT be in any frame: a credential shown) or `present` (a control that proves the
    decoder can see it). It needs ffmpeg and a browser, and says so."""
    if item.get("kind", "bytes") != "film":
        if "colours" in item or "min_frames" in item or "windows" in item:
            raise CaseRefused("bad-case", "colours, windows and min_frames belong to a film item", source)
        return
    if "ffmpeg" not in needs or "browser" not in needs:
        raise CaseRefused("bad-case", "a film item decodes frames with ffmpeg: the case must say needs [browser, ffmpeg]", source)
    colours = item.get("colours")
    if not (isinstance(colours, list) and colours):
        raise CaseRefused("bad-case", "a film item names the colours it counts", source)
    windows = item.get("windows", [])
    if not (isinstance(windows, list) and all(isinstance(w, dict) for w in windows)):
        raise CaseRefused("bad-case", "a film item's windows are a list of {name, from, where, sidecar, inset_s, min_frames, outside_min}", source)
    names = set()
    for w in windows:
        where = w.get("where")
        if not (set(w) == WINDOW_KEYS and isinstance(w["name"], str) and re.match(r"^[a-z0-9_]+$", w["name"]) and w["name"] not in names
                and w["from"] in ("film_gaps", "steps") and isinstance(w["sidecar"], str) and w["sidecar"]
                and isinstance(where, dict) and where and all(isinstance(k, str) and (v is None or isinstance(v, (str, int, bool))) for k, v in where.items())
                and _finite(w["inset_s"]) and MIN_WINDOW_INSET_S <= w["inset_s"] <= MAX_WINDOW_INSET_S
                and _finite(w["min_frames"]) and w["min_frames"] >= 1 and _finite(w["outside_min"]) and w["outside_min"] >= 1):
            raise CaseRefused("bad-case", "a film window is {name, from film_gaps|steps, where (the keys a row must carry), sidecar (a json file the take wrote), "
                                          "inset_s (%s to %s: at least two decoded frames, the tolerance the film's own measured picture interval must fit), "
                                          "min_frames, outside_min}" % (MIN_WINDOW_INSET_S, MAX_WINDOW_INSET_S), source)
        names.add(w["name"])
    seen = set()
    used = set()
    for c in colours:
        within = c.get("within") if isinstance(c, dict) else None
        if not (isinstance(c, dict) and set(c) <= FILM_KEYS and isinstance(c.get("name"), str)
                and re.match(r"^[a-z0-9_]+$", c["name"]) and c["name"] not in seen
                and isinstance(c.get("colour"), str) and re.match(r"^#[0-9a-f]{6}$", c["colour"])
                and c.get("expect") in (("absent", "every") if within is not None else ("absent", "present"))
                and (within is None or within in names)
                and _finite(c.get("tolerance")) and 0 <= c["tolerance"] <= MAX_COLOUR_TOLERANCE
                and _finite(c.get("min_pixels", 3)) and c.get("min_pixels", 3) >= 1
                and _finite(c.get("min_frames", 1)) and c.get("min_frames", 1) >= 1):
            raise CaseRefused("bad-case", "a film colour is {name, colour #rrggbb, tolerance, expect absent|present, "
                                          "min_pixels?, min_frames?, within?}; a colour `within` a named window is `absent` from, or `every` frame of, that window", source)
        seen.add(c["name"])
        used.add(within)
    if names - used:
        raise CaseRefused("bad-case", "a film window no colour reads checks nothing: %s" % ", ".join(sorted(names - used)), source)
    if not (_finite(item.get("min_frames")) and item["min_frames"] >= 20):
        raise CaseRefused("bad-case", "a film item needs min_frames of at least 20: a film too short to say anything "
                                      "proves nothing", source)


def validate_case(doc, entries=None, source=None, directory=None):
    """Validate one case document and return it (normalised: defaults filled in). Raises `CaseRefused`."""
    if entries is None:
        entries = load_allowed()
    if not isinstance(doc, dict):
        raise CaseRefused("bad-case", "a case is a JSON object", source)
    unknown = set(doc) - CASE_KEYS
    if unknown:
        raise CaseRefused("bad-case", "unknown keys %s" % ", ".join(sorted(unknown)), source)
    owner, owner_n = _owner_of(doc, source)
    ident = doc.get("id")
    if not isinstance(ident, str) or not ID_RE.match(ident):
        raise CaseRefused("bad-case", "id %r must match %s" % (ident, ID_RE.pattern), source)
    face = doc.get("face")
    if face not in FACES:
        raise CaseRefused("bad-case", "face must be cli or mcp, got %r" % (face,), source)
    if face == "mcp" and owner_n < FIRST_MCP_ROW:
        raise CaseRefused("mcp-before-p8-40",
                          "an MCP-face case replayed before P8-40 compares Python with Python (standing rule 8): "
                          "owner %s is before P8-%d" % (owner, FIRST_MCP_ROW), source)
    if directory is not None and os.path.basename(directory) != owner:
        raise CaseRefused("bad-case", "the case sits in %s/ but its owner is %s: a case that moves forward is moved "
                                      "by name (C-16)" % (os.path.basename(directory), owner), source)
    out = dict(doc)
    out.pop("owners", None)
    out["owner"] = owner
    out.setdefault("lane", "parallel")
    out.setdefault("needs", [])
    out.setdefault("expect", {})
    out.setdefault("forbid", [])
    out.setdefault("files", {})
    out.setdefault("state", {})
    out.setdefault("env", {})
    out.setdefault("parse", {"stdout": "text"})
    out.setdefault("stand_in", None)
    out.setdefault("timeout_s", 60)
    out.setdefault("fixture", None)
    out.setdefault("stdin", None)
    out.setdefault("tag", None)
    out.setdefault("silent", False)
    if not isinstance(out["silent"], bool):
        raise CaseRefused("bad-case", "silent is a boolean", source)
    if out["lane"] not in LANES:
        raise CaseRefused("bad-case", "lane must be parallel or serial", source)
    if not (isinstance(out["needs"], list) and all(n in NEEDS for n in out["needs"])):
        raise CaseRefused("bad-case", "needs is a list drawn from %s" % (NEEDS,), source)
    if not (_finite(out["timeout_s"]) and 0 < out["timeout_s"] <= 600):
        raise CaseRefused("bad-case", "timeout_s must be a finite number in (0, 600]", source)
    if out["stand_in"] is not None:
        _check_stand_in(out, source)
    if out["tag"] is not None and not isinstance(out["tag"], str):
        raise CaseRefused("bad-case", "tag is the row's `Cases:` tag, a string", source)
    held = out.get("held_on")
    if held is not None and not (isinstance(held, str) and re.match(r"^Q-\d+$", held)
                                 and isinstance(out.get("note"), str) and out["note"].strip()):
        raise CaseRefused("bad-case", "held_on is an open question id (Q-7) and needs a `note` saying what is held", source)
    if out.get("stranger") not in (None, True, 2) or out.get("stranger") is False:
        raise CaseRefused("bad-case", "stranger is true or 2 (or absent): the case starts that many live stranger processes", source)
    if "stranger_user_data_dir" in out and not (out["stranger_user_data_dir"] is False and out.get("stranger")):
        raise CaseRefused("bad-case", "stranger_user_data_dir is false (or absent, the default: the stranger's command line carries "
                                      "the profile directories the case names) and only a case with a `stranger` may set it", source)
    if "config_trailing_slash" in out and out["config_trailing_slash"] is not True:
        raise CaseRefused("bad-case", "config_trailing_slash is true (or absent, the default): the run's XDG_CONFIG_HOME is the config directory "
                                      "WITH a trailing slash, the one spelling of it a case cannot otherwise give", source)
    if "side" in out:
        if out["side"] not in SIDE_ENTRIES:
            raise CaseRefused("bad-case", "side is one of %s (or absent): the side entry point of C-26 the case runs" % (sorted(SIDE_ENTRIES),), source)
        if out["face"] != "cli" or out["argv"][:2] != list(SIDE_ENTRIES[out["side"]][0]):
            raise CaseRefused("bad-case", "a `side: %s` case is a CLI case whose argv starts with %s" % (out["side"], " ".join(SIDE_ENTRIES[out["side"]][0])), source)
        if out.get("install") or out.get("stand_in") or out["needs"]:
            raise CaseRefused("bad-case", "a side-entry case runs no browser and no seam: it is a validator over files", source)
    _check_install(out, source)
    state = out["state"]
    if not isinstance(state, dict) or set(state) - STATE_KEYS:
        raise CaseRefused("bad-case", "state is {%s}" % ", ".join(sorted(STATE_KEYS)), source)
    for fpath, item in (state.get("files") or {}).items():
        ok = isinstance(item, str) or (isinstance(item, dict) and len(item) == 1 and (
            isinstance(item.get("json"), (dict, list, str, int, float, bool, type(None))) and "json" in item
            or isinstance(item.get("base64"), str)))
        if isinstance(item, dict) and set(item) == {"base64", "pad"}:
            ok = isinstance(item["base64"], str) and isinstance(item["pad"], int) and not isinstance(item["pad"], bool) and 0 < item["pad"] <= MAX_SPARSE
        if ok and isinstance(item, dict) and "base64" in item:
            import base64 as _b64
            try:
                _b64.b64decode(item["base64"], validate=True)
            except ValueError:
                ok = False
        if not isinstance(fpath, str) or not ok:
            raise CaseRefused("bad-case", "state.files is {path: text | {json: value} | {base64: bytes as base64 text}}", source)
    if not isinstance(state.get("links", {}), dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                             for k, v in state.get("links", {}).items()):
        raise CaseRefused("bad-case", "state.links is {path: target text}", source)
    if not isinstance(state.get("hardlinks", {}), dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                                  for k, v in state.get("hardlinks", {}).items()):
        raise CaseRefused("bad-case", "state.hardlinks is {link path: existing file}", source)
    if not isinstance(state.get("sparse", {}), dict) or not all(
            isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and 0 < v <= MAX_SPARSE
            for k, v in state.get("sparse", {}).items()):
        raise CaseRefused("bad-case", "state.sparse is {path: size in bytes, 1 to %d}: a file of that size holding no data" % MAX_SPARSE,
                          source)
    if not isinstance(state.get("dirs", []), list) or not all(isinstance(p, str) for p in state.get("dirs", [])):
        raise CaseRefused("bad-case", "state.dirs is a list of (empty) directories to make", source)
    if not isinstance(state.get("fifos", []), list) or not all(isinstance(p, str) for p in state.get("fifos", [])):
        raise CaseRefused("bad-case", "state.fifos is a list of paths", source)
    if not isinstance(state.get("modes", {}), dict) or not all(
            isinstance(k, str) and isinstance(v, str) and re.match(r"^[0-7]{3,4}$", v) for k, v in state.get("modes", {}).items()):
        raise CaseRefused("bad-case", "state.modes is {path: octal mode text}", source)
    if not isinstance(state.get("mtimes", {}), dict) or not all(
            isinstance(k, str) and _finite(v) and 0 <= v <= MAX_EPOCH for k, v in state.get("mtimes", {}).items()):
        raise CaseRefused("bad-case", "state.mtimes is {path: seconds since the epoch, 0 to %d}: the modification time a seeded file has"
                          % MAX_EPOCH, source)
    if face == "cli":
        if "script" in out or not (isinstance(out.get("argv"), list) and all(isinstance(a, str) for a in out["argv"])):
            raise CaseRefused("bad-case", "a cli case has argv (a list of strings) and no script", source)
    else:
        script = out.get("script")
        if "argv" in out or not (isinstance(script, list) and script and all(isinstance(s, dict) for s in script)):
            raise CaseRefused("bad-case", "an mcp case has a script (a list of steps) and no argv", source)
        for step in script:
            if "fs" in step:
                fs = step["fs"]
                if set(step) != {"fs"} or not isinstance(fs, dict) or set(fs) - {"write", "remove", "modes", "rename", "utime"} \
                        or not isinstance(fs.get("write", {}), dict) or not isinstance(fs.get("remove", []), list) \
                        or not isinstance(fs.get("modes", {}), dict) \
                        or not all(isinstance(m, str) and re.fullmatch(r"[0-7]{3,4}", m) for m in fs.get("modes", {}).values()) \
                        or not isinstance(fs.get("rename", {}), dict) \
                        or not all(isinstance(k, str) and isinstance(v, str) for k, v in fs.get("rename", {}).items()) \
                        or not isinstance(fs.get("utime", {}), dict) \
                        or not all(isinstance(k, str) and _finite(v) and 0 <= v <= MAX_EPOCH for k, v in fs.get("utime", {}).items()):
                    raise CaseRefused("bad-case", "an fs step is {fs: {write: {path: text}, remove: [path], modes: {path: octal}, "
                                                  "rename: {from: to}, utime: {path: epoch seconds}}}", source)
                continue
            if "signal" in step:
                if set(step) != {"signal"} or step["signal"] not in ("TERM", "KILL", "HUP") or step is not script[-1]:
                    raise CaseRefused("bad-case", "a signal step is {signal: TERM|KILL|HUP} and the LAST step of a script", source)
                continue
            if step.get("signal_after") is not None:
                sa = step["signal_after"]
                if not (isinstance(sa, dict) and set(sa) == {"signal", "seconds"} and sa["signal"] == "TERM" and not isinstance(sa["seconds"], bool)
                        and isinstance(sa["seconds"], (int, float)) and 0 < sa["seconds"] <= MAX_PAUSE and step is script[-1]
                        and step.get("method") == "tools/call"):
                    raise CaseRefused("bad-case", "signal_after is {signal: TERM, seconds: above 0 and at most %g} on the LAST step, a tools/call" % MAX_PAUSE, source)
                step = {k: v for k, v in step.items() if k != "signal_after"}
            if "pause" in step:
                p = step["pause"]
                if set(step) != {"pause"} or isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 < p <= MAX_PAUSE:
                    raise CaseRefused("bad-case", "a pause step is {pause: seconds, above 0 and at most %g}" % MAX_PAUSE, source)
                continue
            if "raw" in step:
                if not isinstance(step["raw"], str) or set(step) -{"raw", "bind", "timeout_s", "time", "reply", "stamped"} \
                        or step.get("reply", "id") not in ("id", "any", "none") \
                        or ("stamped" in step and (step["stamped"] is not True or step.get("reply") != "none")):
                    raise CaseRefused("bad-case", "a raw mcp step is {raw: <one line sent verbatim>, bind?, time?, reply?: id|any|none, stamped?: true (only with reply none: "
                                      "the line is a tools/call the server will answer, so it will stamp)}", source)
                continue
            if not (("method" in step) != ("notify" in step)) or set(step) - {"method", "notify", "params", "bind", "timeout_s", "time"}:
                raise CaseRefused("bad-case", "an mcp step is {method|notify, params?, bind?}", source)
    if not isinstance(out["parse"], dict) or out["parse"].get("stdout", "text") not in ("text", "json") \
            or set(out["parse"]) - {"stdout"}:
        raise CaseRefused("bad-case", "parse is {\"stdout\": \"text\"|\"json\"}", source)
    if out["parse"].get("stdout") == "json" and not [e for e in entries if e.get("rule") == "parsed-json"]:
        raise CaseRefused("unlisted-widening", "parsing stdout as JSON (byte formatting not compared) needs the "
                          "parsed-json entry (D-4) in the allowed-differences file", source)
    for k in out["env"]:
        if k in RESERVED_ENV or not (k.startswith("IRIS_") or k in TRUST_ENV):
            raise CaseRefused("bad-case", "env %s: a case may set IRIS_* variables the recipe does not own (and %s)" % (k, ", ".join(sorted(TRUST_ENV))), source)
    if not isinstance(out["expect"], dict):
        raise CaseRefused("bad-case", "expect is an object of path to rule", source)
    for pattern, rule in out["expect"].items():
        validate_rule(pattern, rule, entries, source, out.get("id"))
    files = out["files"]
    if not isinstance(files, dict) or set(files) - {"must", "forbid", "tree", "scan", "tree_ignore", "snapshot"}:
        raise CaseRefused("bad-case", "files is {must: [...], forbid: [...], tree: [...], scan: [...], tree_ignore: [...], snapshot: [...]}",
                          source)
    if not (isinstance(files.get("tree_ignore", []), list) and all(isinstance(x, str) and x and not x.startswith("/")
                                                                   for x in files.get("tree_ignore", []))):
        raise CaseRefused("bad-case", "files.tree_ignore is a list of paths relative to a tree base (a box-specific cache directory)", source)
    scan_names = set()
    for item in files.get("scan", []):
        if not (isinstance(item, dict) and isinstance(item.get("path"), str) and set(item) <= {"path", "exclude", "min_files"}
                and isinstance(item.get("exclude", []), list) and all(isinstance(x, str) for x in item.get("exclude", []))
                and _finite(item.get("min_files", 1)) and item.get("min_files", 1) >= 1):
            raise CaseRefused("bad-case", "files.scan items are {path, exclude?, min_files?}: every file under path is "
                                          "read as bytes and held to `forbid`", source)
        nm = scan_name(item)
        if nm in scan_names:
            raise CaseRefused("bad-case", "two files.scan items share a name", source)
        scan_names.add(nm)
    if files.get("scan") and not out["forbid"]:
        raise CaseRefused("bad-case", "files.scan without forbid scans for nothing", source)
    for item in files.get("must", []):
        if not (isinstance(item, dict) and isinstance(item.get("path"), str)
                and item.get("kind", "bytes") in ("bytes", "text", "json", "png", "film")
                and set(item) <= {"path", "name", "kind", "min_size", "colours", "min_frames", "keep", "windows"}
                and re.match(r"^[A-Za-z0-9_-]+$", file_name(item))
                and _finite(item.get("min_size", 0))):
            raise CaseRefused("bad-case", "files.must items are {path, name?, kind?, min_size?} (a name is "
                                          "letters, digits, _ and -)", source)
        if "keep" in item and not (item.get("kind") == "json" and isinstance(item["keep"], list) and item["keep"]
                                   and all(isinstance(k, str) and re.match(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$", k) for k in item["keep"])
                                   and not any(i != j and (a == b or a.startswith(b + ".")) for i, a in enumerate(item["keep"]) for j, b in enumerate(item["keep"]))):
            raise CaseRefused("bad-case", "files.must `keep` is a non-empty list of dotted key paths, none inside another, and only a json item has one: the case compares those "
                                          "subtrees of the file and nothing else (every path is still scanned by `forbid`)", source)
    for item in files.get("must", []):
        _check_film(item, out["needs"], source)
    names = [file_name(i) for i in files.get("must", [])]
    if len(names) != len(set(names)):
        raise CaseRefused("bad-case", "two files.must items share a name", source)
    if not all(isinstance(files.get(k, []), list) for k in ("forbid", "tree", "snapshot")):
        raise CaseRefused("bad-case", "files.forbid, files.tree and files.snapshot are lists of paths", source)
    for p in files.get("forbid", []) + files.get("tree", []) + files.get("snapshot", []):
        if not isinstance(p, str):
            raise CaseRefused("bad-case", "files.forbid, files.tree and files.snapshot are lists of paths", source)
    if not (isinstance(out["forbid"], list) and all(isinstance(f, (str, dict)) for f in out["forbid"])):
        raise CaseRefused("bad-case", "forbid is a list of strings or {regex: ...}", source)
    for f in out["forbid"]:
        if isinstance(f, dict):
            try:
                re.compile(f["regex"])
            except (KeyError, TypeError, re.error):
                raise CaseRefused("bad-case", "a forbid object is {regex: <valid pattern>}", source)
    if out["fixture"] is not None:
        fx = out["fixture"]
        if isinstance(fx, dict) and "server" in fx:
            if not (set(fx) == {"server"} and isinstance(fx["server"], str) and fx["server"] in NAMED_FIXTURES):
                raise CaseRefused("bad-case", "fixture {server: NAME} stands alone and NAME is one of %s" % ", ".join(sorted(NAMED_FIXTURES)), source)
            fx = {"files": {"-": ""}}      # a named server is validated; the pages it serves are its own
        if isinstance(fx, dict) and "port" in fx and not (isinstance(fx["port"], int) and not isinstance(fx["port"], bool) and 1024 <= fx["port"] <= 65535):
            raise CaseRefused("bad-case", "fixture.port is an integer from 1024 to 65535", source)
        if isinstance(fx, dict) and "tls" in fx and fx["tls"] not in TLS_FLAVOURS:
            raise CaseRefused("bad-case", "fixture.tls is one of %s" % ", ".join(TLS_FLAVOURS), source)
        files, routes = (fx.get("files", {}) if isinstance(fx, dict) else None), (fx.get("routes", {}) if isinstance(fx, dict) else None)
        if not (isinstance(fx, dict) and set(fx) <= {"files", "routes", "tls", "port"} and isinstance(files, dict) and isinstance(routes, dict)
                and (files or routes) and all(isinstance(k, str) and isinstance(v, str) for k, v in files.items())):
            raise CaseRefused("bad-case", "fixture is {files: {name: text}, routes: {path: response}} with at least one of them", source)
        for path, resp in routes.items():
            _check_route(path, resp, source)
    bound = set()
    if face == "mcp":
        for step in out["script"]:
            for name in (step.get("bind") or {}):
                bound.add(name)
    for s in _all_strings([out.get("argv"), out.get("script"), out["env"], out["state"], out["forbid"], out["files"]]):
        for name in _placeholders(s):
            if name not in STATIC_PLACEHOLDERS and name not in bound:
                raise CaseRefused("unknown-placeholder", "$%s is not a placeholder (%s)" % (
                    name, ", ".join(sorted(STATIC_PLACEHOLDERS))), source)
    return out


def load_case_file(path, entries=None):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise CaseRefused("bad-case", "cannot read the case: %s" % exc, path)
    return validate_case(doc, entries, source=path, directory=os.path.dirname(path))


def load_cases(root=None, entries=None):
    """Every case under `conformance/cases/<owner>/<id>.json`, validated, sorted by id. One bad case refuses
    the whole load: a suite never silently runs a subset (C-16)."""
    root = root or os.path.join(CONFORMANCE, "cases")
    if entries is None:
        entries = load_allowed()
    cases, seen = [], {}
    for d, _dirs, names in sorted(os.walk(root)):
        for n in sorted(names):
            if not n.endswith(".json"):
                continue
            case = load_case_file(os.path.join(d, n), entries)
            if os.path.splitext(n)[0] != case["id"]:
                raise CaseRefused("bad-case", "file %s holds id %s" % (n, case["id"]), os.path.join(d, n))
            if case["id"] in seen:
                raise CaseRefused("bad-case", "id %s is in %s and %s" % (case["id"], seen[case["id"]], d))
            seen[case["id"]] = d
            cases.append(case)
    return sorted(cases, key=lambda c: c["id"])
