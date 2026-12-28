#!/usr/bin/env python3
"""P8-11: a scripted stand-in for chrome-headless-shell that injects named faults.

It is reached ONLY by an explicit `IRIS_CHROME=<this file>` (SPEC C-28, I-2): never a fallback, never named by iris
after a failure, and not hash-checked. It answers two things, the way the real binary does:

  --version                    prints `VERSION_LINE` and exits 0, so `iris doctor` reads it (`chrome_version`).
  --remote-debugging-pipe ...  speaks CDP as NUL-terminated JSON on fd 3 (commands in) and fd 4 (replies and events out),
                               the framing `iris/browser.py` uses. It opens NO debugging port (SPEC C-8), spawns no
                               child in replay mode, and exits when fd 3 closes (Chrome's own lifetime rule, T-25).

Replay. `IRIS_STANDIN_SPEC` holds a JSON object `{transcript, fault, params, port, log}`. The transcript is a recording of
the real browser's exchange for one case (`conformance/standin/transcripts/<name>.jsonl`, made by record mode below). A
request is answered by what the real browser answered to the SAME question: matched on method AND parameters (a
`Runtime.evaluate` on the expression's hash), the answers of one question in recorded order, the last answer repeating when
a poll outlasts the recording. A question the recording never asked, or asked with other parameters, is answered with a CDP
error naming it and is UNSCRIPTED: each one is written to the log the moment it happens (appended, flushed, one
line each), so the count survives however the stand-in ends (iris closes the pipe and SIGTERMs it at once; SIGTERM is
handled by reading what is left on the pipe first). The transcript is checked BEFORE any fault: a fault is applied only to a request that is the recorded question it names, so a
faulted method asked with other parameters is unscripted too. The stand-in never invents a success and never answers a different
question with a plausible recorded answer. The recording replays the questions the FROZEN PYTHON asks; a port that asks
different ones is told so, by name, and the harness fails the case on any unscripted question.

A parameter that legitimately differs from run to run (the handler hand-off probe's random name, `iris/reach.py`) is declared
in the transcript header, `variable`: one row per field `{method, field, pattern, reason}`, the pattern a NAME from the closed
set `VARIABLE_PATTERNS` (each a fixed regex replaced by a fixed token before the text is hashed, on both sides). It is never
a wildcard: everything else in the field still has to match exactly, and a field not declared variable is exact.

The faults are a closed vocabulary, `FAULTS`, each documented where it is applied:

  no-frames            the screencast is acknowledged and delivers nothing: every `Page.screencastFrame` is dropped.
  held-dialog          after the reply to the trigger method a dialog opens on that page session and the page stops
                       answering until `Page.handleJavaScriptDialog` arrives (or never, with `answer: never`).
  swallowed-override   the browser acknowledges an `Emulation.*` override and ignores it. The page's answers carry the
                       un-overridden values because the TRANSCRIPT was recorded with the override swallowed (record mode,
                       `IRIS_STANDIN_RECORD_FAULT=swallowed-override`); a replay under it refuses a transcript that was not.
  target-crash         the browser dies (exit 139, the pipe closes) on READING the Nth request of a method, before it answers:
                       iris is then waiting for that reply, so it reads the closed pipe (a death between two calls would race
                       iris's next write against its next read, and the two words for it differ).
  event-flood          after the reply to the trigger method the page emits `count` events of one kind (default
                       `Network.dataReceived`) back to back: more than the 4000 iris keeps (`browser._MAX_BUFFERED_EVENTS`), so
                       what it counts as dropped is what it cannot say anything about.
  error-reply          a named method (from its Nth occurrence, and only where `params.where` matches the request's parameters
                       key for key) is answered with a CDP error, `Target closed` unless `params.message` says otherwise: the
                       browser is alive and refuses one command. The error reply is the browser's own answer, so the caller's
                       read of it is what is shown, never a timeout.
  never-answers        a named method (from its Nth occurrence) is read and never answered: the caller's own timeout runs.

Record mode. With `IRIS_STANDIN_RECORD=<file>` and `IRIS_STANDIN_REAL=<real chrome-headless-shell>` the same program
sits between iris and the real binary (still the pipe, never a port), relays both ways and writes every message with its
direction to <file> (raw lines). `build_transcript` turns that into a transcript. It is a tool, never a verdict path.

Pure stdlib, Python 3.10. Nothing here is imported by `iris/`.
"""
import hashlib
import json
import os
import re
import select
import signal
import subprocess
import sys
import time

VERSION_LINE = "iris stand-in browser 1.0 (a scripted CDP replay, not Chrome)"
LAUNCHES = ("pipe", "version")
#: The most events one `event-flood` may send: ten times what iris keeps, enough to prove the cap and never a way to fill a disk.
MAX_FLOOD = 40000
FAULTS = ("no-frames", "held-dialog", "swallowed-override", "target-crash", "never-answers", "event-flood", "error-reply")
TRANSCRIPT_FORMAT = 1
#: Set by `record.py` only: a case is being recorded, so its transcript does not exist yet and is not required to.
RECORDING = False
#: The commands the record-time fault `swallowed-override` answers `{}` itself and never forwards to the real browser.
OVERRIDE_METHODS = ("Emulation.setDeviceMetricsOverride", "Emulation.setUserAgentOverride",
                    "Emulation.setTouchEmulationEnabled", "Emulation.setEmitTouchEventsForMouse")
HERE = os.path.dirname(os.path.abspath(__file__))
TRANSCRIPTS = os.path.join(HERE, "transcripts")
#: The one expression-hashing rule shared by the recorder and the replay: a probe is identified by what it asks.
_EXPR_KEYS = ("expression", "functionDeclaration", "source")
_PORT_RE = re.compile(r"(127\.0\.0\.1|localhost):(\d{2,5})")
#: The closed set of named patterns a transcript may declare a field variable by: name -> (regex, token, reason). The regex is
#: replaced by the token in the field's text before hashing, in the recorded request and the live one alike.
VARIABLE_PATTERNS = {
    "handler-nonce": (re.compile(r"iris-handler-[0-9a-f]{12}"), "iris-handler-<nonce>",
                      "iris/reach.py `_handlers` names its private hand-off event `iris-handler-` plus 12 random hex digits, fresh every run"),
}


class StandinRefused(Exception):
    """A spec, transcript or fault the stand-in will not run with. `code` is a short named reason."""

    def __init__(self, code, detail):
        super().__init__("%s: %s" % (code, detail))
        self.code, self.detail = code, detail


# ---------------------------------------------------------------------------
# transcripts
# ---------------------------------------------------------------------------
def fingerprint(method, params, rules=()):
    """A request's identity for matching: the method plus the parameters, with the long script text hashed. `rules` are the
    transcript's declared-variable rows: a field a row names has that row's pattern replaced by its token first."""
    p = dict(params or {})
    for rule in rules:
        if rule["method"] == method and isinstance(p.get(rule["field"]), str):
            rx, token, _why = VARIABLE_PATTERNS[rule["pattern"]]
            p[rule["field"]] = rx.sub(token, p[rule["field"]])
    for k in _EXPR_KEYS:
        if isinstance(p.get(k), str):
            p[k] = "sha256:" + hashlib.sha256(p[k].encode("utf-8")).hexdigest()
    return method + "|" + json.dumps(p, sort_keys=True, separators=(",", ":"))


def check_variable(rows, name="the transcript"):
    """The header's `variable` rows, validated: a closed pattern name, a method and one of the expression fields, and a reason."""
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise StandinRefused("bad-variable", "%s: `variable` is a list of {method, field, pattern, reason}" % name)
    for r in rows:
        if not (isinstance(r, dict) and set(r) == {"method", "field", "pattern", "reason"}):
            raise StandinRefused("bad-variable", "%s: a `variable` row is exactly {method, field, pattern, reason}" % name)
        if r["pattern"] not in VARIABLE_PATTERNS:
            raise StandinRefused("bad-variable", "%s: %r is not a pattern: the set is closed, %s"
                                 % (name, r["pattern"], ", ".join(VARIABLE_PATTERNS)))
        if not isinstance(r["method"], str) or r["field"] not in _EXPR_KEYS:
            raise StandinRefused("bad-variable", "%s: a variable field is one of %s of a named method" % (name, ", ".join(_EXPR_KEYS)))
        if not isinstance(r["reason"], str) or len(r["reason"].strip()) < 20:
            raise StandinRefused("bad-variable", "%s: a variable field carries its reason (at least 20 characters)" % name)
    return rows


def declare_variable(entries):
    """The `variable` rows a recording needs: one per (method, field, pattern) whose recorded text carries a named pattern."""
    seen, rows = set(), []
    for e in entries:
        s = e["send"]
        for field in _EXPR_KEYS:
            text = (s.get("params") or {}).get(field)
            if not isinstance(text, str):
                continue
            for name, (rx, _token, why) in VARIABLE_PATTERNS.items():
                if rx.search(text) and (s["method"], field, name) not in seen:
                    seen.add((s["method"], field, name))
                    rows.append({"method": s["method"], "field": field, "pattern": name, "reason": why})
    return rows


def transcript_path(name):
    if not isinstance(name, str) or not re.match(r"^[a-z0-9][a-z0-9._-]*\.jsonl$", name):
        raise StandinRefused("bad-transcript-name", "a transcript is named `<lower-case-name>.jsonl` and sits in conformance/standin/transcripts/")
    # IRIS_STANDIN_TRANSCRIPTS is the tests' own door (a directory of throwaway transcripts); no case can set it, and the harness never does
    return os.path.join(os.environ.get("IRIS_STANDIN_TRANSCRIPTS") or TRANSCRIPTS, name)


def read_transcript(name):
    """`(header, entries)` of a transcript, or StandinRefused with a named code."""
    path = transcript_path(name)
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [json.loads(ln) for ln in fh.read().splitlines() if ln.strip()]
    except OSError as exc:
        raise StandinRefused("no-transcript", "%s cannot be read (%s)" % (name, exc.strerror))
    except ValueError as exc:
        raise StandinRefused("bad-transcript", "%s is not JSON lines (%s)" % (name, exc))
    if not lines or not isinstance(lines[0], dict) or lines[0].get("standin_transcript") != TRANSCRIPT_FORMAT:
        raise StandinRefused("bad-transcript", "%s has no format-%d header on its first line" % (name, TRANSCRIPT_FORMAT))
    header, entries = lines[0], lines[1:]
    for e in entries:
        if not (isinstance(e, dict) and isinstance(e.get("send"), dict) and isinstance(e["send"].get("method"), str)):
            raise StandinRefused("bad-transcript", "%s holds an entry with no `send.method`" % name)
    check_variable(header.get("variable"), name)
    return header, entries


def transcript_sha256(name):
    with open(transcript_path(name), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def check_spec(spec):
    """Validate a case's `stand_in` block (and return it normalised): the closed fault vocabulary, a readable transcript,
    and a fault the transcript can honour. Raised at load, so an unknown fault is never a run."""
    if not isinstance(spec, dict) or set(spec) - {"fault", "transcript", "params", "launch"}:
        raise StandinRefused("bad-stand-in", "stand_in is {fault, transcript, params, launch}: fault is a name from %s or null" % (FAULTS,))
    launch = spec.get("launch", "pipe")
    if launch not in LAUNCHES:
        raise StandinRefused("bad-stand-in", "stand_in.launch is one of %s" % (LAUNCHES,))
    if launch == "version":
        # a case that only asks the binary its version (doctor): there is no CDP to script, so no fault and no transcript
        if spec.get("fault") is not None or spec.get("transcript") is not None or spec.get("params"):
            raise StandinRefused("bad-stand-in", "a version-only stand-in has no fault, transcript or params: it is never launched on the pipe")
        return {"fault": None, "transcript": None, "params": {}, "launch": "version"}
    fault = spec.get("fault")
    if fault is not None and fault not in FAULTS:
        raise StandinRefused("unknown-fault", "%r is not a fault: the vocabulary is closed, %s" % (fault, ", ".join(FAULTS)))
    params = spec.get("params") or {}
    if not isinstance(params, dict):
        raise StandinRefused("bad-stand-in", "stand_in.params is an object")
    if RECORDING:
        transcript_path(spec.get("transcript"))
        return {"fault": fault, "transcript": spec["transcript"], "params": params, "launch": "pipe"}
    header, entries = read_transcript(spec.get("transcript"))
    if fault == "swallowed-override" and header.get("fault_at_record") != "swallowed-override":
        raise StandinRefused("fault-not-in-transcript", "swallowed-override is a property of the recording (the real browser was "
                             "never told the override): %s was recorded with %r" % (spec["transcript"], header.get("fault_at_record")))
    if fault == "error-reply":
        if not isinstance(params.get("method"), str):
            raise StandinRefused("bad-stand-in", "error-reply needs params.method, the command that is refused")
        if not isinstance(params.get("where", {}), dict):
            raise StandinRefused("bad-stand-in", "error-reply params.where is an object of parameter values the request must carry")
    if fault == "never-answers" and not isinstance(params.get("method"), str):
        raise StandinRefused("bad-stand-in", "never-answers needs params.method, the command that is read and never answered")
    if fault == "target-crash" and not isinstance(params.get("on"), str):
        raise StandinRefused("bad-stand-in", "target-crash needs params.on, the command the browser dies on reading (it never answers it)")
    if fault == "event-flood":
        if not isinstance(params.get("on"), str):
            raise StandinRefused("bad-stand-in", "event-flood needs params.on, the command after whose reply the events arrive")
        count = params.get("count")
        if not (isinstance(count, int) and not isinstance(count, bool) and 1 <= count <= MAX_FLOOD):
            raise StandinRefused("bad-stand-in", "event-flood needs params.count, an integer from 1 to %d" % MAX_FLOOD)
    if fault == "held-dialog" and not isinstance(params.get("on"), str):
        raise StandinRefused("bad-stand-in", "held-dialog needs params.on, the command after whose reply the dialog opens")
    if fault == "error-reply" and "message" in params and not isinstance(params["message"], str):
        raise StandinRefused("bad-stand-in", "error-reply params.message is a string")
    for key in ("nth", "from"):
        if key in params and not (isinstance(params[key], int) and not isinstance(params[key], bool) and params[key] >= 1):
            raise StandinRefused("bad-stand-in", "params.%s is an integer of at least 1" % key)
    known = {e["send"]["method"] for e in entries}
    wanted = params.get("method") or params.get("on")
    if fault in ("never-answers", "target-crash", "held-dialog", "event-flood", "error-reply") and wanted not in known:
        raise StandinRefused("fault-names-no-command", "%s names %r, which the transcript never sends: the fault would never fire"
                             % (fault, wanted))
    return {"fault": fault, "transcript": spec["transcript"], "params": params, "launch": "pipe"}


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------
class Pipe:
    """NUL-terminated JSON on a read fd and a write fd."""

    def __init__(self, rfd, wfd):
        self.rfd, self.wfd, self.buf = rfd, wfd, b""
        self.queue = []         # complete messages read and not yet handed on: what `fill` adds and `serve` takes from

    def fill(self, timeout):
        """Wait up to `timeout` for the caller's bytes and queue the complete messages. False at EOF, True otherwise. SIGTERM is
        held back from the moment the bytes are read until they are in the queue, so the handler (which ends `serve` through its
        `finally`) can never land between taking a message off the pipe and keeping it: the read is the one place a signal would
        lose a question the caller had already asked."""
        ready, _, _ = select.select([self.rfd], [], [], timeout)
        if not ready:
            return True
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        try:
            chunk = os.read(self.rfd, 65536)
            if not chunk:
                return False
            self.buf += chunk
            self.queue.extend(self.take_buffered())
            return True
        finally:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})

    def read_some(self, timeout):
        """Messages (raw bytes) that arrived, `[]` on a quiet timeout, None at EOF."""
        ready, _, _ = select.select([self.rfd], [], [], timeout)
        if not ready:
            return []
        chunk = os.read(self.rfd, 65536)
        if not chunk:
            return None
        self.buf += chunk
        out = []
        while b"\0" in self.buf:
            raw, self.buf = self.buf.split(b"\0", 1)
            out.append(raw)
        return out

    def take_buffered(self):
        """The complete messages already read into the buffer and not yet handed out (a signal can land between the read and the split)."""
        out = []
        while b"\0" in self.buf:
            raw, self.buf = self.buf.split(b"\0", 1)
            out.append(raw)
        return out

    def send(self, msg):
        data = (msg if isinstance(msg, bytes) else json.dumps(msg, separators=(",", ":")).encode("utf-8")) + b"\0"
        while data:
            n = os.write(self.wfd, data)
            data = data[n:]


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------
class Replay:
    def __init__(self, spec, header, entries, log):
        self.spec, self.log = spec, log
        self.fault = spec.get("fault")
        self.params = spec.get("params") or {}
        self.entries = entries
        self.rec_port = str(header.get("fixture_port") or "")
        self.live_port = str(spec.get("port") or "")
        self.rules = check_variable(header.get("variable"))
        self.by_key, self.methods = {}, set()
        for e in entries:
            s = e["send"]
            self.by_key.setdefault(fingerprint(s["method"], s.get("params"), self.rules), []).append(e)
            self.methods.add(s["method"])
        self.used_key = {}
        self.count = {}                 # how many requests of each method have been read
        self.counts = {"served": 0, "exact": 0, "unscripted": 0, "swallowed": 0}
        self.logged = set()             # ids of the requests already written to the log as unscripted (a drain never doubles one)
        self.blocked = set()            # page sessions whose renderer is held by an open dialog
        self.waiting = []               # (request, session) read while a dialog held the page
        self.dialog_open = False

    # ports: a transcript holds the port its fixture had when it was recorded
    def _to_recorded(self, text):
        if self.rec_port and self.live_port and self.rec_port != self.live_port:
            return text.replace(":" + self.live_port, ":" + self.rec_port)
        return text

    def _to_live(self, text):
        if self.rec_port and self.live_port and self.rec_port != self.live_port:
            return text.replace(":" + self.rec_port, ":" + self.live_port)
        return text

    def _live(self, obj):
        if not (self.rec_port and self.live_port and self.rec_port != self.live_port):
            return obj
        return json.loads(self._to_live(json.dumps(obj)))

    def match(self, method, params):
        """The recorded entry for THIS question (method and every parameter, bar a declared-variable field), or None.
        A question asked with other parameters is not answered by the next recorded answer of its method: it is unscripted."""
        key = fingerprint(method, json.loads(self._to_recorded(json.dumps(params or {}))), self.rules)
        exact = self.by_key.get(key)
        if exact:
            i = self.used_key.get(key, 0)
            self.used_key[key] = min(i + 1, len(exact))
            self.counts["exact"] += 1
            return exact[min(i, len(exact) - 1)]
        return None

    def known(self, method, params):
        """True when the recording holds this question (the same test as `match`, without taking an answer)."""
        return fingerprint(method, json.loads(self._to_recorded(json.dumps(params or {}))), self.rules) in self.by_key

    def _unscripted(self, req):
        """Count a question the recording does not answer and write it to the log NOW (durable: the count must not wait for an exit
        that iris's SIGTERM may pre-empt). One line per request, the method and a short hash of the parameters, never their text."""
        rid = req.get("id")
        if rid not in self.logged:
            # written BEFORE it is marked logged: a signal between the two makes a repeat line (the harness counts distinct ids), never none
            _log_line(self.log, event="unscripted", pid=os.getpid(), id=rid, method=req["method"],
                      known_method=req["method"] in self.methods,
                      params_sha8=hashlib.sha256(json.dumps(req.get("params") or {}, sort_keys=True).encode("utf-8")).hexdigest()[:8])
            self.logged.add(rid)
            self.counts["unscripted"] += 1

    def _event(self, ev, session):
        if self.fault == "no-frames" and ev.get("method") == "Page.screencastFrame":
            return None
        return self._live(ev)

    def reply_messages(self, req):
        """The messages to write for one request, in order, or [] for none."""
        method, rid = req["method"], req["id"]
        sid = req.get("sessionId")
        p = self.params
        if self.fault == "held-dialog" and self.dialog_open and sid in self.blocked and method == "Page.handleJavaScriptDialog":
            return self._answer_dialog(req), False      # the one question the transcript never holds: it was recorded from a healthy run
        # THE TRANSCRIPT IS CHECKED BEFORE ANY FAULT. A fault is applied only to a request that is the recorded question the fault
        # names; a request the recording does not hold (another method, or the same method with other parameters, bar a declared
        # variable field) is unscripted whatever the fault would have done with it, so a port asking a faulted method something new
        # is told so instead of being answered by the fault.
        if not self.known(method, req.get("params")):
            self._unscripted(req)
            body = {"id": rid, "error": {"code": -32601, "message": "iris stand-in: no recorded answer for %s%s" % (
                method, " with these parameters" if method in self.methods else "")}}
            if sid:
                body["sessionId"] = sid
            return [body], False
        n = self.count[method] = self.count.get(method, 0) + 1
        if self.fault == "never-answers" and method == p["method"] and n >= p.get("from", 1):
            self.counts["swallowed"] += 1
            return [], False
        if self.fault == "error-reply" and method == p["method"] and all(
                (req.get("params") or {}).get(k) == v for k, v in (p.get("where") or {}).items()):
            self.err_seen = getattr(self, "err_seen", 0) + 1
            if self.err_seen >= p.get("from", 1):
                body = {"id": rid, "error": {"code": -32000, "message": p.get("message", "Target closed")}}
                if sid:
                    body["sessionId"] = sid
                self.counts["errored"] = self.counts.get("errored", 0) + 1
                return [body], False
        if self.fault == "held-dialog" and self.dialog_open and sid in self.blocked:
            self.waiting.append(req)
            return [], False
        if self.fault == "target-crash" and method == p["on"] and n >= p.get("nth", 1):
            return [], True
        entry = self.match(method, req.get("params"))
        out = []
        for ev in entry.get("events_before", []):
            ev = self._event(ev, sid)
            if ev:
                out.append(ev)
        reply = {"id": rid}
        if "error" in entry["reply"]:
            reply["error"] = self._live(entry["reply"]["error"])
        else:
            reply["result"] = self._live(entry["reply"].get("result", {}))
        if sid:
            reply["sessionId"] = sid
        out.append(reply)
        for ev in entry.get("events_after", []):
            ev = self._event(ev, sid)
            if ev:
                out.append(ev)
        if self.fault == "event-flood" and method == p["on"] and n == p.get("nth", 1):
            ev = p.get("event") or {}
            body = {"method": ev.get("method", "Network.dataReceived"),
                    "params": ev.get("params", {"requestId": "stand-in", "timestamp": 1.0, "dataLength": 1, "encodedDataLength": 1})}
            if sid:
                body["sessionId"] = sid
            out.extend(dict(body) for _ in range(p["count"]))
        if self.fault == "held-dialog" and method == p["on"] and n >= p.get("nth", 1) and not self.dialog_open:
            dlg = dict(p.get("dialog") or {})
            msg = {"method": "Page.javascriptDialogOpening",
                   "params": {"url": dlg.get("url", "about:blank"), "message": dlg.get("message", "stand-in dialog"),
                              "type": dlg.get("type", "confirm"), "hasBrowserHandler": False,
                              "defaultPrompt": dlg.get("defaultPrompt", "")}}
            page = sid or p.get("session")
            if page:
                msg["sessionId"] = page
                self.blocked.add(page)
                self.dialog_open = True
            out.append(msg)
        self.counts["served"] += 1
        return out, False

    def _answer_dialog(self, req):
        """`Page.handleJavaScriptDialog` while the page is held. `answer: never` swallows it (the page stays held)."""
        if self.params.get("answer") == "never":
            self.counts["swallowed"] += 1
            return []
        sid = req.get("sessionId")
        self.dialog_open = False
        self.blocked.discard(sid)
        out = [dict({"id": req["id"], "result": {}}, **({"sessionId": sid} if sid else {})),
               dict({"method": "Page.javascriptDialogClosed", "params": {"result": bool(req.get("params", {}).get("accept")),
                                                                         "userInput": ""}}, **({"sessionId": sid} if sid else {}))]
        waiting, self.waiting = self.waiting, []
        for w in waiting:
            more, _ = self.reply_messages(w)
            out.extend(more)
        return out


def _log_line(fh, **kw):
    """One log line, appended and flushed: the harness reads the log after the run, and a stand-in killed a moment later must already
    have said everything it had to say. The flush is enough for that, because the kernel keeps what was written when the process is
    killed. No fsync: it only guards against the machine going down, and on a busy disk it held every answer back for seconds."""
    if fh:
        fh.write(json.dumps(kw, sort_keys=True) + "\n")
        fh.flush()


#: `armed` is True only inside `serve`'s `try`, so the handler never raises where no `finally` would catch it; a SIGTERM that lands
#: earlier (between the handler and the `try`) is only noted, and the loop ends at its first look.
_SIG = {"armed": False, "term": False}


def _on_sigterm(signum, frame):
    """iris closes the pipe and SIGTERMs the browser straight away (`Browser._close_process`): end through the `finally` of `serve`,
    which reads what the caller left on the pipe, so a question asked just before the close is still counted."""
    _SIG["term"] = True
    if _SIG["armed"]:
        raise SystemExit(128 + signum)


def _requests(raws):
    for raw in raws:
        try:
            req = json.loads(raw)
        except ValueError:
            continue
        if isinstance(req, dict) and isinstance(req.get("method"), str) and "id" in req:
            yield req


def serve(spec, rfd=3, wfd=4):
    """Replay `spec` on the pipe. Returns the exit status. Ends at fd 3's EOF or a SIGTERM, as Chrome does."""
    header, entries = read_transcript(spec["transcript"])
    log = open(spec["log"], "a", encoding="utf-8") if spec.get("log") else None
    # Its own process group: a binary that ends without waiting for its browser (a port ending `main` with `process::exit`) is
    # group-killed by the harness, and a one-shot browser is in the binary's group, so the stand-in would die with the last question
    # it had not yet drained and logged. In its own group it ends only at the pipe's EOF (or a SIGTERM) after it has said everything;
    # one that never ends is killed by the harness by its recorded pid (`standin-left-running`). Fails (EPERM) only for a session
    # leader, which is already in a group of its own.
    try:
        os.setpgid(0, 0)
    except OSError:
        pass
    # a SIGTERM handler before the `start` line: once the harness can see a pid, that pid ends through `finally`
    _SIG.update(armed=False, term=False)
    signal.signal(signal.SIGTERM, _on_sigterm)
    # the pid is the harness's way of proving nothing was left behind: it asks `/proc` after the run
    _log_line(log, event="start", pid=os.getpid(), fault=spec.get("fault"), transcript=spec["transcript"])
    rp = Replay(spec, header, entries, log)
    pipe = Pipe(rfd, wfd)
    status = 0
    pending = pipe.queue    # read from the pipe, not yet answered: a signal between the two must not lose them
    crashed = False
    try:
        _SIG["armed"] = True
        while True:
            if _SIG["term"]:
                break
            if not pending and not pipe.fill(30.0):
                break
            if not pending:
                continue
            raw = pending[0]
            try:
                req = json.loads(raw)
            except ValueError:
                _log_line(log, event="not-json")
                pending.pop(0)
                continue
            if not isinstance(req, dict) or "method" not in req or "id" not in req:
                pending.pop(0)
                continue
            out, crash = rp.reply_messages(req)
            pending.pop(0)
            for m in out:
                pipe.send(m)
            if crash:
                _log_line(log, event="crash", method=req["method"], counts=rp.counts)
                status, crashed = 139, True
                raise SystemExit(status)
    except SystemExit:
        raise
    except (BrokenPipeError, OSError):
        pass
    finally:
        _SIG["armed"] = False
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if not crashed:
            # whatever the caller wrote before it went (and what a signal cut off) is still a question the recording may not answer
            try:
                while True:
                    before = len(pipe.queue)
                    if not pipe.fill(0) or len(pipe.queue) == before:
                        break
                for req in _requests(list(pipe.queue)):
                    rp.reply_messages(req)          # the answer is dropped: the caller has gone, only the count matters
            except (OSError, ValueError, KeyError):
                pass
        _log_line(log, event="end", counts=rp.counts, unscripted=rp.counts["unscripted"])
        if log:
            log.close()
    return status


# ---------------------------------------------------------------------------
# record mode: between iris and the real browser, over the same pipe
# ---------------------------------------------------------------------------
def record(argv, real, out_path, fault=None):
    """Relay iris <-> `real` on fds 3 and 4, writing every message to `out_path`. The real browser is started with
    the SAME flags (`--remote-debugging-pipe`, never a port). `fault == "swallowed-override"` answers the override
    commands here and never forwards them. Returns the exit status."""
    if fault not in (None, "swallowed-override"):
        raise StandinRefused("bad-record-fault", "only swallowed-override is applied at record time")
    c_r, c_w = os.pipe()        # standin -> chrome (commands)
    r_r, r_w = os.pipe()        # chrome -> standin (replies)
    for fd in (c_r, c_w, r_r, r_w):
        os.set_inheritable(fd, False)

    def child():
        os.dup2(c_r, 3)
        os.dup2(r_w, 4)
        os.set_inheritable(3, True)
        os.set_inheritable(4, True)

    proc = subprocess.Popen([real] + list(argv[1:]), pass_fds=(3, 4), preexec_fn=child, close_fds=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    os.close(c_r)
    os.close(r_w)
    iris = Pipe(3, 4)
    chrome = Pipe(r_r, c_w)
    t0 = time.monotonic()
    out = open(out_path, "w", encoding="utf-8")
    seen = {}
    try:
        while True:
            ready, _, _ = select.select([3, r_r], [], [], 60.0)
            if 3 in ready:
                msgs = iris.read_some(0)
                if msgs is None:
                    break
                for raw in msgs:
                    msg = json.loads(raw)
                    seen[msg.get("id")] = msg
                    out.write(json.dumps({"dir": "send", "t": round(time.monotonic() - t0, 4), "msg": msg}) + "\n")
                    if fault == "swallowed-override" and msg.get("method") in OVERRIDE_METHODS:
                        rep = {"id": msg["id"], "result": {}}
                        if msg.get("sessionId"):
                            rep["sessionId"] = msg["sessionId"]
                        out.write(json.dumps({"dir": "recv", "t": round(time.monotonic() - t0, 4), "msg": rep, "swallowed": True}) + "\n")
                        iris.send(rep)
                    else:
                        chrome.send(raw)
            if r_r in ready:
                msgs = chrome.read_some(0)
                if msgs is None:
                    break
                for raw in msgs:
                    out.write(json.dumps({"dir": "recv", "t": round(time.monotonic() - t0, 4), "msg": json.loads(raw)}) + "\n")
                    iris.send(raw)
            out.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        out.close()
        try:
            os.close(c_w)
        except OSError:
            pass
        end = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        proc.wait()
    return 0


def build_transcript(raw_path, header_extra=None):
    """Turn a raw record into `[header, entry, ...]`. A message with an id answers the request of that id; every other
    message is an event, attached to the latest request sent (`events_before` while it has no reply, `events_after` once it
    has). A request the real browser never answered keeps no `reply` and is dropped (it is not an answer to replay)."""
    entries, by_id, boot = [], {}, []
    last = None
    with open(raw_path, encoding="utf-8") as fh:
        for ln in fh:
            if not ln.strip():
                continue
            row = json.loads(ln)
            msg = row["msg"]
            if row["dir"] == "send":
                send = {"method": msg["method"], "params": msg.get("params") or {}}
                if msg.get("sessionId"):
                    send["sessionId"] = msg["sessionId"]
                e = {"send": send, "events_before": [], "reply": None, "events_after": []}
                entries.append(e)
                by_id[msg["id"]] = e
                last = e
            elif "id" in msg:
                e = by_id.get(msg["id"])
                if e is not None:
                    e["reply"] = {k: msg[k] for k in ("result", "error") if k in msg}
                    if row.get("swallowed"):
                        e["swallowed"] = True
            else:
                if last is None:
                    boot.append(msg)
                elif last["reply"] is None:
                    last["events_before"].append(msg)
                else:
                    last["events_after"].append(msg)
    keep = [e for e in entries if e["reply"] is not None]
    header = {"standin_transcript": TRANSCRIPT_FORMAT, "boot_events": boot, "entries": len(keep)}
    variable = declare_variable(keep)
    if variable:
        header["variable"] = variable
    header.update(header_extra or {})
    return [header] + keep


def write_transcript(rows, path):
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")


# ---------------------------------------------------------------------------
def _spec_log(raw):
    """The log path of a spec in IRIS_STANDIN_SPEC, or None (no spec, a spec that is not JSON, no log): never raises."""
    try:
        spec = json.loads(raw) if raw else None
        log = spec.get("log") if isinstance(spec, dict) else None
        return log if isinstance(log, str) and log else None
    except ValueError:
        return None


def main(argv):
    if any(a == "--version" for a in argv[1:]):
        path = _spec_log(os.environ.get("IRIS_STANDIN_SPEC"))
        if path:
            # the harness asks this log whether the case's browser was ever started: a version-only case is started to be asked this
            with open(path, "a", encoding="utf-8") as fh:
                _log_line(fh, event="version", pid=os.getpid())
        sys.stdout.write(VERSION_LINE + "\n")
        return 0
    if "--remote-debugging-pipe" not in argv[1:]:
        sys.stderr.write("iris stand-in browser: only --version and --remote-debugging-pipe are served\n")
        return 2
    if any(a.startswith("--remote-debugging-port") for a in argv[1:]):
        sys.stderr.write("iris stand-in browser: a debugging port is refused (SPEC C-8)\n")
        return 2
    rec, real = os.environ.get("IRIS_STANDIN_RECORD"), os.environ.get("IRIS_STANDIN_REAL")
    if rec and real:
        return record(argv, real, rec, os.environ.get("IRIS_STANDIN_RECORD_FAULT") or None)
    raw = os.environ.get("IRIS_STANDIN_SPEC")
    if not raw:
        sys.stderr.write("iris stand-in browser: IRIS_STANDIN_SPEC is not set, so there is nothing to replay\n")
        return 2
    try:
        spec = json.loads(raw)
        norm = check_spec({k: v for k, v in spec.items() if k in ("fault", "transcript", "params", "launch")})
        norm.update({"port": spec.get("port"), "log": spec.get("log")})
    except (ValueError, StandinRefused) as exc:
        sys.stderr.write("iris stand-in browser: %s\n" % exc)
        return 2
    if norm["launch"] == "version":
        # a version-only stand-in has no transcript to replay: launched on the pipe it would only crash, and iris would read that as
        # a browser that died. Refuse by name, and tell the harness (it fails the case: `standin-launched-on-pipe`).
        sys.stderr.write("iris stand-in browser: version-only-on-pipe: this case's stand_in is launch=version, which is never "
                         "launched on the pipe (it has no transcript)\n")
        if norm.get("log"):
            with open(norm["log"], "a", encoding="utf-8") as fh:
                _log_line(fh, event="refused-pipe", pid=os.getpid())
        return 2
    try:
        return serve(norm)
    except StandinRefused as exc:
        sys.stderr.write("iris stand-in browser: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
