"""The "dump what you served" mode every fixture server honours (P8-08).

Set `IRIS_FIXTURE_DUMP=<dir>` in the environment a fixture server inherits and it writes, for every
response it sends, the body to `<dir>/<fixture>/<sha256>.body` and appends one JSON line to
`<dir>/manifest.jsonl`: fixture, tag, pid, method, path, status, the response headers, the SHA-256
and size of the body (`bytes_written`), and whether the response was `complete`: the whole declared length (or
the chunked terminator) was written and no write failed, so a stream the client cut off, or a stall cut by a
stop, is `complete: false`. Each server also writes one `{"event": "start", fixture, tag, pid}` line when it
comes up, so a run can show which test module started which fixture. `IRIS_FIXTURE_DUMP_TAG` (the module a
recording run is on) is copied into each line. With the variable unset `wrap` returns the handler class
it was given, so a fixture's behaviour is untouched and nothing here runs.

A fixture server calls `wrap(handler_cls, "<name>")` where it builds its server. The wrapper tees the
handler's output file object, so every `send_response`, `send_header`, `end_headers` and `wfile.write` the
fixture already makes is recorded as it goes; a stall (a body that never finishes) is recorded as an
incomplete response when the process is told to stop (a SIGTERM handler and `atexit`, installed only when
the mode is on). Python's own stdlib only; this file never changes what a fixture serves.
"""
import atexit
import hashlib
import json
import os
import signal
import threading

ENV = "IRIS_FIXTURE_DUMP"
TAG_ENV = "IRIS_FIXTURE_DUMP_TAG"
MANIFEST = "manifest.jsonl"

#: Headers that differ on every run and say nothing about the page: left out of the manifest line.
_VOLATILE = frozenset(("date", "server", "last-modified"))

_lock = threading.RLock()
_inflight = set()
_installed = False
_state = threading.local()
_term_pending = []


class _critical:
    """Hold the lock and mark this thread as writing a record. A single-threaded server runs its handler IN
    the main thread, which is also where SIGTERM is delivered: the stop would then land in the middle of
    writing a record and `os._exit` would cut it off. While a thread is in here the stop is only noted, and
    taken the moment the outermost section ends."""

    def __enter__(self):
        _lock.acquire()
        _state.depth = getattr(_state, "depth", 0) + 1

    def __exit__(self, *exc):
        _state.depth -= 1
        _lock.release()
        if _state.depth == 0 and _term_pending:
            _terminate()
        return False


def _terminate():
    del _term_pending[:]
    _flush_all()
    os._exit(143)


def enabled():
    return bool(os.environ.get(ENV))


def _emit(rec):
    """Write the body file (once per hash) and append the manifest line, under the lock."""
    root = os.environ.get(ENV)
    if not root:
        return
    body = rec.pop("_body")
    digest = hashlib.sha256(body).hexdigest()
    rec["sha256"] = digest
    rec["size"] = len(body)
    fixture_dir = os.path.join(root, rec["fixture"])
    with _critical():
        os.makedirs(fixture_dir, exist_ok=True)
        target = os.path.join(fixture_dir, digest + ".body")
        if body and not os.path.exists(target):
            tmp = target + ".tmp%d" % os.getpid()
            with open(tmp, "wb") as fh:
                fh.write(body)
            os.replace(tmp, target)
        line = (json.dumps(rec, sort_keys=True) + "\n").encode()
        fd = os.open(os.path.join(root, MANIFEST), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)


def _emit_start(fixture):
    """One manifest line per server that came up, whether or not it is ever asked for a page: the record of
    which test module started which fixture (the tag), so a recorded run can be checked for coverage."""
    root = os.environ.get(ENV)
    os.makedirs(root, exist_ok=True)
    line = (json.dumps({"event": "start", "fixture": fixture, "tag": os.environ.get(TAG_ENV, ""),
                        "pid": os.getpid()}, sort_keys=True) + "\n").encode()
    with _critical():
        fd = os.open(os.path.join(root, MANIFEST), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)


class _Record:
    def __init__(self, fixture, method, path):
        self.fixture = fixture
        self.method = method
        self.path = path
        self.status = None
        self.headers = []
        self.head_done = False
        self.body = bytearray()
        self.raw = bytearray()
        self.finished = False
        self.write_failed = False

    def header(self, name):
        return next((v for k, v in self.headers if k.lower() == name), None)

    def judged_complete(self, stopped):
        """True only when the whole response was written: no write failed AND the declared length (or the
        chunked terminator) is there. A response with neither (close-delimited) is complete when the
        handler came back without a failed write, never when the server was stopped under it."""
        if self.write_failed:
            return False
        if not self.head_done:
            return not stopped  # a handler that wrote its own bytes: nothing to compare against
        if self.method == "HEAD" or self.status in (204, 304) or (self.status or 0) < 200:
            return True
        if "chunked" in (self.header("transfer-encoding") or "").lower():
            return bytes(self.body).endswith(b"0\r\n\r\n")
        length = self.header("content-length")
        if length is not None:
            return length.isdigit() and int(length) == len(self.body)
        return not stopped

    def finish(self, stopped):
        # Removal from the in-flight set and the write happen under ONE hold of the lock, so a stop that
        # arrives between the two cannot lose the record (a short test stops its server right after the
        # last response, while the handler thread is still on its way out of `do_GET`).
        with _critical():
            if self.finished:
                return
            self.finished = True
            _inflight.discard(self)
            if self.status is None and not self.raw:
                return  # the handler sent nothing at all: nothing was served
            headed = self.head_done
            rec = {"fixture": self.fixture, "tag": os.environ.get(TAG_ENV, ""), "pid": os.getpid(),
                   "method": self.method, "path": self.path, "status": self.status,
                   "headers": [h for h in self.headers if h[0].lower() not in _VOLATILE],
                   "complete": self.judged_complete(stopped),
                   "bytes_written": len(self.body if headed else self.raw),
                   "raw": not headed,
                   "_body": bytes(self.body if headed else self.raw)}
            _emit(rec)


class _Tee:
    """The handler's `wfile`, passing every write through and keeping what the handler said."""

    def __init__(self, inner, owner):
        self._inner = inner
        self._owner = owner

    def write(self, data):
        rec = self._owner._dump_rec
        try:
            out = self._inner.write(data)
        except BaseException:
            if rec is not None:
                rec.write_failed = True  # the client went away: these bytes were not served
            raise
        if rec is not None:
            rec.raw += data
            if rec.head_done:
                rec.body += data
        return out

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _flush_all():
    with _critical():
        pending = list(_inflight)
    for rec in pending:
        rec.finish(True)
    with _critical():  # a record another thread is writing right now finishes before the process goes
        pass


def _install():
    global _installed
    if _installed:
        return
    _installed = True
    atexit.register(_flush_all)
    previous = signal.getsignal(signal.SIGTERM)

    def on_term(signum, frame):
        if getattr(_state, "depth", 0) > 0:
            _term_pending.append(signum)  # this thread is mid-record: the section's exit takes the stop
            return
        _flush_all()
        if callable(previous):
            previous(signum, frame)
        else:
            os._exit(143)

    try:
        signal.signal(signal.SIGTERM, on_term)
    except ValueError:  # not the main thread: the atexit leg still runs
        pass


def wrap(handler_cls, fixture):
    """`handler_cls` unchanged when the mode is off; else a subclass that records what it serves."""
    if not enabled():
        return handler_cls
    _install()
    _emit_start(fixture)

    class Dumping(handler_cls):
        _dump_rec = None

        def setup(self):
            super().setup()
            self._dump_rec = None
            self.wfile = _Tee(self.wfile, self)

        def parse_request(self):
            self._dump_close()
            ok = super().parse_request()
            if ok:
                rec = _Record(fixture, self.command, self.path)
                self._dump_rec = rec
                with _lock:
                    _inflight.add(rec)
            return ok

        def send_response(self, code, message=None):
            if self._dump_rec is not None:
                self._dump_rec.status = int(code)
            return super().send_response(code, message)

        def send_response_only(self, code, message=None):
            if self._dump_rec is not None and self._dump_rec.status is None:
                self._dump_rec.status = int(code)
            return super().send_response_only(code, message)

        def send_header(self, keyword, value):
            if self._dump_rec is not None and not self._dump_rec.head_done:
                self._dump_rec.headers.append([keyword, str(value)])
            return super().send_header(keyword, value)

        def end_headers(self):
            super().end_headers()
            if self._dump_rec is not None:
                self._dump_rec.head_done = True

        def _dump_close(self):
            rec = self._dump_rec
            self._dump_rec = None
            if rec is not None:
                rec.finish(False)

        def finish(self):
            self._dump_close()
            super().finish()

    Dumping.__name__ = handler_cls.__name__
    Dumping.__qualname__ = handler_cls.__qualname__
    return Dumping
