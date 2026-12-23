"""The one helper that starts and stops a fixture server as its OWN process (P8-08).

A fixture server is a script in `tests/` run as `python3 <script> <portfile> [args...]`: it binds an
ephemeral port, writes the port(s) to the portfile (never to a pipe: a pipe in the test process can land on
fd 3 or 4 and `Browser.start` refuses), and serves until killed. `FixtureProcess` records the pid, the
`/proc/<pid>/exe` and the start time at spawn, waits for the portfile with a bound on `time.monotonic()`
(a named `FixtureError` on timeout or on an early exit), and stops by THAT pid, after checking that the
pid still is the process it spawned. It never matches a process by name.

`PagesServer` is the common case: `conformance/servers/pages_fixture.py` driven by a JSON spec (path -> response), so a
test that used to build a `BaseHTTPRequestHandler` in-process passes parameters, not Python objects.
`STATIC_FIXTURE` is `conformance/servers/static_fixture.py`, the drop-in for `python3 -m http.server`.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PAGES_FIXTURE = os.path.join(HERE, "pages_fixture.py")
STATIC_FIXTURE = os.path.join(HERE, "static_fixture.py")
LOGIN_FIXTURE = os.path.join(HERE, "login_fixture.py")


def stop_popen(proc, group=False, grace=3.0):
    """Stop a fixture a test spawned itself: SIGTERM the recorded child (its whole group when it was started
    in its own session), wait up to `grace` seconds on `time.monotonic()`, SIGKILL only then, and reap.

    SIGTERM first, never a bare SIGKILL: the dump mode writes the record of a response the client has
    already received while the handler thread is still leaving `do_GET`, and a SIGKILL in that window loses
    it (`conformance/servers/fixture_dump.py`). `proc` is the `Popen` the caller made, so the pid is the one recorded at
    spawn and, until `wait` reaps it, cannot belong to anyone else."""
    def signal_it(sig):
        try:
            if group:
                os.killpg(proc.pid, sig)
            else:
                proc.send_signal(sig)
        except (OSError, ProcessLookupError):
            pass
    if proc.poll() is None:
        signal_it(signal.SIGTERM)
        deadline = time.monotonic() + grace
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if proc.poll() is None:
            signal_it(signal.SIGKILL)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


class FixtureError(RuntimeError):
    """A fixture server that did not come up, or whose identity no longer matches its record."""


def starttime(pid):
    """Field 22 of /proc/<pid>/stat (clock ticks since boot), or None when the pid is gone."""
    try:
        with open("/proc/%d/stat" % pid) as fh:
            text = fh.read()
    except OSError:
        return None
    return int(text.rsplit(")", 1)[1].split()[19])


def exe_of(pid):
    try:
        return os.readlink("/proc/%d/exe" % pid)
    except OSError:
        return None


def alive(pid, born=None):
    """True while `pid` is the live (not zombie) process recorded at spawn."""
    t = starttime(pid)
    if t is None or (born is not None and t != born):
        return False
    try:
        with open("/proc/%d/stat" % pid) as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class FixtureProcess:
    """`script` run as its own process with a private portfile; `.pid`, `.port`, `.ports`, `.stop()`."""

    def __init__(self, script, *args, name=None, timeout=10.0, env=None, cwd=None, argv_fn=None):
        self.name = name or os.path.basename(script)
        self.dir = tempfile.mkdtemp(prefix="iris-fixture-")
        self.portfile = os.path.join(self.dir, "port")
        self.stopped = False
        # `argv_fn(portfile)` replaces the default `<portfile> args...` shape (the static fixture takes
        # the stdlib's `<port> --portfile FILE`).
        argv = argv_fn(self.portfile) if argv_fn else [self.portfile] + [str(a) for a in args]
        try:
            self.proc = subprocess.Popen(
                [sys.executable, script] + argv,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=env, cwd=cwd)
        except BaseException:
            self._cleanup()
            raise
        # Recorded at spawn: the identity the stop is checked against.
        self.pid = self.proc.pid
        self.born = starttime(self.pid)
        self.exe = exe_of(self.pid)
        self.ports = []
        try:
            self._wait_for_portfile(timeout)
        except BaseException:
            # Any way out of a start that did not finish (a named error, Ctrl-C) stops the child by its
            # recorded pid and removes the temp directory: nothing is left running or on disk.
            try:
                self.stop()
            except FixtureError:
                pass
            raise

    def _wait_for_portfile(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise FixtureError("fixture %s (pid %d) exited with %s before it wrote its portfile"
                                   % (self.name, self.pid, self.proc.returncode))
            try:
                with open(self.portfile) as fh:
                    text = fh.read().split()
            except OSError:
                text = []
            if text:
                self.ports = [int(p) for p in text]
                return
            time.sleep(0.02)
        raise FixtureError("fixture %s (pid %d) wrote no portfile within %.1f s"
                           % (self.name, self.pid, timeout))

    @property
    def port(self):
        return self.ports[0]

    def url(self, path="/"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def identity_ok(self):
        """The recorded pid still names the process this handle spawned."""
        return alive(self.pid, self.born) and exe_of(self.pid) == self.exe

    def stop(self):
        """Terminate the recorded pid (after checking it is still ours), then reap it."""
        if self.stopped:
            return
        self.stopped = True
        try:
            if self.proc.poll() is None:
                if not self.identity_ok():
                    raise FixtureError("fixture %s: pid %d no longer matches its spawn record; not signalling"
                                       % (self.name, self.pid))
                os.kill(self.pid, signal.SIGTERM)
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.kill(self.pid, signal.SIGKILL)
                    self.proc.wait(timeout=5)
        finally:
            self._cleanup()  # on the refusal too: the handle is finished either way

    close = stop

    def _cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
        return False


class PagesServer(FixtureProcess):
    """`conformance/servers/pages_fixture.py` from a spec (see that file): `routes`, `default`, `threading`, `tls`, ..."""

    def __init__(self, routes=None, default=None, fixture="pages", log=False, **spec):
        self._spec_dir = tempfile.mkdtemp(prefix="iris-fixture-spec-")
        self.log_path = os.path.join(self._spec_dir, "requests.jsonl") if log else None
        body = dict(spec, routes=routes or {}, fixture=fixture)
        if default is not None:
            body["default"] = default
        if self.log_path:
            body["log"] = self.log_path
        path = os.path.join(self._spec_dir, "spec.json")
        with open(path, "w") as fh:
            json.dump(body, fh)
        try:
            super().__init__(PAGES_FIXTURE, path, name=fixture)
        except BaseException:
            shutil.rmtree(self._spec_dir, ignore_errors=True)
            raise

    def requests(self):
        """The server's own log of what it was asked: a list of {"method", "path", "ua"} dicts."""
        if not self.log_path or not os.path.exists(self.log_path):
            return []
        with open(self.log_path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def _cleanup(self):
        super()._cleanup()
        shutil.rmtree(getattr(self, "_spec_dir", ""), ignore_errors=True)


class StaticServer(FixtureProcess):
    """`conformance/servers/static_fixture.py` over `directory` (default: the caller's cwd), on an ephemeral port."""

    def __init__(self, directory=None, *flags, name="static", **kw):
        argv = lambda pf: ["0", "--bind", "127.0.0.1", "--portfile", pf] + (
            ["--directory", directory] if directory else []) + [str(f) for f in flags]
        super().__init__(STATIC_FIXTURE, name=name, argv_fn=argv, **kw)


class ParamsServer(FixtureProcess):
    """A fixture script that takes `<portfile> <params.json>`: `conformance/servers/login_fixture.py` and the like."""

    def __init__(self, script, params, name=None):
        self._spec_dir = tempfile.mkdtemp(prefix="iris-fixture-params-")
        path = os.path.join(self._spec_dir, "params.json")
        with open(path, "w") as fh:
            json.dump(params, fh)
        try:
            super().__init__(script, path, name=name)
        except BaseException:
            shutil.rmtree(self._spec_dir, ignore_errors=True)
            raise

    def _cleanup(self):
        super()._cleanup()
        shutil.rmtree(getattr(self, "_spec_dir", ""), ignore_errors=True)


def html(body, status=200, **extra):
    """A response entry for `PagesServer` routes: an HTML body (text or bytes) with a status."""
    out = {"status": status}
    if isinstance(body, bytes):
        import base64
        out["body_b64"] = base64.b64encode(body).decode()
    else:
        out["body"] = body
    out.update(extra)
    return out


NOT_FOUND = {"status": 404, "content_type": None, "body": ""}
