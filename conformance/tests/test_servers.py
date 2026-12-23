"""P8-08, kept after the cutover: the fixture servers the contract suite serves its pages from (`conformance/servers/`) are each their own process, are stopped by the
pid recorded at spawn and nothing else, never outlive a SIGKILLed parent, and leave no temp directory.

`tests/test_fixture_servers.py` holds the same properties for the whole family, including the fixtures that only the frozen suite uses (ready, upload, wait,
readings), so it reads `tests/` and dies with it. This file is the part that the harness depends on and that survives: no `iris`, no `tests`, no browser.
"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from conformance.servers import fixture_dump, fixture_proc
from conformance.servers.device_fixture import DeviceServer
from conformance.servers.fixture_proc import FixtureError, FixtureProcess, ParamsServer, PagesServer, StaticServer, html, starttime
from conformance.servers.nodoc_fixture import NoDocServer
from conformance.servers.popup_fixture import PopupServer
from conformance.servers.redirect_fixture import RedirectServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOGIN = {"user": "u", "password": "p", "pages": {"sign_in": "x%s", "app": "a", "dashboard": "d", "app_with_bad_asset": "b"}}


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _refused(port):
    try:
        socket.create_connection(("127.0.0.1", port), 0.3).close()
    except OSError:
        return True
    return False


class TestEachServerIsItsOwnProcess(unittest.TestCase):
    def test_the_helper_started_servers_are_processes_stopped_by_their_recorded_pid(self):
        d = tempfile.mkdtemp(prefix="iris-servers-test-")
        self.addCleanup(shutil.rmtree, d, True)
        servers = [PagesServer({"/a": html("<h1>a</h1>")}, fixture="t-pages"), StaticServer(d),
                   ParamsServer(fixture_proc.LOGIN_FIXTURE, LOGIN, name="login")]
        for srv in servers:
            self.addCleanup(srv.stop)
        for srv in servers:
            with self.subTest(server=srv.name):
                pid, born, port = srv.pid, srv.born, srv.port
                self.assertNotEqual(pid, os.getpid())
                self.assertEqual(os.path.realpath(os.readlink("/proc/%d/exe" % pid)), os.path.realpath(sys.executable))
                self.assertIn(_get(srv.url("/")), (200, 404))
                self.assertTrue(srv.identity_ok())
                srv.stop()
                self.assertFalse(fixture_proc.alive(pid, born), "the recorded pid is still alive")
                self.assertTrue(_refused(port), "the port still answers after the stop")

    def test_the_four_named_servers_are_processes_too(self):
        for cls in (RedirectServer, NoDocServer, PopupServer, DeviceServer):
            with self.subTest(server=cls.__name__):
                srv = cls()
                try:
                    pid, port = srv.proc.pid, srv.port
                    self.assertNotEqual(pid, os.getpid())
                    born = starttime(pid)
                    self.assertIsNotNone(born)
                finally:
                    srv.close()
                self.assertFalse(fixture_proc.alive(pid, born), "%s left its pid alive" % cls.__name__)
                self.assertTrue(_refused(port))

    def test_CONTROL_a_stop_refuses_a_pid_that_is_no_longer_the_recorded_process(self):
        srv = PagesServer(default=html("x"), fixture="t-identity")
        real = srv.born
        try:
            srv.born = real + 12345        # as if the pid had been reused by a stranger
            self.assertFalse(srv.identity_ok())
            with self.assertRaises(FixtureError) as cm:
                srv.stop()
            self.assertIn("no longer matches", str(cm.exception))
            self.assertTrue(fixture_proc.alive(srv.pid, real), "a stranger-pid stop must not signal")
        finally:
            srv.born = real
            srv.stopped = False
            srv.stop()
        self.assertFalse(fixture_proc.alive(srv.pid, real))

    def test_CONTROL_a_fixture_that_never_writes_its_portfile_is_a_named_error_inside_the_bound(self):
        d = tempfile.mkdtemp(prefix="iris-servers-silent-")
        self.addCleanup(shutil.rmtree, d, True)
        script = os.path.join(d, "silent.py")
        with open(script, "w") as fh:
            fh.write("import time\ntime.sleep(60)\n")
        began = time.monotonic()
        with self.assertRaises(FixtureError) as cm:
            FixtureProcess(script, name="silent", timeout=1.0)
        self.assertLess(time.monotonic() - began, 5.0)
        self.assertIn("portfile", str(cm.exception))

    def test_CONTROL_a_fixture_that_exits_early_names_its_exit_code(self):
        d = tempfile.mkdtemp(prefix="iris-servers-dead-")
        self.addCleanup(shutil.rmtree, d, True)
        script = os.path.join(d, "dead.py")
        with open(script, "w") as fh:
            fh.write("raise SystemExit(7)\n")
        with self.assertRaises(FixtureError) as cm:
            FixtureProcess(script, name="dead", timeout=5.0)
        self.assertIn("exited with 7", str(cm.exception))


#: A parent that starts one of every kind of server the harness uses, prints `pid:starttime` of each as the handle recorded it, and then waits to be killed.
_PARENT = (
    "import sys, time\n"
    "sys.path.insert(0, %r)\n"
    "from conformance.servers.fixture_proc import PagesServer, StaticServer\n"
    "from conformance.servers.popup_fixture import PopupServer\n"
    "from conformance.servers.redirect_fixture import RedirectServer\n"
    "pages = PagesServer(default={'body': 'x'}, fixture='t-parent', log=True)\n"
    "static = StaticServer('.')\n"
    "popup, redirect = PopupServer(), RedirectServer()\n"
    "print(' '.join('%%d:%%d' %% (p.pid, p.born) for p in (pages, static)) + ' ' + ' '.join('%%d:%%d' %% (s.proc.pid, s.proc.pid and __import__('conformance.servers.fixture_proc', fromlist=['x']).starttime(s.proc.pid)) for s in (popup, redirect)), flush=True)\n"
    "time.sleep(120)\n")


class TestAServerDiesWithItsParent(unittest.TestCase):
    def test_every_kind_of_server_exits_within_a_bound_after_its_parent_is_sigkilled_and_takes_its_temp_directory(self):
        tmp = tempfile.mkdtemp(prefix="iris-servers-parent-tmp-")
        self.addCleanup(shutil.rmtree, tmp, True)
        parent = subprocess.Popen([sys.executable, "-c", _PARENT % ROOT], cwd=ROOT, env=dict(os.environ, TMPDIR=tmp),
                                  stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pids, born = [], []
        try:
            for token in parent.stdout.readline().split():
                pid, _, start = token.partition(b":")
                pids.append(int(pid))
                born.append(int(start))
            self.assertEqual(len(pids), 4, pids)
            self.assertTrue(all(fixture_proc.alive(p, b) for p, b in zip(pids, born)))
            os.kill(parent.pid, signal.SIGKILL)            # no chance to clean up
            parent.wait(timeout=5)
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and any(fixture_proc.alive(p, b) for p, b in zip(pids, born)):
                time.sleep(0.05)
            self.assertEqual([p for p, b in zip(pids, born) if fixture_proc.alive(p, b)], [], "servers outlived their SIGKILLed parent")
            self.assertEqual(sorted(n for n in os.listdir(tmp) if "fixture" in n), [], "a killed parent's fixture temp directories were left")
        finally:
            parent.stdout.close()
            if parent.poll() is None:
                os.kill(parent.pid, signal.SIGKILL)
                parent.wait(timeout=5)
            for p, b in zip(pids, born):             # a leftover is stopped by the identity recorded above, never by name
                if fixture_proc.alive(p, b):
                    os.kill(p, signal.SIGKILL)


class TestNoTempDirIsLeftByAStartOrAStop(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="iris-servers-leak-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = tempfile.tempdir
        tempfile.tempdir = self.tmp
        self.addCleanup(setattr, tempfile, "tempdir", saved)

    def left(self):
        return sorted(n for n in os.listdir(self.tmp) if "fixture" in n)

    def test_a_start_and_stop_leaves_nothing_and_every_failed_start_leaves_nothing(self):
        srv = PagesServer({"/a": html("a")}, fixture="t-leak", log=True)
        self.assertTrue(self.left(), "the server made no temp directory to check")
        _get(srv.url("/"))
        srv.stop()
        self.assertEqual(self.left(), [])
        with self.assertRaises(FixtureError):
            PagesServer(default=html("x"), fixture="t-bad", log=True, tls={"cert": "/nonexistent", "key": "/nonexistent"})
        self.assertEqual(self.left(), [])


class TestTheDumpModeIsOffUnlessAsked(unittest.TestCase):
    def test_it_returns_the_handler_class_untouched(self):
        saved = os.environ.pop(fixture_dump.ENV, None)
        try:
            marker = type("H", (), {})
            self.assertIs(fixture_dump.wrap(marker, "x"), marker)
        finally:
            if saved is not None:
                os.environ[fixture_dump.ENV] = saved


if __name__ == "__main__":
    unittest.main()
