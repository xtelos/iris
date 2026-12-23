"""A fixture server for pages that MOVE (P7-15), and a handle for it.

Run as `python3 conformance/servers/redirect_fixture.py <portfile>` it binds 127.0.0.1 on an ephemeral port,
writes the port to <portfile> (never to a pipe: a pipe in the test process can land on fd 3 or 4
and `Browser.start` refuses), and serves until killed. `RedirectServer` starts it as its OWN
process, records the pid, and kills that pid (never a name match). It is never an in-process
`TCPServer`: that takes an fd the browser's pipe needs.

Routes (every page has real text, so the blank floor never decides a test):

  /page.html           200, an ordinary page
  /app                 302 to /login.html (a server redirect to a sign-in path)
  /login.html          200, a page with a visible password field
  /dir                 301 to /dir/            /dir/  200
  /dir-slash/          301 to /dir-slash       /dir-slash  200 (the other direction)
  /idx                 302 to /idx/index.html  /idx/index.html  200
  /Host                200 (used with a differently-cased host in the asked url)
  /js-move             200, a script that `location.replace`s to /login.html during load
  /js-slash            200, a script that `location.replace`s to /js-slash/ during load
  /js-slash/           200
  /nav.html            200, one link ("Go to other") to /other.html
  /other.html          200
  /hash.html           200, a script that rewrites the fragment to #archive?view=grid when asked
                       with #diagram/overview and leaves every other fragment alone
  /to-localhost        302 to http://localhost:<port>/page.html (another ORIGIN, same box)
  /flip                a page for the first browser request, a 302 to /login.html after that
  /wall                403 to a request with no Mozilla user agent, 200 with a JS-challenge
                       interstitial to Chrome (the withdrawn-status residual)
  /wall-moved          403 to a request with no Mozilla user agent, a 302 to /login.html to Chrome (a
                       challenged probe AND a path move on one run)
  /wall-all            403 to everyone (a bot wall Chrome is refused by too)
  /wall-401, /wall-429, /wall-503   the same refusal with that status, to everyone
  /spa                 200, an empty shell and an external script (/spa-app.js) that renders the
                       content and `history.replaceState`s the url to /dashboard: the APP's own
                       client-side redirect, which a script-blocking fault stops
  /state-login         302 to /login.html?state=<random hex>, a different query every time (an
                       OAuth `state`, a CSRF nonce)
  /weird               200, a script that pushes a URL carrying a bidi override and a very long
                       path into history, so the final url is hostile
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

_STYLE = b"<style>body{font-family:sans-serif;margin:24px}</style>"


def _page(title, body=b""):
    return (b"<!doctype html><meta charset=utf-8><title>" + title.encode() + b"</title>" + _STYLE
            + b"<h1>" + title.encode() + b"</h1><p>Real text, so the capture clears the blank "
            b"floor.</p>" + body)


CHALLENGE = (
    b"<!doctype html><meta charset=utf-8><title>Just a moment...</title>" + _STYLE
    + b"<h1>Checking your browser before accessing this site</h1>"
    b"<p>This process is automatic. Your browser will redirect to your requested content "
    b"shortly. Please allow up to five seconds.</p><p>Ray ID: 8f3c9d2a1b4e0000</p>")

BLOCK = (b"<!doctype html><meta charset=utf-8><title>Forbidden</title>" + _STYLE
         + b"<h1>Access denied</h1><p>Your request has been blocked by our security service.</p>")


_HITS = {}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _redirect(self, code, where):
        return self._send(code, b"", "text/plain", [("Location", where)])

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/page.html":
            return self._send(200, _page("An ordinary page"))
        if path == "/app":
            return self._redirect(302, "/login.html")
        if path == "/login.html":
            return self._send(200, _page(
                "Sign in", b"<form><input type=password name=pw aria-label=Password></form>"))
        if path == "/dir":
            return self._redirect(301, "/dir/")
        if path == "/dir/":
            return self._send(200, _page("A directory"))
        if path == "/dir-slash/":
            return self._redirect(301, "/dir-slash")
        if path == "/dir-slash":
            return self._send(200, _page("A directory, no slash"))
        if path == "/idx":
            return self._redirect(302, "/idx/index.html")
        if path == "/idx/index.html":
            return self._send(200, _page("An index"))
        if path == "/Host":
            return self._send(200, _page("A host"))
        if path == "/js-move":
            return self._send(200, _page(
                "Hop", b"<script>location.replace('/login.html')</script>"))
        if path == "/js-slash":
            return self._send(200, _page(
                "Hop", b"<script>location.replace('/js-slash/')</script>"))
        if path == "/js-slash/":
            return self._send(200, _page("Hopped, with a slash"))
        if path == "/nav.html":
            return self._send(200, _page("Invoices",
                                         b"<p><a href='/other.html'>Go to other</a></p>"))
        if path == "/other.html":
            return self._send(200, _page("Somewhere else entirely"))
        if path == "/hash.html":
            return self._send(200, _page("Hash routes", (
                b"<script>if (location.hash === '#diagram/overview') "
                b"location.replace('#archive?view=grid');</script>")))
        if path == "/to-localhost":
            port = self.server.server_address[1]
            return self._redirect(302, "http://localhost:%d/page.html" % port)
        if path == "/wall":
            ua = self.headers.get("User-Agent") or ""
            if "Mozilla" not in ua:
                return self._send(403, BLOCK)
            return self._send(200, CHALLENGE)
        if path == "/flip":
            # The page for the FIRST browser request, a redirect to /login.html for every
            # later one (the header-less preflight GET carries no Mozilla and spends none):
            # a target that changes underneath a run, which `iris prove` must call blind.
            if "Mozilla" in (self.headers.get("User-Agent") or ""):
                _HITS["flip"] = _HITS.get("flip", 0) + 1
                if _HITS["flip"] > 1:
                    return self._redirect(302, "/login.html")
            return self._send(200, _page("Dashboard"))
        if path == "/wall-moved":
            if "Mozilla" not in (self.headers.get("User-Agent") or ""):
                return self._send(403, BLOCK)
            return self._redirect(302, "/login.html")
        if path == "/spa":
            return self._send(200, (b"<!doctype html><meta charset=utf-8><title>Shell</title>"
                                    + _STYLE + b"<div id=root></div>"
                                    b"<script src=/spa-app.js></script>"))
        if path == "/spa-app.js":
            return self._send(200, (
                b"history.replaceState(null, '', '/dashboard');"
                b"document.getElementById('root').innerHTML = '<h1>Dashboard</h1><p>Real text, "
                b"so the capture clears the blank floor.</p>';"),
                "application/javascript")
        if path == "/state-login":
            return self._redirect(302, "/login.html?state=%s" % os.urandom(6).hex())
        if path == "/wall-all":
            return self._send(403, BLOCK)
        for code in (401, 429, 503):
            if path == "/wall-%d" % code:
                return self._send(code, BLOCK)
        if path == "/weird":
            return self._send(200, _page("Weird", (
                b"<script>history.replaceState(null, '', '/' + 'x'.repeat(2000) + '/\\u202eevil"
                b"#frag\\u202e');</script>")))
        return self._send(404, b"not found", "text/plain")


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fixture_dump
    import fixture_life
    fixture_life.exit_with_parent([sys.argv[1], sys.argv[1] + ".tmp"])
    srv = HTTPServer(("127.0.0.1", 0), fixture_dump.wrap(_Handler, "redirect"))
    tmp = sys.argv[1] + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(str(srv.server_address[1]))
    os.replace(tmp, sys.argv[1])
    srv.serve_forever()


class RedirectServer:
    """The fixture server as its own process. `with RedirectServer() as s: s.url("/app")`."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="iris-redirect-fixture-")
        self.portfile = os.path.join(self.dir, "port")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), self.portfile],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.pid = self.proc.pid
        self.port = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if os.path.exists(self.portfile):
                with open(self.portfile) as fh:
                    self.port = int(fh.read())
                try:
                    with socket.create_connection(("127.0.0.1", self.port), 0.2):
                        return
                except OSError:
                    pass
            time.sleep(0.05)
        self.close()
        raise RuntimeError("the redirect fixture server never came up")

    def url(self, path="/"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def close(self):
        # The pid was recorded at spawn and this handle owns it: terminate THAT process.
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


if __name__ == "__main__":
    main()
