"""A fixture server for the pages that PRODUCE NO DOCUMENT (P7-12), and a handle for it.

Run as `python3 conformance/servers/nodoc_fixture.py <portfile>` it binds 127.0.0.1 on an ephemeral port,
writes the port to <portfile> (never to a pipe: a pipe in the test process can land on fd 3 or 4
and `Browser.start` refuses), and serves until killed. `NoDocServer` starts it as its OWN process,
records the pid, and kills that pid (never a name match). It is never an in-process
`TCPServer`: that takes an fd the browser's pipe needs.

Routes:

  /page.html         200 text/html, an ordinary page with a link and a download link
  /doc.pdf           200 application/pdf (headless shell has no viewer, so Chrome downloads it)
  /attach            200 application/octet-stream + Content-Disposition: attachment (report.csv)
  /attach.html       200 text/html + Content-Disposition: attachment
  /nocontent         204 No Content
  /redir-pdf         302 to /doc.pdf
  /dl.html           a page whose one control is `<a download href=/attach>`
  /slow-pdf          the PDF after a 0.4s pause (the navigate response races the decision)
  /flaky?k=TOKEN     the page for the first `pages=N` (default 1) requests of that exact url, a PDF after
  /js-redirect       an html page whose script `location.replace`s to /page.html during load
  /text.txt          200 text/plain
  /links.html        a page linking to /ok and to file:, javascript:, view-source:, chrome: and another origin
  /ok                200 text/html, an ordinary page
  /short             200 text/html, short lines (its source view fits the viewport; /ok's does not)
  /redir-file        302 to file:///etc/hostname (Chrome refuses a web page's redirect to a file)
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

PDF = (b"%PDF-1.1\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/"
       b"Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
       b"trailer<</Root 1 0 R>>\n%%EOF\n")

PAGE = (b"<!doctype html><meta charset=utf-8><title>An ordinary page</title>"
        b"<style>body{font-family:sans-serif;margin:24px}</style>"
        b"<h1>An ordinary page</h1><p>Real text, so the capture clears the blank floor.</p>"
        b"<p><a href='/doc.pdf'>the report</a></p>")

DL_PAGE = (b"<!doctype html><meta charset=utf-8><title>Downloads</title>"
           b"<style>body{font-family:sans-serif;margin:24px}</style>"
           b"<h1>Downloads</h1><p>One control saves a file.</p>"
           b"<a id=dl download href='/attach'>Save the report</a>"
           b"<p><button id=plain onclick=\"document.title='clicked'\">A plain button</button></p>")


SHORT = (b"<!doctype html>\n<meta charset=utf-8>\n<title>Short</title>\n<h1>Short lines</h1>\n"
         b"<p>Real text, so the\ncapture clears the\nblank floor.</p>\n")

_HITS = {}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=()):
        self.send_response(code)
        if code != 204:
            self.send_header("Content-Type", ctype)
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/page.html":
            return self._send(200, PAGE)
        if path == "/dl.html":
            return self._send(200, DL_PAGE)
        if path == "/doc.pdf":
            return self._send(200, PDF, "application/pdf")
        if path == "/slow-pdf":
            time.sleep(0.4)
            return self._send(200, PDF, "application/pdf")
        if path == "/attach":
            return self._send(200, b"a,b\n1,2\n", "application/octet-stream",
                              [("Content-Disposition", 'attachment; filename="report.csv"')])
        if path == "/attach.html":
            return self._send(200, b"<html><body>an attached html file</body></html>",
                              "text/html",
                              [("Content-Disposition", 'attachment; filename="page.html"')])
        if path == "/nocontent":
            return self._send(204)
        if path == "/redir-pdf":
            return self._send(302, b"", "text/plain", [("Location", "/doc.pdf")])
        if path == "/flaky":
            # A page for the first `pages` requests (default 1) per full path-and-query
            # and a PDF after: the shape of a server that answers a bounce's, or a
            # sign-in's, return trip differently. iris's preflight GET carries no query
            # string, so it never spends one of these.
            key = self.path
            _HITS[key] = _HITS.get(key, 0) + 1
            pages = 1
            for part in (self.path.split("?", 1) + [""])[1].split("&"):
                if part.startswith("pages="):
                    pages = int(part[6:])
            if _HITS[key] <= pages:
                return self._send(200, PAGE)
            return self._send(200, PDF, "application/pdf")
        if path == "/js-redirect":
            return self._send(200, b"<!doctype html><title>hop</title>"
                                   b"<script>location.replace('/page.html')</script>")
        if path == "/links.html":
            # P6-11: a page whose links are every scheme a crawl must NOT follow, beside one it may.
            return self._send(200, b"<!doctype html><meta charset=utf-8><title>links</title>"
                                   b"<h1>Links</h1><p>One honest link and four that must not be followed.</p>"
                                   b"<a href='/ok'>ok</a> <a href='file:///etc/hostname'>file</a> "
                                   b"<a href='javascript:void(0)'>js</a> "
                                   b"<a href='view-source:http://127.0.0.1/'>vs</a> "
                                   b"<a href='chrome://version'>chrome</a> "
                                   b"<a href='//example.invalid/x'>other origin</a>")
        if path == "/ok":
            return self._send(200, PAGE)
        if path == "/short":
            return self._send(200, SHORT)
        if path == "/redir-file":
            return self._send(302, b"", "text/plain", [("Location", "file:///etc/hostname")])
        if path == "/text.txt":
            return self._send(200, b"plain text body\n", "text/plain")
        return self._send(404, b"not found", "text/plain")


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fixture_dump
    import fixture_life
    fixture_life.exit_with_parent([sys.argv[1], sys.argv[1] + ".tmp"])
    srv = HTTPServer(("127.0.0.1", 0), fixture_dump.wrap(_Handler, "nodoc"))
    tmp = sys.argv[1] + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(str(srv.server_address[1]))
    os.replace(tmp, sys.argv[1])
    srv.serve_forever()


class NoDocServer:
    """The fixture server as its own process. `with NoDocServer() as s: s.url("/doc.pdf")`."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="iris-nodoc-fixture-")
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
        raise RuntimeError("the nodoc fixture server never came up")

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


def closed_port():
    """A port nothing listens on (bound, read, released), for a refused connection."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


if __name__ == "__main__":
    main()
