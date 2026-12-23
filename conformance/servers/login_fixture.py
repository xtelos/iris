"""The login app of `tests/test_signin.py`, as a fixture server of its own (P8-08).

Run as `python3 conformance/servers/login_fixture.py <portfile> <params.json>`. The pages and the credential come in the
params file (the test module owns its HTML), the behaviour lives here:

  params  {"user", "password", "mode": "working" | "half", "noisy_signin", "lands_elsewhere", "bad_asset",
           "log": a file that gets one JSON line per POST and per session granted (how a test reads state),
           "pages": {"sign_in": "...%s...", "app": "...", "dashboard": "...", "app_with_bad_asset": "..."}}

`sign_in` holds one `%s` (a noise script, or the half-login error paragraph). It is a THREADING server on
purpose: with HTTP/1.1 keep-alive a single-threaded server blocks on the browser's held connection and the
capture hangs. State (the set of signed-in sessions) lives in this process; it is never shared.
"""
import http.server
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixture_dump  # noqa: E402
import fixture_life  # noqa: E402


def make_handler(params):
    pages = params["pages"]
    mode = params.get("mode", "working")
    sessions = set()
    log = params.get("log")

    def note(**event):
        """One JSON line per event in the params' `log` file: how a test reads this process's state."""
        if log:
            fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, (json.dumps(event) + "\n").encode())
            finally:
                os.close(fd)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, body, cookie=None):
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if cookie:
                self.send_header("Set-Cookie", "sid=%s; Path=/" % cookie)
            self.end_headers()
            self.wfile.write(raw)

        def _authed(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sid" and value in sessions:
                    return True
            return False

        def do_GET(self):
            if self.path.startswith("/missing.css"):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self._authed():
                self._send(pages["app_with_bad_asset"] if params.get("bad_asset") else pages["app"])
                return
            noise = ("<script>console.error('sign-in bootstrap failed')</script>"
                     if params.get("noisy_signin") else "")
            self._send(pages["sign_in"] % noise)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            form = urllib.parse.parse_qs(self.rfile.read(n).decode())
            ok = (form.get("user", [""])[0] == params["user"]
                  and form.get("pass", [""])[0] == params["password"])
            note(event="post", path=self.path, ok=ok)
            if ok and mode == "working":
                sessions.add("s1")
                note(event="session", sid="s1")
                if params.get("bad_asset"):
                    # Redirect BACK to "/": the login ends on the same path as the target, so the trip
                    # to "/#route" is a genuine same-document navigation.
                    self.send_response(303)
                    self.send_header("Location", "/")
                    self.send_header("Set-Cookie", "sid=s1; Path=/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if params.get("lands_elsewhere"):
                    self._send(pages["dashboard"], cookie="s1")
                    return
                self._send(pages["app"], cookie="s1")
                return
            self._send(pages["sign_in"] % ("<p>Your session could not be established. "
                                           "Please try again.</p>"))

        def log_message(self, *args):
            pass

    return Handler


def main():
    portfile, paramfile = sys.argv[1], sys.argv[2]
    cleanup = [portfile, portfile + ".tmp", paramfile]
    fixture_life.exit_with_parent(cleanup)
    with open(paramfile) as fh:
        params = json.load(fh)
    cleanup.append(params.get("log"))
    handler = fixture_dump.wrap(make_handler(params), "login")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    tmp = portfile + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(str(srv.server_address[1]))
    os.replace(tmp, portfile)
    srv.serve_forever()


if __name__ == "__main__":
    main()
