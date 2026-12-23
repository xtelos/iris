"""A fixture server driven by a JSON spec: path -> response (P8-08).

Run as `python3 conformance/servers/pages_fixture.py <portfile> <spec.json>`. It binds 127.0.0.1 on an ephemeral port,
writes the port to <portfile> (atomically; never a pipe, see `conformance/servers/fixture_proc.py`) and serves until
killed. It is what every in-process `BaseHTTPRequestHandler` of the old suite became: the parameters a test
used to close over travel in the spec, never as Python objects, so any process can serve the same page.

Spec keys (all but `routes` optional):
  fixture     the name the dump mode files this server's bytes under
  routes      {path: R}: the path is matched with its query string removed
  default     R for a path that no route names (absent: a 404 with `Content-Length: 0`)
  port        a fixed loopback port to bind instead of an ephemeral one, held on [::1] too, bound and never listening (C-36 rounds 3 and 4: a case that needs a shipped profile's own port answered, so its
              verdict does not depend on how this box treats a closed one). A port already held ends the server with the OS's error: never another port
  threading   true for a ThreadingHTTPServer (keep-alive clients), else a single-threaded HTTPServer
  protocol    the handler's `protocol_version` (default HTTP/1.0, the stdlib's)
  tls         {"cert": path, "key": path}: serve https with that certificate
  log         a file; one JSON line {"method", "path", "ua"} per request, written before the reply
An R is one of
  a response  {"status": 200, "content_type": "text/html" (null: none), "body": text | "body_b64": base64,
               "content_length": true (false: header not sent), "headers": [[name, value], ...],
               "declared_length": N (P8-12 batch 5: `Content-Length: N` with a body SHORTER than N, then the connection
               closes: a download that ends early, which Chrome reads as cancelled)}
              (`$FIXTURE_PORT` inside a header VALUE is this server's own port, expanded when the header is sent)
              sent exactly as the old handlers sent it: status, Content-Type, Content-Length, the extras
  {"nth": [R, ...], "counter": name}   the n-th time this node is reached (the last repeats)
  {"when": {"ua_contains": s} | {"ua_present": bool}, "then": R, "else": R}
Only GET is answered (the old handlers defined `do_GET` alone), so any other method is the stdlib's 501.
"""
import base64
import errno
import http.server
import json
import os
import socket
import ssl
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fixture_dump  # noqa: E402
import fixture_life  # noqa: E402

_counters = {}
_lock = threading.Lock()


def _resolve(node, headers, path_id):
    """Walk `nth` and `when` nodes down to a response dict."""
    while True:
        if "nth" in node:
            key = node.get("counter", path_id)
            with _lock:
                n = _counters.get(key, 0)
                _counters[key] = n + 1
            seq = node["nth"]
            node = seq[min(n, len(seq) - 1)]
        elif "when" in node:
            ua = headers.get("User-Agent")
            when = node["when"]
            if "ua_contains" in when:
                ok = when["ua_contains"] in (ua or "")
            else:
                ok = bool(ua) == bool(when["ua_present"])
            node = node["then"] if ok else node["else"]
        else:
            return node


def _body(resp):
    if "body_b64" in resp:
        return base64.b64decode(resp["body_b64"])
    return resp.get("body", "").encode()


def make_handler(spec):
    routes = spec.get("routes", {})
    default = spec.get("default", {"status": 404, "content_type": None, "body": ""})
    log = spec.get("log")

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = spec.get("protocol", "HTTP/1.0")

        def do_GET(self):
            path = self.path.split("?")[0]
            if log:
                line = json.dumps({"method": "GET", "path": self.path,
                                   "ua": self.headers.get("User-Agent")}) + "\n"
                fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
                try:
                    os.write(fd, line.encode())
                finally:
                    os.close(fd)
            node = routes.get(path)
            if node is None:
                node, path_id = default, "default"
            else:
                path_id = path
            resp = _resolve(node, self.headers, path_id)
            body = _body(resp)
            self.send_response(resp.get("status", 200))
            ctype = resp.get("content_type", "text/html")
            if ctype is not None:
                self.send_header("Content-Type", ctype)
            if resp.get("content_length", True):
                self.send_header("Content-Length", str(resp.get("declared_length", len(body))))
            for name, value in resp.get("headers", []):
                # P8-12 batch 3: `$FIXTURE_PORT` in a header value is this server's own port, so a redirect can name the same server under
                # another host name (`http://localhost:$FIXTURE_PORT/p`, another origin) before the port is known to the spec
                self.send_header(name, value.replace("$FIXTURE_PORT", str(self.server.server_address[1])))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, *a):
            pass

    return Handler


def hold_v6(port):
    """Bind (never listen on) [::1]:`port` for the life of the process, so a connect there is refused at once and no stranger can take it. Where the box has no
    IPv6 loopback there is nothing to hold (None); a port a stranger already holds there ends the server with the OS's error, never another port."""
    sock = socket.socket(socket.AF_INET6)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("::1", port))
    except OSError as e:
        sock.close()
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return None
        raise
    return sock


def main():
    portfile, specfile = sys.argv[1], sys.argv[2]
    cleanup = [portfile, portfile + ".tmp", specfile]
    fixture_life.exit_with_parent(cleanup)
    with open(specfile) as fh:
        spec = json.load(fh)
    cleanup.append(spec.get("log"))
    handler = fixture_dump.wrap(make_handler(spec), spec.get("fixture", "pages"))
    cls = http.server.ThreadingHTTPServer if spec.get("threading") else http.server.HTTPServer
    # a fixed port is held on ::1 as well (round 4): Chrome resolves `localhost` to ::1 first, and a stranger there would answer the case's page
    hold6 = hold_v6(spec["port"]) if spec.get("port") else None
    srv = cls(("127.0.0.1", spec.get("port", 0)), handler)
    if spec.get("tls"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(spec["tls"]["cert"], spec["tls"]["key"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    tmp = portfile + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(str(srv.server_address[1]))
    os.replace(tmp, portfile)
    srv.serve_forever()


if __name__ == "__main__":
    main()
