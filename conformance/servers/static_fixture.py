"""A static file fixture server: `python3 -m http.server`, as a script that honours the dump mode (P8-08).

Run as `python3 conformance/servers/static_fixture.py <port> [--bind ADDR] [--directory DIR] [--portfile FILE]
[--cors] [--override PATH=STATUS:BODY]...`, the argv of `python3 -m http.server` (the stdlib's own
behaviour: a threading server, `HTTP/1.0`, the directory defaulting to the working directory, dual stack
when no bind address names a family, a request log line on stderr) plus the extras some tests need:

  --portfile FILE   write the port (atomically) once bound; a port of 0 picks an ephemeral one
  --cors            add `Access-Control-Allow-Origin: *` to every response (a web font is fetched in
                    `cors` mode, so a CDN stand-in has to send it)
  --override P=S:B  answer GET P with status S and body B (no Content-Length, like the old inline
                    handler of `test_netwatch`) instead of the file

Every response goes through `fixture_dump.wrap`, so `IRIS_FIXTURE_DUMP` records what was served.
"""
import argparse
import contextlib
import http.server
import os
import socket
import sys
from functools import partial

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixture_dump  # noqa: E402
import fixture_life  # noqa: E402


class _DualStack(http.server.ThreadingHTTPServer):
    def server_bind(self):
        with contextlib.suppress(Exception):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        return super().server_bind()


def make_handler(cors, overrides):
    class Handler(http.server.SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def end_headers(self):
            if cors:
                self.send_header("Access-Control-Allow-Origin", "*")
            super().end_headers()

        def do_GET(self):
            for prefix, (status, body) in overrides.items():
                if self.path.startswith(prefix):
                    self.send_response(status)
                    self.end_headers()
                    self.wfile.write(body)
                    return
            return super().do_GET()

    return Handler


def main(argv=None):
    cleanup = []
    fixture_life.exit_with_parent(cleanup)
    ap = argparse.ArgumentParser()
    ap.add_argument("port", default=8000, type=int, nargs="?")
    ap.add_argument("--bind", "-b", metavar="ADDRESS")
    ap.add_argument("--directory", "-d", default=os.getcwd())
    ap.add_argument("--portfile")
    ap.add_argument("--cors", action="store_true")
    ap.add_argument("--override", action="append", default=[])
    args = ap.parse_args(argv)
    if args.portfile:
        cleanup.extend([args.portfile, args.portfile + ".tmp"])
    overrides = {}
    for item in args.override:
        path, _, rest = item.partition("=")
        status, _, body = rest.partition(":")
        overrides[path] = (int(status), body.encode())
    infos = socket.getaddrinfo(args.bind, args.port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    family, _, _, _, addr = next(iter(infos))
    _DualStack.address_family = family
    handler = fixture_dump.wrap(make_handler(args.cors, overrides), "static")
    with _DualStack(addr, partial(handler, directory=args.directory)) as httpd:
        if args.portfile:
            tmp = args.portfile + ".tmp"
            with open(tmp, "w") as fh:
                fh.write(str(httpd.server_address[1]))
            os.replace(tmp, args.portfile)
        host, port = httpd.socket.getsockname()[:2]
        print("Serving HTTP on %s port %s (http://%s:%s/) ..." % (host, port, host, port), flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
