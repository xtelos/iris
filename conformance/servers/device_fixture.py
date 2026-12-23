"""A fixture server for the device tests (P6-28), and a handle for it.

Run as `python3 conformance/servers/device_fixture.py <portfile>` it binds 127.0.0.1 on an ephemeral port, writes the
port to <portfile> (never to a pipe: a pipe in the test process can land on fd 3 or 4 and `Browser.start`
refuses) and serves until killed. `DeviceServer` starts it as its OWN process and kills that pid, never a
name match, and never as an in-process server (that takes an fd the browser's pipe needs).

  /responsive  `<meta viewport>`, four 60px boxes in a row at the top: `srv` is purple when the SERVER saw a
               mobile user agent and olive otherwise, `mq` is cyan under `(max-width: 600px)` and red above,
               `touch` is magenta under `(hover: none) and (pointer: coarse)` and grey otherwise, `wide` is
               green at 700px and above
  /plain       NO viewport meta: a 100px red box at the top left and a 120x60 button at (20, 300) that counts
               its clicks in `window.__clicks`
  /fetch       fetches /echo.json after load and keeps the answer in `window.__echo` (a sub-request's headers)
  /echo.json   the request's own headers as JSON (user-agent and the three client hints)
  /hover       the plain `.m:hover .d` rule and a `@media (hover: hover)` rule (the hover gate's two cases)
  /contrast    `?meta=1` carries a viewport meta (layout = the device's width), `?meta=0` (the default) none (a
               980px layout shown scaled to fit). A black bold heading wide enough to be read at any scale,
               and `#lo`, #999 on white (2.85:1, below WCAG AA) at CSS x 500 (no meta) or x 20 (meta), and `#lo2`, the same
               colour far down the page (CSS y 1200, or 600 with a meta) so a wrong HEIGHT scale loses it too
  /wide        no viewport meta, a 1500px wide box: the layout is wider than the 980 default, so the page
               is scaled further down to fit it
  /diff/<name> one page of the differential harness's battery (`conformance/servers/device_pages.py`)
  /resizeask   a page that ASKS (`confirm`) the first time its window is resized, and keeps the answer in
               `window.__asked` (P7-26: a per-call viewport that opens a dialog mid-call); its `go` button
               records the width the click ran at in `window.__w` (round 2: a batch that answers, then clicks)
  /reactive    P7-26 round 2: the whole viewport is red below 500 px wide and green above, decided at load AND
               `?ms=N` (default 150) after every resize, by a timer, the way a debounced resize handler is
  /loadonly    the same colours, decided ONCE, at load (no resize listener): a page a resize cannot change
  /pulse       a hue that steps every 20 ms through 360 states, forever: a page that never holds still
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

_TEXT = "<p style='margin:80px 8px 0'>Real text, so the capture clears the blank floor.</p>"

_RESPONSIVE = """<!doctype html><html><head><meta charset=utf-8><title>responsive</title>
<meta name=viewport content="width=device-width, initial-scale=1">
<style>
body{margin:0;font:16px sans-serif}
.b{position:absolute;top:0;width:60px;height:60px}
#srv{left:0}.srv-mobile{background:#800080}.srv-desktop{background:#808000}
#mq{left:60px;background:#f00}#touch{left:120px;background:#888}#wide{left:180px;background:#888}
@media (max-width:600px){#mq{background:#0ff}}
@media (hover:none) and (pointer:coarse){#touch{background:#f0f}}
@media (min-width:700px){#wide{background:#0a0}}
</style></head><body>
<div class="b %(cls)s" id=srv></div><div class=b id=mq></div><div class=b id=touch></div><div class=b id=wide></div>
""" + _TEXT + "</body></html>"

_PLAIN = """<!doctype html><html><head><meta charset=utf-8><title>plain</title>
<style>
body{margin:0;font:16px sans-serif}
#red{position:absolute;left:0;top:0;width:100px;height:100px;background:#f00}
#b{position:absolute;left:20px;top:300px;width:120px;height:60px;background:#06c}
</style></head><body><div id=red></div>
<div id=b onclick="window.__clicks=(window.__clicks||0)+1"></div>
""" + _TEXT + "</body></html>"

_RESIZEASK = ("<!doctype html><meta charset=utf-8><title>resizeask</title>" + _TEXT +
              "<script>window.__asked=null;addEventListener('resize',function(){"
              "if(window.__asked===null){window.__asked='asking';window.__asked=confirm('resized?')}})</script>"
              "<button id=go onclick=\"window.__w=innerWidth\">go</button>")

_COLOURS = ("<!doctype html><meta charset=utf-8><title>%(title)s</title>"
            "<style>html,body{margin:0}#c{position:fixed;left:0;top:0;right:0;bottom:0}</style>"
            "<div id=c></div>" + _TEXT + "<script>%(js)s</script>")

_REACTIVE_JS = ("var c=document.getElementById('c');function paint(){c.style.background=innerWidth<500?'#f00':'#0a0'}"
                "paint();addEventListener('resize',function(){setTimeout(paint,%(ms)d)})")
_LOADONLY_JS = ("var c=document.getElementById('c');c.style.background=innerWidth<=400?'#f00':'#0a0'")
_PULSE_JS = ("var c=document.getElementById('c'),n=0;setInterval(function(){c.style.background="
             "'hsl('+((n++*47)%360)+',80%,50%)'},20)")

_FETCH = ("<!doctype html><meta charset=utf-8><title>fetch</title>" + _TEXT +
          "<script>window.__echo=null;fetch('/echo.json').then(function(r){return r.json()})"
          ".then(function(j){window.__echo=j})</script>")

_HOVER = """<!doctype html><html><head><meta charset=utf-8><title>hover</title>
<meta name=viewport content="width=device-width, initial-scale=1">
<style>
body{margin:0;font:16px sans-serif}
.m{position:absolute;left:20px;top:20px;width:120px;height:40px;background:#ccc}
.d{display:none;width:100px;height:30px;background:#06c}
.m:hover .d{display:block}
.n{position:absolute;left:20px;top:100px;width:120px;height:40px;background:#ccc}
.e{display:none;width:100px;height:30px;background:#c60}
@media (hover:hover){.n:hover .e{display:block}}
</style></head><body>
<div class=m id=m>menu<div class=d id=d>dropdown</div></div>
<div class=n id=n>fancy<div class=e id=e>mouse-only</div></div>
""" + _TEXT + "</body></html>"

_CONTRAST = """<!doctype html><html><head><meta charset=utf-8><title>contrast</title>%(meta)s
<style>
html,body{margin:0;overflow:hidden}
body{font:20px sans-serif;background:#fff;color:#000}
h1{position:absolute;left:0;top:0;margin:0;width:%(hw)dpx;font:bold 40px sans-serif;line-height:50px;white-space:nowrap;overflow:hidden}
#lo,#lo2{position:absolute;color:#999;width:%(w)dpx}
#lo{left:%(x)dpx;top:200px}
#lo2{left:20px;top:%(y)dpx}
</style></head><body>
<h1>WWWWWWWWWW</h1>
<div id=lo>Low contrast grey text</div>
<div id=lo2>Low contrast grey text, lower down</div>
</body></html>"""

_WIDE = """<!doctype html><html><head><meta charset=utf-8><title>wide</title>
<style>
body{margin:0;font:16px sans-serif}
#w{position:absolute;left:0;top:0;width:1500px;height:100px;background:#f00}
#t{position:absolute;left:0;top:200px;width:300px;color:#000}
</style></head><body><div id=w></div><div id=t>Real text on a wide page.</div></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body, ctype="text/html; charset=utf-8", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        ua = self.headers.get("User-Agent", "")
        if path == "/responsive":
            mobile = re.search(r"Mobile|iPhone|Android", ua) is not None
            return self._send(_RESPONSIVE % {"cls": "srv-mobile" if mobile else "srv-desktop"})
        if path == "/plain":
            return self._send(_PLAIN)
        if path == "/fetch":
            return self._send(_FETCH)
        if path == "/resizeask":
            return self._send(_RESIZEASK)
        if path == "/hover":
            return self._send(_HOVER)
        if path == "/reactive":
            ms = re.search(r"ms=(\d+)", query)
            return self._send(_COLOURS % {"title": "reactive", "js": _REACTIVE_JS % {"ms": int(ms.group(1)) if ms else 150}})
        if path == "/loadonly":
            return self._send(_COLOURS % {"title": "loadonly", "js": _LOADONLY_JS})
        if path == "/pulse":
            return self._send(_COLOURS % {"title": "pulse", "js": _PULSE_JS})
        if path == "/contrast":
            if "meta=1" in query:
                return self._send(_CONTRAST % {
                    "meta": '<meta name=viewport content="width=device-width, initial-scale=1">',
                    "hw": 340, "x": 20, "w": 300, "y": 600})
            return self._send(_CONTRAST % {"meta": "", "hw": 900, "x": 500, "w": 380, "y": 1200})
        if path == "/wide":
            return self._send(_WIDE)
        if path.startswith("/diff/"):
            page = _diff_pages().get(path[len("/diff/"):])
            return self._send(page["html"]) if page else self._send("not found", code=404)
        if path == "/echo.json":
            return self._send(json.dumps({
                "ua": ua, "mobile": self.headers.get("Sec-CH-UA-Mobile"),
                "platform": self.headers.get("Sec-CH-UA-Platform"), "brands": self.headers.get("Sec-CH-UA")}),
                "application/json")
        return self._send("not found", code=404)


def _diff_pages():
    """The differential harness's page battery (`conformance/servers/device_pages.py`), imported lazily from this directory."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import device_pages
    return device_pages.PAGES


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fixture_dump
    import fixture_life
    fixture_life.exit_with_parent([sys.argv[1], sys.argv[1] + ".tmp"])
    srv = HTTPServer(("127.0.0.1", 0), fixture_dump.wrap(_Handler, "device"))
    with open(sys.argv[1], "w") as fh:
        fh.write(str(srv.server_address[1]))
    srv.serve_forever()


class DeviceServer:
    """The fixture server as its own process. `s = DeviceServer(); s.url("/responsive"); s.close()`."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="iris-device-fixture-")
        self.portfile = os.path.join(self.dir, "port")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), self.portfile],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.port = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if os.path.exists(self.portfile):
                with open(self.portfile) as fh:
                    text = fh.read()
                if text:
                    self.port = int(text)
                    try:
                        with socket.create_connection(("127.0.0.1", self.port), 0.2):
                            return
                    except OSError:
                        pass
            time.sleep(0.05)
        self.close()
        raise RuntimeError("the device fixture server never came up")

    def url(self, path="/"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        shutil.rmtree(self.dir, ignore_errors=True)


if __name__ == "__main__":
    main()
