"""A fixture server for the pages that OPEN POPUPS and START DOWNLOADS (P7-28), and a handle for it.

Run as `python3 conformance/servers/popup_fixture.py <portfile>` it binds 127.0.0.1 on an ephemeral port, writes the
port to <portfile> (never to a pipe: a pipe in the test process can land on fd 3 or 4 and
`Browser.start` refuses), and serves until killed. `PopupServer` starts it as its OWN process, records
the pid, and kills that pid (never a name match). It is never an in-process `TCPServer`: that takes
an fd the browser's pipe needs. Threaded, so `/hang` can stall one request without stalling the rest.

Routes:

  /opener.html     links and buttons: a `target=_blank` link, a same-tab link, a `noopener` link, a
                   `window.open` button (plain and `noopener`), a button opening a popup that opens a
                   popup, a 20-popup loop, a popup that never finishes loading, popups to
                   `javascript:` / `file:` / `chrome:`, a popup that is a download, a hostile popup
  /target.html     the popup (and same-tab) target, titled "Popup target"
  /nest.html       a page whose script opens /target.html (a popup that opens a popup)
  /bomb.html       `?d=0`: a page whose script opens 300 popups of `?d=1` (a popup that opens many)
  /hang            a response that never finishes (30 s)
  /hang-silent     a request that is accepted and never answered at all (30 s)
  /attach          application/octet-stream, Content-Disposition: attachment; filename="report.csv"
  /attach-evil     the same, filename="../../evil.sh"
  /hostile.html    a page whose title is markup and escape sequences

P7-29 adds the download and tab routes (query strings: `size` bytes, `name` the filename, `ctype`):

  /dl              `size` bytes of a deterministic pattern, `Content-Disposition: attachment; filename=name`
  /dl-star         the same, with the name sent as RFC 5987 `filename*=UTF-8''<raw query value>` (so a
                   percent-encoded NUL, bidi mark or newline reaches Chrome, which header syntax forbids raw)
  /dl-stream       `mb` MiB in 64 KiB chunks, `ms` milliseconds apart (a slow body, so a cap is hit mid-stream)
  /dl-hang         1 KiB, then silence for 30 s (a download still running when the session closes)
  /dl-script       a shell script that would `touch` the `marker` path if anything ever ran it
  /slow            `ms` milliseconds, then "ok" (a request that is in flight for a while)
  /slow-tab.html   a page whose response is held `ms` milliseconds (a tab that is still loading when asked for)
  /downloads.html  links: a same-tab download, a `download=` attribute anchor, a popup that is a download
  /tab.html        the tab page: titled "Tab <n>" with a button that changes its own title
  /tabs.html       two `target=_blank` links to /tab.html (n=1, n=2), a twenty-popup button, a blob popup

P6-32 S5 adds three full-window ANIMATED pages for a live take's tab switch (each is one colour, so a decoded frame says which page it
shows, and each animates, so frames keep coming): /s5/a.html (red; a link that opens B in a new tab, a "Note" box and a "Password" box
whose values are ECHOED large, the password's in cyan on black), /s5/b.html (blue; the same two boxes and echoes, and a same-tab link
to C), /s5/c.html (green; a link back to B). Below 700 CSS pixels wide every one turns solid GREEN (a media query), so a frame of a
narrow viewport stretched into a wide film would show as green on a red film.

P6-32 S5 REVIEW ROUND adds the /k/ pages, the shapes of the two leaks the security-auditor found in the sticky shield. Each is a full-window
animated page with ONE large cyan-on-black text box, `aria-label="API key"` (iris's vocabulary calls it a credential; it is a plain
text box, so it shows its own value and a history restore puts the value back): /k/a.html (red; opens /k/b.html, /k/r.html and
/k/jump.html in new tabs), /k/b.html (blue; a same-tab link and a button that navigates, `location.href`), /k/r.html (blue; reloads
ITSELF 2.5 s after it first loads), /k/jump.html (blue; navigates itself 2.5 s after it first loads), /k/c.html (green), and the
single-tab pair /k/h1.html (red; the key box and a same-tab link to /k/h2.html) and /k/h2.html (blue; "Go back" calls `history.back()`,
"Go forward" `history.forward()`).

P6-32 S5 ROUND 3 adds the /n1 pages, the shapes of the leak the re-audit found (N1: a tab that goes BACK while another tab is filmed): the key
box page /n1/a.html (red; a "Save" link to /n1/saved.html, an "Open docs" link that opens /k/b.html in a new tab), /n1/saved.html (green;
a link that opens /k/b.html in a new tab, and NOTHING else: the plain control), /n1/timer.html (red; a "Save" link to /n1/saved-timer.html),
/n1/saved-timer.html (green; calls `history.back()` on its own 4 s after it loads), /n1/popup.html (red; a "Save" link to /n1/saved-popup.html),
/n1/saved-popup.html (green; an "Open help" button that opens /n1/help.html), /n1/help.html (blue; "Back to settings" calls
`opener.history.back()`), and /n1/fresh.html (green; "Go on" is a same-tab link to /n1/after.html, which is blue and has an "Open docs" link).
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

OPENER = b"""<!doctype html><meta charset=utf-8><title>Opener</title>
<style>body{font-family:sans-serif;margin:24px} a,button{display:inline-block;margin:6px;padding:6px}</style>
<h1>Opener</h1>
<p>
<a id=blank target=_blank href="/target.html">Open in a new tab</a>
<a id=same href="/target.html">Same tab</a>
<a id=noopener target=_blank rel=noopener href="/target.html">New tab, noopener</a>
<a id=dl target=_blank href="/attach">Download in a new tab</a>
<a id=evil target=_blank href="/hostile.html">Hostile popup</a>
<a id=evildl target=_blank href="/attach-evil">Download with a path in its name</a>
<span id=off style="cursor:pointer;padding:8px;border:1px solid #888" onclick="window.open('/target.html')">Off tree opener</span>
</p>
<p>
<button id=winopen onclick="window.open('/target.html')">window.open</button>
<button id=winopen-noopener onclick="window.open('/target.html','_blank','noopener')">window.open noopener</button>
<button id=nested onclick="window.open('/nest.html')">Nested</button>
<button id=loop onclick="for (var i = 0; i < 20; i++) window.open('/target.html?i=' + i)">Twenty</button>
<button id=hang onclick="window.open('/hang')">Never loads</button>
<button id=silent onclick="window.open('/hang-silent')">Never answers</button>
<button id=blob onclick="window.open(window.URL.createObjectURL(new Blob(['<title>BLOBMARK</title><h1>BLOBMARK</h1>'],{type:'text/html'})))">Blob</button>
<button id=timer onclick="setTimeout(function(){window.open('/target.html?late=1')}, 150)">Opens later</button>
<button id=js onclick="window.open('javascript:document.title=1')">javascript</button>
<button id=file onclick="window.open('file:///etc/hostname')">file</button>
<button id=chrome onclick="window.open('chrome://version')">chrome</button>
<button id=selfclose onclick="window.open('/selfclose.html')">Self-closing</button>
<button id=plain onclick="document.title='clicked'">Plain</button>
<button id=bomb onclick="window.open('/bomb.html?d=0')">Bomb</button>
<button id=threehundred onclick="for (var i = 0; i < 300; i++) window.open('/target.html?i=' + i)">Three hundred</button>
<button id=confirmopen onclick="if (confirm('Open the report?')) window.open('/target.html?after=confirm')">Confirm then open</button>
</p>
"""

TARGET = (b"<!doctype html><meta charset=utf-8><title>Popup target</title>"
          b"<h1>Popup target</h1><p>The page a link opened.</p>")

NEST = (b"<!doctype html><meta charset=utf-8><title>Nest</title><h1>Nest</h1>"
        b"<script>window.open('/target.html?nested=1')</script>")

SELFCLOSE = (b"<!doctype html><meta charset=utf-8><title>Self closing</title>"
             b"<script>window.close()</script>")

HOSTILE = ("<!doctype html><meta charset=utf-8><title>EVIL \x1b[31mred\x1b[0m"
           "<img src=x onerror=alert(1)> ‮\u0007done</title><h1>Hostile</h1>").encode()


TABS = b"""<!doctype html><meta charset=utf-8><title>Tabs</title>
<h1>Tabs</h1>
<p>
<a id=t1 target=_blank href="/tab.html?n=1">Open tab one</a>
<a id=t2 target=_blank href="/tab.html?n=2">Open tab two</a>
<a id=slowtab target=_blank href="/slow-tab.html?ms=1500">Open slow tab</a>
<a id=stucktab target=_blank href="/slow-tab.html?ms=20000">Open stuck tab</a>
<a id=hangtab target=_blank href="/hang">Open hanging tab</a>
<button id=many onclick="for (var i = 0; i < 20; i++) window.open('/tab.html?n=' + (100 + i))">Twenty tabs</button>
<button id=blob onclick="window.open(window.URL.createObjectURL(new Blob(['<title>BLOBMARK</title>'],{type:'text/html'})))">Blob</button>
<button id=file onclick="window.open('file:///etc/hostname')">file</button>
<button id=later onclick="setTimeout(function(){window.open('/tab.html?n=77')}, 150)">Later</button>
<button id=confirm onclick="confirm('really?')">Confirm</button>
<button id=here onclick="document.title='clicked here'">Plain</button>
<a id=throwtab target=_blank href="/throws.html">Open throwing tab</a>
<button id=lateerr onclick="setTimeout(function(){console.error('former late boom')}, 800)">Late error</button>
<button id=sized onclick="window.open('/tab.html?n=5', '_blank', 'width=400,height=300')">Sized popup</button>
<button id=dlg-confirm onclick="window.open('/dlg.html?kind=confirm')">Confirm tab</button>
<button id=dlg-alert onclick="window.open('/dlg.html?kind=alert')">Alert tab</button>
<button id=dlg-prompt onclick="window.open('/dlg.html?kind=prompt')">Prompt tab</button>
<button id=dlg-late onclick="window.open('/dlg.html?kind=late')">Late confirm tab</button>
<button id=dlg-unload onclick="window.open('/dlg.html?kind=unload')">Unload tab</button>
<button id=dlg-errconfirm onclick="window.open('/dlg.html?kind=errconfirm')">Error confirm tab</button>
<button id=spam onclick="window.__k = 0; window.__spam = setInterval(function(){ window.__k++; window.open('/tab.html?n=' + window.__k) }, 10)">Spam popups</button>
<button id=pwpopup onclick="window.open('/echo.html?q=' + encodeURIComponent(document.getElementById('pw').value))">Echo popup</button>
<button id=dlg-echo onclick="window.open('/dlg.html?kind=confirm&m=' + encodeURIComponent('really ' + document.getElementById('pw').value + '?'))">Echo confirm tab</button>
<label>Password <input id=pw type=password aria-label="Password"></label>
</p>
"""

#: A page that writes 20 MiB into IndexedDB (a Blob) and into the Cache API, and says what happened on
#: `window.__storage`. Chrome writes both through its own child processes, so this is what a per-file size
#: limit inherited by those children breaks (P7-29 review, round 2).
STORAGE = b"""<!doctype html><meta charset=utf-8><title>Storage</title>
<h1>Storage</h1>
<script>
window.storageRun = async function () {
  var out = {};
  var big = new Uint8Array(20 * 1024 * 1024);
  try {
    var db = await new Promise(function (res, rej) {
      var r = indexedDB.open('iris-p729', 1);
      r.onupgradeneeded = function () { r.result.createObjectStore('s'); };
      r.onsuccess = function () { res(r.result); };
      r.onerror = function () { rej(r.error); };
    });
    await new Promise(function (res, rej) {
      var tx = db.transaction('s', 'readwrite');
      tx.objectStore('s').put(new Blob([big]), 'k');
      tx.oncomplete = res;
      tx.onabort = function () { rej(tx.error); };
      tx.onerror = function () { rej(tx.error); };
    });
    out.idb = 'ok';
  } catch (e) { out.idb = 'err ' + e.name + ' ' + e.message; }
  try {
    var c = await caches.open('iris-p729');
    await c.put('/stored', new Response(big));
    var hit = await c.match('/stored');
    out.cache = 'ok ' + (await hit.arrayBuffer()).byteLength;
  } catch (e) { out.cache = 'err ' + e.name + ' ' + e.message; }
  window.__storage = out;
};
</script>
"""

DOWNLOADS = b"""<!doctype html><meta charset=utf-8><title>Downloads</title>
<h1>Downloads</h1>
<p>
<a id=small href="/dl?size=1024&name=report.csv">Small</a>
<a id=evil href="/dl?size=1024&name=../../evil.sh">Evil name</a>
<a id=attr href="/dl?size=64&name=ignored.bin" download="from-attr.txt">Attribute</a>
<a id=popup target=_blank href="/dl?size=2048&name=popup.csv">Popup download</a>
<a id=big href="/dl-stream?mb=30&ms=2">Thirty MiB</a>
<a id=hang href="/dl-hang">Hangs</a>
<a id=same1 href="/dl?size=100&name=same.txt">Same name</a>
<a id=unknown href="/dl-stream?mb=12&known=0&ms=2">Unknown length</a>
<a id=fastunk href="/dl-stream?mb=60&known=0&ms=0">Fast unknown</a>
<a id=fastknown href="/dl-stream?mb=60&known=1&ms=0">Fast known</a>
<a id=script href="/dl-script?name=run.sh">Script</a>
</p>
<p>
<label>Password <input id=pw type=password aria-label="Password"></label>
<button id=pwname onclick="location.href='/dl?size=10&name=' + encodeURIComponent(document.getElementById('pw').value) + '.csv'">Pw in name</button>
<button id=pwurl onclick="location.href='/dl?size=10&name=ok.csv&token=' + encodeURIComponent(document.getElementById('pw').value)">Pw in url</button>
<button id=hex1 onclick="location.href='/dl?size=10&name=deadbee'">Hex seven</button>
<button id=timer-unknown onclick="setTimeout(function(){location.href='/dl-stream?mb=60&ms=0&known=0'}, 700)">Timer unknown</button>
<button id=timer-known onclick="setTimeout(function(){location.href='/dl-stream?mb=60&ms=0&known=1'}, 700)">Timer known</button>
<button id=timer-slow onclick="setTimeout(function(){location.href='/dl-stream?mb=60&ms=15&known=0'}, 300)">Timer slow</button>
<button id=many onclick="for (var i = 0; i < 20; i++) { var a = document.createElement('a'); a.href = '/dl?size=10&name=f' + i + '.txt'; a.download = ''; document.body.appendChild(a); a.click(); }">Twenty</button>
</p>
"""


def _s5_page(title, colour, extra):
    return ("""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><title>%s</title>
<style>body{margin:0;overflow:hidden;background:#000}canvas{display:block}
#t{position:fixed;top:8px;left:8px;color:#fff;font:30px sans-serif}
.row{position:fixed;top:56px;left:8px;font:22px sans-serif;color:#fff}
.row a,.row input,.row button{font-size:22px;margin:4px;padding:4px 8px}
@media (max-width:700px){body{background:#00a000}canvas{display:none}}
#v{position:fixed;left:0;top:130px;width:100%%;height:120px;line-height:120px;font-size:96px;color:#f0f;background:#000;white-space:nowrap;overflow:hidden}
#pv{position:fixed;left:0;top:260px;width:100%%;height:120px;line-height:120px;font-size:96px;color:#0ff;background:#000;white-space:nowrap;overflow:hidden}
</style><canvas id=c width=1280 height=800></canvas><div id=t>%s</div>
<div class=row>%s</div><div id=v></div><div id=pv></div>
<script>var g=document.getElementById('c').getContext('2d'),t=0;
(function f(){t++;g.fillStyle='hsl(%d,'+(70+Math.sin(t/20)*20)+'%%,'+(30+Math.sin(t/15)*6)+'%%)';g.fillRect(0,0,1280,800);requestAnimationFrame(f)})();
var n=document.getElementById('n'),pw=document.getElementById('pw');
if(n)n.oninput=function(e){document.getElementById('v').textContent=e.target.value};
if(pw)pw.oninput=function(e){document.getElementById('pv').textContent=e.target.value};
var rv=document.getElementById('reveal');if(rv)rv.onclick=function(){pw.type='text'};
</script>""" % (title, title, extra, colour)).encode()


_S5_BOXES = '<input id=n aria-label="Note"> <input id=pw type=password aria-label="Password"> <button id=reveal>Reveal</button>'
S5_A = _s5_page("S5 A", 0, '<a id=go target=_blank href="/s5/b.html">Open B</a> ' + _S5_BOXES)
S5_B = _s5_page("S5 B", 230, '<a id=goc href="/s5/c.html">Go C</a> ' + _S5_BOXES)
S5_C = _s5_page("S5 C", 120, '<a id=gob href="/s5/b.html">Back to B</a>')


def _k_page(title, colour, extra, key=False, script=""):
    box = ('<input id=key type=text aria-label="API key">' if key else "")
    return ("""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><title>%s</title>
<style>body{margin:0;overflow:hidden;background:#000}canvas{display:block}
#t{position:fixed;top:8px;left:8px;color:#fff;font:30px sans-serif}
.row{position:fixed;top:56px;left:8px;font:22px sans-serif;color:#fff}
.row a,.row button{font-size:22px;margin:4px;padding:4px 8px}
@media (max-width:700px){body{background:#00a000}canvas{display:none}}
#key{position:fixed;left:0;top:260px;width:100%%;height:120px;font-size:96px;color:#0ff;background:#000;border:0;outline:0}
</style><canvas id=c width=1280 height=800></canvas><div id=t>%s</div>
<div class=row>%s</div>%s
<script>var g=document.getElementById('c').getContext('2d'),t=0;
(function f(){t++;g.fillStyle='hsl(%d,'+(70+Math.sin(t/20)*20)+'%%,'+(30+Math.sin(t/15)*6)+'%%)';g.fillRect(0,0,1280,800);requestAnimationFrame(f)})();
%s
</script>""" % (title, title, extra, box, colour, script)).encode()


K_A = _k_page("K A", 0, '<a id=docs target=_blank href="/k/b.html">Open docs</a> <a id=status target=_blank href="/k/r.html">Open status</a> '
                        '<a id=jump target=_blank href="/k/jump.html">Open jump</a>', key=True)
K_B = _k_page("K B", 230, '<a id=next href="/k/c.html">Next page</a> <button id=go onclick="location.href=\'/k/c.html\'">Jump</button>')
K_R = _k_page("K R", 230, '<span>refreshes itself</span>',
              script="if(!sessionStorage.kr){sessionStorage.kr=1;setTimeout(function(){location.reload()},2500)}")
K_JUMP = _k_page("K JUMP", 230, '<span>navigates itself</span>',
                 script="if(!sessionStorage.kj){sessionStorage.kj=1;setTimeout(function(){location.href='/k/c.html'},2500)}")
K_C = _k_page("K C", 120, '<span>done</span>')
K_H1 = _k_page("K H1", 0, '<a id=docs href="/k/h2.html">Go docs</a>', key=True)
K_H2 = _k_page("K H2", 230, '<button id=back onclick="history.back()">Go back</button> <button id=fwd onclick="history.forward()">Go forward</button>')
N1_A = _k_page("N1 A", 0, '<a id=save href="/n1/saved.html">Save</a> <a id=docs target=_blank href="/k/b.html">Open docs</a>', key=True)
N1_SAVED = _k_page("N1 SAVED", 120, '<span>Saved.</span> <a id=docs target=_blank href="/k/b.html">Open docs</a>')
N1_TIMER = _k_page("N1 TIMER", 0, '<a id=save href="/n1/saved-timer.html">Save</a>', key=True)
N1_SAVED_TIMER = _k_page("N1 SAVED TIMER", 120, '<span>Saved. Returning...</span> <a id=docs target=_blank href="/k/b.html">Open docs</a>',
                         script="setTimeout(function(){history.back()},4000)")
N1_POPUP = _k_page("N1 POPUP", 0, '<a id=save href="/n1/saved-popup.html">Save</a>', key=True)
N1_SAVED_POPUP = _k_page("N1 SAVED POPUP", 120, '<button id=help onclick="window.open(\'/n1/help.html\')">Open help</button>')
N1_HELP = _k_page("N1 HELP", 230, '<button id=back onclick="opener.history.back()">Back to settings</button>')
N1_FRESH = _k_page("N1 FRESH", 0, '<a id=go href="/n1/after.html">Go on</a> <a id=docs target=_blank href="/k/b.html">Open docs</a>', key=True)
N1_AFTER = _k_page("N1 AFTER", 230, '<span>after</span> <a id=docs target=_blank href="/k/b.html">Open docs</a>')
N1_PAGES = {"/n1/a.html": N1_A, "/n1/saved.html": N1_SAVED, "/n1/timer.html": N1_TIMER, "/n1/saved-timer.html": N1_SAVED_TIMER,
            "/n1/popup.html": N1_POPUP, "/n1/saved-popup.html": N1_SAVED_POPUP, "/n1/help.html": N1_HELP,
            "/n1/fresh.html": N1_FRESH, "/n1/after.html": N1_AFTER}
K_PAGES = {"/k/a.html": K_A, "/k/b.html": K_B, "/k/r.html": K_R, "/k/jump.html": K_JUMP, "/k/c.html": K_C,
           "/k/h1.html": K_H1, "/k/h2.html": K_H2}
K_PAGES.update(N1_PAGES)


def pattern(size):
    """The deterministic bytes `/dl` sends, so a test can compute the sha256 it expects."""
    unit = b"iris-download-0123456789abcdef\n"
    return (unit * (size // len(unit) + 1))[:size]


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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/s5/a.html", "/s5/b.html", "/s5/c.html"):
            return self._send(200, {"/s5/a.html": S5_A, "/s5/b.html": S5_B, "/s5/c.html": S5_C}[path])
        if path in K_PAGES:
            return self._send(200, K_PAGES[path])
        if path == "/opener.html":
            return self._send(200, OPENER)
        if path == "/target.html":
            return self._send(200, TARGET)
        if path == "/nest.html":
            return self._send(200, NEST)
        if path == "/bomb.html":
            deep = "d=1" in self.path
            js = "" if deep else "for (var i = 0; i < 300; i++) window.open('/bomb.html?d=1&i=' + i);"
            return self._send(200, ("<!doctype html><title>bomb</title><script>%s</script>" % js).encode())
        if path == "/selfclose.html":
            return self._send(200, SELFCLOSE)
        if path == "/hostile.html":
            return self._send(200, HOSTILE)
        if path == "/attach":
            return self._send(200, b"a,b\n1,2\n", "application/octet-stream",
                              [("Content-Disposition", 'attachment; filename="report.csv"')])
        if path == "/attach-evil":
            return self._send(200, b"echo hi\n", "application/octet-stream",
                              [("Content-Disposition", 'attachment; filename="../../evil.sh"')])
        if path in ("/dl", "/dl-star"):
            q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            size = int(q.get("size", ["1024"])[0])
            name = q.get("name", ["file.bin"])[0]
            if path == "/dl":
                disp = 'attachment; filename="%s"' % name
            else:
                disp = "attachment; filename*=UTF-8''%s" % self.path.split("name=", 1)[1].split("&", 1)[0]
            return self._send(200, pattern(size), q.get("ctype", ["application/octet-stream"])[0],
                              [("Content-Disposition", disp)])
        if path == "/dl-stream":
            q = parse_qs(urlsplit(self.path).query)
            total = int(float(q.get("mb", ["30"])[0]) * 1024 * 1024)
            gap = float(q.get("ms", ["2"])[0]) / 1000.0
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="big.bin"')
            if q.get("known", ["1"])[0] == "1":
                self.send_header("Content-Length", str(total))
            self.send_header("Connection", "close")
            self.end_headers()
            chunk = b"\0" * 65536
            sent = 0
            try:
                while sent < total:
                    piece = chunk[:min(len(chunk), total - sent)]
                    self.wfile.write(piece)
                    sent += len(piece)
                    time.sleep(gap)
            except OSError:
                pass
            return
        if path == "/throws.html":
            return self._send(200, b"<!doctype html><meta charset=utf-8><title>Throws</title><h1>Throws</h1>"
                                   b"<script>console.error('LOADBOOM'); throw new Error('LOADTHROW')</script>")
        if path == "/echo.html":
            q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            return self._send(200, ("<!doctype html><meta charset=utf-8><title>%s</title><h1>echo</h1>"
                                    % q.replace("<", "")).encode())
        if path == "/dlg.html":
            # Each page reports the ANSWER it got to its opener (`window.open` without noopener keeps the link), so
            # a test can tell "held / closed, never answered" (the opener's title never changes) from "Chrome
            # answered it for the caller" (the title becomes `answered:<value>`).
            q = parse_qs(urlsplit(self.path).query)
            kind = q.get("kind", ["confirm"])[0]
            ask = json.dumps(q.get("m", ["LOADASK"])[0])
            tell = "try { window.opener.document.title = 'answered:' + %s } catch (e) {}"
            js = {"confirm": "var a = confirm(" + ask + "); " + tell % "a" + "; document.title = 'dlg-answered-' + a;",
                  "alert": "alert('LOADALERT'); " + tell % "'alert'" + "; document.title = 'dlg-after-alert';",
                  "prompt": "var a = prompt('LOADPROMPT', 'dflt'); " + tell % "a" + "; document.title = 'dlg-prompt-' + a;",
                  "late": "setTimeout(function(){ var a = confirm('LATEASK'); " + tell % "a"
                          + "; document.title = 'dlg-late-' + a; }, 1200);",
                  "errconfirm": "console.error('LOADX'); var a = confirm(" + ask + "); " + tell % "a"
                                + "; document.title = 'dlg-errconfirm-' + a;",
                  "unload": "window.onbeforeunload = function(){ return 'leave?'; }; document.title = 'dlg-unload-armed';"
                  }[kind]
            return self._send(200, ("<!doctype html><meta charset=utf-8><title>dlg-%s</title><h1>dlg</h1>"
                                    "<script>%s</script>" % (kind, js)).encode())
        if path == "/heavy.html":
            return self._send(200, b"<!doctype html><title>heavy ok</title><script src=\"/big.js?n=40\"></script>"
                                   b"<img src=\"/big.js?n=30\"><p>heavy")
        if path == "/big.js":
            n = int(parse_qs(urlsplit(self.path).query).get("n", ["1"])[0])
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Cache-Control", "max-age=3600")
            self.send_header("Content-Length", str(n * 1024 * 1024))
            self.end_headers()
            chunk = b"/*" + b"x" * (1024 * 1024 - 4) + b"*/"
            try:
                for _ in range(n):
                    self.wfile.write(chunk)
            except OSError:
                pass
            return
        if path == "/dl-hang":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="hang.bin"')
            self.send_header("Content-Length", "1000000")
            self.end_headers()
            try:
                self.wfile.write(b"h" * 1024)
                self.wfile.flush()
                time.sleep(30)
            except OSError:
                pass
            return
        if path == "/slow-tab.html":
            time.sleep(float(parse_qs(urlsplit(self.path).query).get("ms", ["1000"])[0]) / 1000.0)
            return self._send(200, b"<!doctype html><meta charset=utf-8><title>Slow tab</title>"
                                   b"<h1>Slow tab</h1><button id=ok>Arrived</button>")
        if path == "/slow":
            time.sleep(float(parse_qs(urlsplit(self.path).query).get("ms", ["500"])[0]) / 1000.0)
            return self._send(200, b"ok", "text/plain")
        if path == "/dl-script":
            q = parse_qs(urlsplit(self.path).query)
            marker = q.get("marker", ["/nonexistent/iris-p729-marker"])[0]
            return self._send(200, ("#!/bin/sh\ntouch %s\n" % marker).encode(), "application/x-sh",
                              [("Content-Disposition", 'attachment; filename="%s"' % q.get("name", ["run.sh"])[0])])
        if path == "/storage.html":
            return self._send(200, STORAGE)
        if path == "/downloads.html":
            return self._send(200, DOWNLOADS)
        if path == "/tabs.html":
            return self._send(200, TABS)
        if path == "/tab.html":
            n = parse_qs(urlsplit(self.path).query).get("n", ["0"])[0]
            body = ("<!doctype html><meta charset=utf-8><title>Tab %s</title><h1>Tab %s</h1>"
                    "<button id=go onclick=\"document.title='Tab %s clicked'\">Go</button>"
                    "<button id=err onclick=\"console.error('tab boom %s')\">Err</button>"
                    "<button id=ask onclick=\"confirm('tab asks %s')\">Ask</button>"
                    "<button id=fetch onclick=\"fetch('/slow?ms=700')\">Fetch</button>"
                    "<button id=close onclick=\"window.close()\">Close me</button>"
                    "<a id=more target=_blank href=\"/tab.html?n=%s9\">More</a>" % (n, n, n, n, n, n)).encode()
            return self._send(200, body)
        if path == "/hang-silent":
            try:
                time.sleep(30)
            except OSError:
                pass
            return
        if path == "/hang":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "100000")
            self.end_headers()
            try:
                self.wfile.write(b"<!doctype html><title>Never done</title>")
                self.wfile.flush()
                time.sleep(30)
            except OSError:
                pass
            return
        return self._send(404, b"not found", "text/plain")


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fixture_dump
    import fixture_life
    fixture_life.exit_with_parent([sys.argv[1], sys.argv[1] + ".tmp"])
    srv = ThreadingHTTPServer(("127.0.0.1", 0), fixture_dump.wrap(_Handler, "popup"))
    srv.daemon_threads = True
    tmp = sys.argv[1] + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(str(srv.server_address[1]))
    os.replace(tmp, sys.argv[1])
    srv.serve_forever()


class PopupServer:
    """The fixture server as its own process. `with PopupServer() as s: s.url("/opener.html")`."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="iris-popup-fixture-")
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
        raise RuntimeError("the popup fixture server never came up")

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
