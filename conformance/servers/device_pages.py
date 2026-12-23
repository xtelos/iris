"""The page battery for the device differential harness (P6-28 review round 3).

Pure data, no imports: `conformance/servers/device_fixture.py` serves each page at `/diff/<name>` from its own process,
and `tests/test_device_differential.py` reads the same table for what each page PLANTS and where its
target sits.

Every page is laid out in absolute CSS pixels, so the same CSS coordinate names the same thing in a
1280 px desktop window and in a phone (a responsive page would move its own controls and the comparison
would measure the page rather than iris). Everything planted sits above y 780, so the plain window
(1265 x 785 with its scrollbar) and a phone both have it on their first screen: a difference in what is
FOUND is then about the width, which is what a device changes.

Each entry: `html`, `meta` (carries a viewport meta), `width` (the widest planted thing, CSS px),
`target` (`(x, y, w, h)` of `#t`, a button counting its clicks in `window.__clicks`, or None) and
`plants` (`{check: (left, right)}`: the checks whose defect the page carries and the CSS x extent of
it, so the harness can prove PLAIN sees what its window holds, and that a device sees everything its
picture holds: a cell nobody can fail is a vacuous cell).
"""

_META = '<meta name=viewport content="width=device-width, initial-scale=1">'
_BASE = ("body{margin:0;font:20px sans-serif;background:#fff;color:#000}"
         ".a{position:absolute}"
         "#bar{position:absolute;left:0;top:0;height:60px;font:bold 40px sans-serif;line-height:60px;"
         "white-space:nowrap;overflow:hidden;background:#dde}"
         "")
_CLICK = 'onclick="window.__clicks=(window.__clicks||0)+1"'
#: 1x1 gif, drawn at 120x60: an image that loaded and is tiny at its source.
_GIF = "data:image/gif;base64,R0lGODlhAQABAIAAAAUEBAAAACwAAAAAAQABAAACAkQBADs="


def _page(name, body, css="", meta=False, width=980, target=None, plants=None):
    html = ("<!doctype html><html><head><meta charset=utf-8><title>%s</title>%s<style>%s%s</style></head>"
            "<body>%s</body></html>" % (name, _META if meta else "", _BASE, css, body))
    return {"html": html, "meta": meta, "width": width, "target": target, "plants": dict(plants or {})}


def _btn(x, y, w=150, h=50, label="go", extra=""):
    return ('<button id=t %s style="position:absolute;left:%dpx;top:%dpx;width:%dpx;height:%dpx;%s">%s</button>'
            % (_CLICK, x, y, w, h, extra, label))


def _bar(width, text="Header text across the page"):
    return '<div id=bar style="width:%dpx">%s</div>' % (width, text)


def _lo(x, y, w=240, ident="lo", text="Low contrast grey"):
    return '<div id=%s class=a style="left:%dpx;top:%dpx;width:%dpx;color:#999">%s</div>' % (
        ident, x, y, w, text)


PAGES = {
    # contrast text past the 980 layout width, with and without a viewport meta
    "lo1250": _page("lo1250", _bar(1250) + _lo(1000, 300) + _btn(1050, 400), width=1250,
                    target=(1050, 400, 150, 50), plants={"contrast": (1000, 1220)}),
    "lo1500": _page("lo1500", _bar(1500) + _lo(1400, 300, 90) + _btn(1300, 400), width=1500,
                    target=(1300, 400, 150, 50), plants={"contrast": (1400, 1490)}),
    "lo2000m": _page("lo2000m", _bar(2000) + _lo(1400, 300, 200) + _btn(1500, 100), meta=True, width=2000,
                     target=(1500, 100, 150, 50), plants={"contrast": (1400, 1600)}),
    "lo980": _page("lo980", _bar(900) + _lo(10, 200, 240, "lo") + _lo(500, 300, 240, "lo2") + _btn(500, 400),
                   width=900, target=(500, 400, 150, 50), plants={"contrast": (10, 740)}),
    "lo_meta": _page("lo_meta", _bar(600) + _lo(10, 200, 240, "lo") + _lo(400, 300, 190, "lo2") + _btn(300, 400),
                     meta=True, width=600, target=(300, 400, 150, 50), plants={"contrast": (10, 590)}),
    "lo1400": _page("lo1400", _bar(1450) + _lo(1400, 300, 40, "lo", "Grey") + _btn(1200, 400), width=1450,
                    target=(1200, 400, 150, 50), plants={"contrast": (1400, 1440)}),
    # images: broken at 600 and 1000, a loaded 1x1 gif blown up at 1100
    "img1250": _page("img1250", _bar(1250)
                     + '<img class=a src="/diff-nope-1.png" width=100 height=100 style="left:600px;top:200px">'
                     + '<img class=a src="/diff-nope-2.png" width=100 height=100 style="left:1000px;top:200px">'
                     + '<img class=a src="%s" width=120 height=60 style="left:1100px;top:320px">' % _GIF
                     + _btn(1100, 450), width=1250, target=(1100, 450, 150, 50), plants={"images": (600, 1100)}),
    # a cookie banner over a button
    "cookie900": _page("cookie900", _bar(900) + _btn(700, 300)
                       + '<div id=cookie class=a style="left:650px;top:250px;width:250px;height:150px;'
                         'background:#333;color:#fff;z-index:9">We use cookies</div>',
                       width=900, target=(700, 300, 150, 50), plants={"occlusion": (700, 850)}),
    # a viewport-meta page wider than the phone: the button and its cover sit past the 393 px picture
    "cookie_meta": _page("cookie_meta", _bar(600) + _btn(450, 300, 140, 50)
                         + '<div id=cookie class=a style="left:420px;top:250px;width:180px;height:150px;'
                           'background:#333;color:#fff;z-index:9">We use cookies</div>',
                         meta=True, width=600, target=(450, 300, 140, 50), plants={"occlusion": (450, 590)}),
    "cookie1250": _page("cookie1250", _bar(1250) + _btn(1050, 300)
                        + '<div id=cookie class=a style="left:1000px;top:250px;width:240px;height:150px;'
                          'background:#333;color:#fff;z-index:9">We use cookies</div>',
                        width=1250, target=(1050, 300, 150, 50), plants={"occlusion": (1050, 1200)}),
    # fixed and sticky things past 980
    "fixed1250": _page("fixed1250", _bar(1250)
                       + '<div id=fx style="position:fixed;left:1050px;top:450px;width:180px;color:#999;'
                         'background:#fff">Fixed low contrast</div>'
                       + '<div style="position:sticky;top:0;margin-left:1000px;width:200px;height:30px;'
                         'color:#999">Sticky low</div>'
                       + _btn(1100, 600, 100, 40, extra="position:fixed"),
                       width=1250, target=(1100, 600, 100, 40), plants={"contrast": (1050, 1230)}),
    # a raw table, 10 fixed columns, the last cell grey
    "table1250": _page("table1250",
                       "<table style='position:absolute;left:0;top:100px;border-collapse:collapse;table-layout:fixed;width:1200px'><tr>"
                       + "".join("<td style='width:120px;height:40px;padding:0'>c%d</td>" % i for i in range(9))
                       + "<td id=t %s style='width:120px;height:40px;padding:0;color:#999'>cell ten</td>"
                         "</tr></table>" % _CLICK,
                       width=1200, target=(1080, 100, 120, 40), plants={"contrast": (1080, 1200)}),
    # an overflow-x scroller: the grey text at 1000 is scrolled out of its wrapper, the one at 10 is not
    "scroller": _page("scroller",
                      '<div class=a style="left:0;top:100px;width:600px;height:90px;overflow-x:auto">'
                      '<div style="position:relative;width:1500px;height:60px">'
                      '<span class=a style="left:10px;top:5px;color:#999">Scroller visible grey</span>'
                      '<span class=a style="left:1000px;top:5px;color:#999">Scroller hidden grey</span>'
                      "</div></div>" + _btn(700, 300), meta=True, width=850,
                      target=(700, 300, 150, 50), plants={"contrast": (10, 200)}),
    # an element at 1500, past anything a desktop window shows
    "off1500": _page("off1500", _bar(1250) + '<a id=far class=a href="#x" style="left:1500px;top:300px">far</a>'
                     + _btn(1050, 400), width=1530, target=(1050, 400, 150, 50), plants={"offscreen": (1500, 1528)}),
    # a control with no name at 1100, an image with no alt at 1000
    "a11y1100": _page("a11y1100", _bar(1250)
                      + '<button id=t %s style="position:absolute;left:1100px;top:300px;width:60px;height:40px">'
                        '<svg width=20 height=20><rect width=20 height=20 fill="#000"/></svg></button>' % _CLICK
                      + '<img class=a src="%s" width=60 height=60 style="left:1000px;top:200px">' % _GIF,
                      width=1250, target=(1100, 300, 60, 40), plants={"a11y": (1000, 1160)}),
    # a hover menu at 1000
    "hover1000": _page("hover1000", _bar(1250)
                       + '<div id=t %s class=a style="left:1000px;top:300px;width:100px;height:30px;'
                         'background:#ccc">menu<div class=dd style="position:absolute;top:30px;width:100px;'
                         'height:40px;background:#06c;color:#fff">drop</div></div>' % _CLICK
                       + "<style>.dd{display:none}#t:hover .dd{display:block}</style>",
                       width=1250, target=(1000, 300, 100, 30), plants={"hover": (1000, 1100)}),
    # an iframe at 1000 whose own text is low contrast
    "iframe1000": _page("iframe1000", _bar(1250)
                        + '<iframe class=a srcdoc="<body style=\'margin:8px;font:20px sans-serif;color:#999\'>'
                          'Frame grey text</body>" style="left:1000px;top:200px;width:220px;height:100px;'
                          'border:0"></iframe>' + _btn(1050, 400),
                        width=1250, target=(1050, 400, 150, 50)),
    # ink only to the right of 980
    "ink1000": _page("ink1000", '<div class=a style="left:1000px;top:100px;width:250px;height:300px;'
                     'background:#000;color:#fff">Right-hand ink</div>' + _btn(1050, 450),
                     width=1250, target=(1050, 450, 150, 50)),
    # nothing wrong at all
    "clean980": _page("clean980", _bar(900) + '<p class=a style="left:20px;top:100px">All fine here.</p>'
                      + _btn(100, 300), width=900, target=(100, 300, 150, 50)),
}

#: The devices the harness drives besides the plain 1280 x 800 desktop.
DEVICES = ("iphone-15", "ipad-mini")
