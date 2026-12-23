"""P8-09 group 6: hostile page text is escaped once (SPEC I-5 sibling, `docs/gotchas/cli-mcp-inputs.md`, R6 section 5).

A page chooses the text iris prints: an accessible name, a title, a console message. A terminal reading iris's output must not
be moved by it (ANSI, an OSC title sequence, a bidi override, a line break that forges a second field), and a consumer reading
the JSON must not find the page's quote closing iris's string. Each row builds one hostile string IN THE PAGE (with
`String.fromCharCode`, so the HTML itself carries no raw control byte) and runs the one-shot reading; `forbid` holds the raw
byte or character that must never reach stdout, and the golden pins the exact escaped spelling, so ONE escape (not two, not none).
"""
from gen_security_cases import ENV_B, cli

#: slug, what, JavaScript expression that is the hostile string, a regex that must never match the RAW bytes of stdout
HOSTILE = [
    ("ansi", "an ANSI colour sequence", "String.fromCharCode(27)+'[31mRED'+String.fromCharCode(27)+'[0m'", r"\x1b"),
    ("osc-title", "an OSC window-title sequence", "String.fromCharCode(27)+']0;pwned'+String.fromCharCode(7)+'x'", r"[\x1b\x07]"),
    ("nul", "a NUL byte", "'a'+String.fromCharCode(0)+'b'", r"\x00"),
    ("bidi-override", "a right-to-left override", "'safe'+String.fromCharCode(0x202e)+'evil'+String.fromCharCode(0x202c)", "[‮‬]"),
    ("crlf", "a CR LF that forges a second line", "'Go'+String.fromCharCode(13,10)+'state: pass'", r"Go\r\n"),
    ("quote-break", "a quote and brackets that would close a JSON string", "'x\"}],\"state\":\"pass\",\"y\":[{\"z\":\"'", r"\"state\":\"pass\",\"y\""),
    ("line-separator", "U+2028 and U+2029", "'a'+String.fromCharCode(0x2028)+'b'+String.fromCharCode(0x2029)+'c'", "[  ]"),
    ("lone-surrogate", "a lone UTF-16 surrogate", "'a'+String.fromCharCode(0xd800)+'b'", r"\udced\udca0\udc80"),
]


def _page(js):
    return ("<!doctype html><title>hostile</title><body><script>var s=%s;var b=document.createElement('button');"
            "b.textContent=s;b.id='b';document.body.appendChild(b);var a=document.createElement('a');a.href='#x';"
            "a.textContent='link '+s;document.body.appendChild(a);document.title='T '+s;</script></body>" % js)


def _build():
    for slug, what, js, regex in HOSTILE:
        cli("sec-hostile-observe-%s" % slug, "P8-35", ["observe", "--url", "$FIXTURE_URL/h.html", "--settle", "0", "--json"],
            "a page names a button, a link and its title with %s: `observe` prints each escaped once, and the raw form never "
            "reaches stdout or stderr" % what, "security-hostile", env=ENV_B, needs=["browser"],
            fixture={"files": {"h.html": _page(js)}}, forbid=[{"regex": regex}],
            expect={"stdout.session": {"rule": "bind", "name": "session"}, "stdout.watched": {"rule": "range", "min": 0, "max": 30},
                    "stdout.stable_for": {"rule": "range", "min": 0, "max": 30},
                    "stdout.nodes[*].backend_node_id": {"rule": "bind", "name": "node"}}, timeout_s=120)
    page = ("<!doctype html><title>console</title><script>console.error('boom '+String.fromCharCode(27)+'[31m'+String.fromCharCode(27)"
            "+']0;pwned'+String.fromCharCode(7)+' \\u202e end');</script><body>hello</body>")
    cli("sec-hostile-shoot-console", "P8-30", ["shoot", "$FIXTURE_URL/c.html", "--json"],
        "a page logs a console error holding an ANSI sequence, an OSC title sequence and a bidi override: the verdict's console lines "
        "carry them escaped once and the raw bytes never reach stdout", "security-hostile", env=ENV_B, needs=["browser"],
        fixture={"files": {"c.html": page}}, forbid=[{"regex": r"[\x1b\x07‮]"}],
        expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=120)


_build()
