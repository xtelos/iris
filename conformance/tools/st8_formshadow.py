"""C-10 (2026-12-02, T-13): the contract cases of the third Python change made under the freeze (a `<form>`'s named controls shadow its DOM members).

THE DEFECT. `<form><input type=hidden name=getBoundingClientRect></form>`: with `[LegacyOverrideBuiltIns]` the form answers the control BEFORE its own
method, in every world, the isolated one included. The overflow probe called `el.getBoundingClientRect()` through every element it walked, threw on the
form, read `overflow: null`, and a page that ran 1735px past the viewport was a `pass` ("rendered, console clean"). A control named `getAttribute` nulled
the contrast reading the same way; one named `parentElement` sent a `while (e = e.parentElement)` climb round the form and its control until the 15 s
call timeout. No script is needed, so a CSP does not stop it. The probes now read those members through the isolated world's own prototypes
(`iris/jsprelude.py`, the `own` piece, `irisDom`). (`document` is clobbered by a named `<form>` in the PAGE's world and not in the isolated one, measured,
so there is no document case: it could not fail on the unfixed tree.)

THE CASES. Each shoots a page whose real defect is the only thing a shadowed member could hide, and the golden is the REAL verdict (`unverified:overflow` for
the 3000px bar with no settle budget, which is the unwatched twin of `fail:overflow`; `fail:contrast` for text at 1.61:1), recorded from the FIXED frozen Python. Owner P8-29: the page checks (`overflow`, `contrast`,
`occluded`, `images`) are that row's readings and arms (`readings::overflow_read`, `contrast::*`), and a page with a form, no frame, no canvas, no hover
rule and no dialog is one the native `shoot` of P8-29 answers whole (`verify::premises`). The same page with no control is the control case (it reads the
same arm). The unfixed tree answers `pass` for the overflow cases and `unverified:not-looked` for the climbs; the case does not hold that (a golden
is recorded only from the fixed tree), `tests/test_form_shadow.py` and `rust/crates/iris-ritual/tests/form_shadow_real.rs` do.
"""
import json

import gen_security_cases as gsc
from gen_security_cases import ENV_B, PNG_MIN_BYTES

OWNER = "P8-29"
TAG = "checks"
RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
         "stdout.elapsed": {"rule": "range", "min": 0},
         "stdout**.watched": {"rule": "range", "min": 0, "max": 30}, "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30}}

HEAD = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><body><h1>Dashboard</h1>"
BAR = "<div style='width:3000px;height:10px;background:#eee'></div>"
LOW = "<p style='color:#ccc;background:#fff;font-size:16px'>Terms apply, see the page for the details</p>"


def control(name):
    return "<input type=hidden name=%s>" % name


def overflow_page(inside=""):
    return HEAD + "<p>Real content that renders every time.</p><form id=f>" + inside + BAR + "</form>"


def contrast_page(inside=""):
    return HEAD + "<p>Real content that renders every time.</p><form id=f>" + inside + LOW + "</form>"


#: (id suffix, the page, flags, what it shows). Every one is a CLI `shoot` of one page with NO settle budget: a watch needs one change after it starts and a box under load misses an early one (the first recording of these cases read `unverified:unsettled` on a loaded box), so the overflow arm reads its unwatched twin, `unverified:overflow`, which is deterministic and is the real verdict (never a pass).
CASES = [
    ("overflow-control", overflow_page(), [],
     "the CONTROL: the form with no control named like a method; a 3000px bar inside it pans the page sideways, unwatched"),
    ("overflow-getboundingclientrect", overflow_page(control("getBoundingClientRect")), [],
     "a control named `getBoundingClientRect` shadows the form's method; the overflow reading is still taken and the page still reads `unverified:overflow`"),
    ("overflow-getattribute", overflow_page(control("getAttribute")), [],
     "a control named `getAttribute` shadows the form's method; the overflow is still found"),
    ("overflow-parentelement", overflow_page(control("parentElement")), [],
     "a control named `parentElement` made a climb round the form and its control spin to the 15 s call timeout; now the overflow is read at once"),
    ("contrast-control", contrast_page(), ["--contrast"],
     "the CONTROL: low-contrast text inside a form with no control named like a method, `--contrast`"),
    ("contrast-getboundingclientrect", contrast_page(control("getBoundingClientRect")), ["--contrast"],
     "a control named `getBoundingClientRect`: the contrast harvest read every element's rect through the prototype or lost the page"),
    ("contrast-getattribute", contrast_page(control("getAttribute")), ["--contrast"],
     "a control named `getAttribute` nulled the contrast reading (`aria-hidden` and `aria-disabled` are read through it)"),
    ("contrast-parentelement", contrast_page(control("parentElement")), ["--contrast"],
     "a control named `parentElement`: the harvest's climb through the form and its control never ended"),
]


def build():
    out = []
    for suffix, page, flags, shows in CASES:
        cid = "st-vt-formshadow-" + suffix
        note = ("C-10 (T-13): " + shows + ". The golden is the REAL verdict, recorded from the fixed frozen Python; the unfixed one read `pass` (overflow) or "
                "lost the reading (contrast, the climbs). Owner P8-29: the page checks are its readings.")
        out.append(gsc.cli(cid, OWNER, ["shoot", "$FIXTURE_URL/page.html", "--json"] + flags, note, TAG, env=ENV_B, needs=["browser"],
                           fixture={"files": {"page.html": page}}, expect=dict(RULES), timeout_s=180))
    return out
