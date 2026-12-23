"""P8-45 stage 4: the header cards (`title`, `end_card`, `card_seconds`), RECORDED from the frozen Python.

A card is text the compositor draws full-frame over the film (`__iris.setCard`: a dark `#0b0d10` field and white text, drawn by the pinned compositor, never by Rust): the title card before the first
navigation, the end card after the last step, each held for `card_seconds` (default 2, clamped to 0 to 30) with the take's own budget charged for the hold. Each case asks the frozen Python and a
Rust take the same question and compares the result, the sidecar's `direction.cards` and the timeline: the cards the camera drew, the film's `why: card` gaps and the steps' times.

What a recording measures (the clock readings, `film_gaps[*].t0` and `t1` among them) is ranged by the entries the earlier rows hold (`range-take-timeline-clock`, `range-take-measures`, the shared
`stdout**.t0` and `stdout**.t1` ranges); EVERY OTHER key of the timeline stays exact (Q-10), the cards' text, their order, the gap's `why` and the number of gaps included. A card's hold LENGTH is a
clock reading and so a range here, and the cargo test `film_take_real::a_card_is_held_for_its_card_seconds_...` states the length it must have.

Every film is checked for the card's own colour (`#0b0d10`) on a white page: PRESENT where a card was drawn, ABSENT where none was (a take with `--no-direction`, a blank title), so a card that is
asked, counted and never painted fails the golden's own check and not only a comparison between two binaries.
"""
import gen_security_cases as gsc
from st21_p844_shield import _ranges

OWNER = "P8-45"
TAG = "timeline"

GO = {"role": "button", "name": "Go"}
#: The page's own ink is mid-tone on purpose: a button does NOT inherit the body colour (Chrome's UA sheet gives it `buttontext`, black), and black glyph cores decode to (5..18) in one of the two encodings
#: MediaRecorder picks at random, which is inside the card colour's tolerance (3 to 4 pixels, measured). The body text `PAGE_INK` (`#555`) and the button text `BUTTON_INK` (`#1a4fd0`) sit far from the card colour in every channel.
PAGE_INK = "#555"
BUTTON_INK = "#1a4fd0"
PAGE = ("<!doctype html><meta charset=utf-8><title>Cards</title><style>body{margin:0;font:20px sans-serif;background:#ffffff;color:" + PAGE_INK + "}button{font-size:20px;margin:8px;color:" + BUTTON_INK + "}p{margin:8px}</style>"
        "<h1>Dashboard</h1><p>Status: <span id=st>ready</span></p>"
        "<button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button>")
#: The compositor's card field (`drawCard`: `#0b0d10`). A card fills the frame: 89,891 or more of the 92,160 pixels of the probe's 384x240 decode (`filmprobe.W`, `H`) in every card frame measured, and 4 or fewer
#: in any frame of a take that drew none. `min_pixels` is 9,216 (10 percent of the decode), above the page's worst case by a factor of 2,300 and below a card by a factor of 9.7, so a handful of
#: glyph pixels is never a card and a film with no card is never read as one. The probe's own default floor (3 pixels) is what made the card's absence flap and its presence pass without a card.
CARD_PIXELS = 9216
CARD = {"name": "card", "colour": "#0b0d10", "tolerance": 7, "expect": "present", "min_pixels": CARD_PIXELS, "min_frames": 3}
#: ABSENT is held at the strictest floor, the probe's default of 3 pixels, and PRESENT at `CARD_PIXELS`: with the page ink mid-tone the page paints 0 pixels of the card colour in either
#: encoding (measured peak 0 over 12 films), so nothing weaker than the default is needed to keep a no-card take quiet, and any 3 pixels of the colour in a film that drew no card fail it.
NO_CARD = dict(CARD, expect="absent", min_pixels=3)
PAUSE = [{"kind": "pause", "seconds": 0.6}]
CLICK = [{"kind": "act", "verb": "click", "locator": GO, "caption": "Press Go"}, {"kind": "pause", "seconds": 0.6}]


def _take(cid, why, head, steps=PAUSE, argv_extra=(), colour=CARD, tree=("film.mp4", "film.mp4.json"), timeout=240):
    sp = {"format": 3, "header": {"record": dict({"width": 640, "height": 400}, **head)}, "steps": steps}
    argv = ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--out", "film.mp4"] + list(argv_extra)
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_B, needs=["browser", "ffmpeg"], timeout_s=timeout, fixture={"files": {"index.html": PAGE}},
            state={"files": {"$TMP/sp.json": {"json": sp}}}, expect=dict(_ranges()),
            files={"tree": ["$TMP/artifacts"], "must": [{"path": "$TMP/artifacts/film.mp4", "kind": "film", "min_frames": 20, "name": "film", "colours": [colour]}]})


def _refused(cid, why, head):
    sp = {"format": 3, "header": {"record": dict({"width": 640, "height": 400}, **head)}, "steps": PAUSE}
    argv = ["record", "$TMP/sp.json", "--url", "about:blank", "--json", "--out", "film.mp4"]
    gsc.cli(cid, OWNER, argv, why, TAG, env=gsc.ENV_NB, timeout_s=60, state={"files": {"$TMP/sp.json": {"json": sp}}}, expect={}, files={"tree": ["$TMP/artifacts"], "must": []})


def build():
    _take("st-cli-record-card-a-title-before-the-first-navigation", "a header `title`: the card goes up over the blank document, is held `card_seconds` (1.5) and comes down before the page loads; "
          "`direction.cards` lists it, the timeline's `film_gaps` carries one `why: card` row, and the film shows the card's field", {"title": "Quarterly report", "card_seconds": 1.5})
    _take("st-cli-record-card-an-end-card-after-the-last-step", "a header `end_card`: nothing before the page, the card after the tail hold; one `why: card` gap at the end of the film", {"end_card": "Thanks for watching", "card_seconds": 1.5})
    _take("st-cli-record-card-a-title-and-an-end-card-with-a-caption-step", "both cards (1.2 s each) around a step that carries a caption: the cards list in order (title, then end), the caption's own stamps are "
          "unchanged by the cards, the film has two card gaps and the `.vtt` stands beside it", {"title": "Intro", "end_card": "Bye", "card_seconds": 1.2}, steps=CLICK,
          tree=("film.mp4", "film.mp4.json", "film.vtt"))
    _take("st-cli-record-card-seconds-defaults-to-two", "a title with no `card_seconds`: the card is held for the default, 2 s", {"title": "Default hold"})
    _take("st-cli-record-card-seconds-thirty-is-the-ceiling", "`card_seconds: 30` is the ceiling the screenplay's number check accepts: the card is held 30 s, so the take, one card, is about 34 s long",
          {"title": "Long hold", "card_seconds": 30}, timeout=300)
    _take("st-cli-record-card-seconds-zero-draws-the-card-and-holds-nothing", "`card_seconds: 0` is the floor: the title is drawn and counted (`direction.cards`) but held for no time, so the take pays nothing for it",
          {"title": "No hold", "card_seconds": 0}, colour=NO_CARD)
    _take("st-cli-record-card-no-direction-draws-and-holds-nothing", "`--no-direction` with both cards and `card_seconds: 3`: nothing is drawn, counted or held (`direction.cards` is empty, the film is not six seconds longer, no card field)",
          {"title": "T", "end_card": "E", "card_seconds": 3}, argv_extra=["--no-direction"], colour=NO_CARD)
    _take("st-cli-record-card-text-is-flattened-and-sent-as-json", "a title with a newline, a tab, a bell, a percent sign, a quote, a backslash and non-ASCII text: control characters are stripped as a caption's are and the rest reaches the "
          "compositor as one JSON string (a `%` is not a template hole)", {"title": "Line one\nline two\t\u0007 100% \"quoted\" \\ café ☃", "card_seconds": 1.2})
    _take("st-cli-record-card-a-blank-title-is-no-card", "a title that is only whitespace is no card (`caption_for` is empty), and the end card beside it still is: `direction.cards` holds the end card alone",
          {"title": "   \n  ", "end_card": "only the end", "card_seconds": 1.2})
    _take("st-cli-record-card-chunked-take-spools-through-the-holds", "a `--chunked` take with both cards: the spool is serviced during the card holds as during any hold, and the film that lands is whole",
          {"title": "Chunked", "end_card": "Done", "card_seconds": 1.2}, argv_extra=["--chunked"])
    sp = {"format": 3, "header": {"record": {"width": 640, "height": 400, "title": "Rehearsal", "end_card": "Over", "card_seconds": 1.0}}, "steps": PAUSE}
    gsc.cli("st-cli-record-card-a-rehearsal-draws-no-card", OWNER, ["record", "$TMP/sp.json", "--url", "$FIXTURE_URL/index.html", "--json", "--rehearse"],
            "a rehearsal has no compositor, so it draws, counts and holds no card: the cards in the header are read and nothing more", TAG, env=gsc.ENV_B, needs=["browser"], timeout_s=120,
            fixture={"files": {"index.html": PAGE}}, state={"files": {"$TMP/sp.json": {"json": sp}}}, expect=dict(_ranges()), files={"tree": ["$TMP/artifacts"], "must": []})
    _refused("st-cli-record-card-seconds-above-thirty-is-refused", "`card_seconds: 99` is refused before a browser opens (between 0 and 30): the clamp in `direction.cards` is the second door and is held by its differential", {"title": "T", "card_seconds": 99})
    _refused("st-cli-record-card-seconds-below-zero-is-refused", "`card_seconds: -5` is refused before a browser opens", {"title": "T", "card_seconds": -5})
    _refused("st-cli-record-card-a-title-with-a-token-is-refused", "a card is drawn into the film as a caption is, so a `{{token}}` in one is refused before a browser opens", {"title": "hello {{pass}}"})
    _refused("st-cli-record-card-an-end-card-that-is-not-text-is-refused", "an `end_card` that is a number is refused: a card must be text", {"end_card": 7})
    _refused("st-cli-record-card-seconds-that-is-not-a-number-is-refused", "`card_seconds: \"slow\"` is refused by the screenplay's number check", {"title": "T", "card_seconds": "slow"})
