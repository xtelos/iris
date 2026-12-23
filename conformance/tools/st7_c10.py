"""C-10: the contract case of the one Python change made under the freeze (the viewport take-back, owner P8-40, tag `snap`).

THE DEFECT. Chrome sometimes delivers the `Page.javascriptDialogOpening` event a page raised on its resize BEFORE the reply to the
`Emulation.setDeviceMetricsOverride` that resized it. The override has landed, `Browser._recv` raises `DialogOpen`, and `apply_viewport` used to
keep the size the session came from only after an ACKNOWLEDGED send, so `restore_viewport` never marked the record stale and nothing ever cleared
the override: the page stayed at 390 while `b.window` said 1280, a later plain `snap` said `snapped` for a 390 picture, and `baseline record`
stamped it `[1280, 800]` `launch`. The fix keeps that size before the send (`iris/emulation.py`, `apply_viewport`).

WHY THIS IS A FORCED SEAM AND NOT A STAND-IN CASE. Both ways a case could pin the ordering were measured and neither works:
  * the scripted stand-in (`conformance/standin/`) cannot host the session: iris refuses to open a HELD session (the only holder of a per-call viewport,
    and reachable only over MCP, since `snap` and `baseline --session` refuse from outside the process that holds the pipe) on a browser whose
    `/proc/<pid>/exe` is not `chrome-headless-shell` (`refused:unconfirmable`, `iris/session.py` `_confirmed`), and the stand-in is a Python script.
    A browser that passes as the shell by a renamed copy of the interpreter would weaken the identity rule the case exists beside, so none is made.
  * a real Chrome picks the order itself, so a recording cannot hold it on demand (rare on an idle box, 11 of 60 runs on a loaded one: the P7-26 gate flake).
So the order is FORCED in the install copy (`install.kind: forced`: never counted as a state reached, kept as a case that records what the frozen Python
does when forced): the reply to the 390 override is held back at `Browser._next_raw` until the dialog event has been read, then handed over, which is
what `tests/test_viewport_real.py::test_an_override_whose_reply_trails_the_dialog_it_raised_is_still_taken_back` does in-process. The browser is a real
chrome-headless-shell and the page is the `/resizeask` one of `bt-vp-dialog-defers-the-clear` (that case lets Chrome choose the order, and is quarantined).
A seam names the Python layout: a Rust binary is refused `install-layout-unknown` for the install edit. P8-33 built the Rust viewport (the size kept before the send, `iris_ritual::emulation`)
and named the Rust-side seam that holds one reply behind one event the same way, `IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY=<width>` (`seam::hold_viewport_reply`); P8-40 (the MCP server) replays this case
with it as an `env` line. That was the debt SESSION-MAP P8-33 recorded as "Owed from C-10".
"""
import copy
import json
import os

import gen_security_cases as gsc
from gen_security_cases import tool

OWNER = "P8-40"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = "bt-vp-dialog-defers-the-clear"

#: `_send` notes the id of the 390 override; `_next_raw` holds back the reply with that id until the dialog event has been handed to a reader.
NOTE_ID = ("        return self._id\n",
           "        if method == \"Emulation.setDeviceMetricsOverride\" and (params or {}).get(\"width\") == 390:\n"
           "            self.__dict__[\"_c10_id\"] = self._id\n"
           "        return self._id\n")
HOLD_REPLY = ("        return self._inbox.next()\n",
              "        c10 = self.__dict__.setdefault(\"_c10\", {\"held\": None, \"seen\": False})\n"
              "        while True:\n"
              "            if c10[\"held\"] is not None and c10[\"seen\"]:\n"
              "                raw, c10[\"held\"] = c10[\"held\"], None\n"
              "                return raw\n"
              "            raw = self._inbox.next()\n"
              "            if raw is None:\n"
              "                return None\n"
              "            msg = json.loads(raw)\n"
              "            if (msg.get(\"id\") is not None and msg.get(\"id\") == self.__dict__.get(\"_c10_id\")\n"
              "                    and not c10[\"seen\"] and c10[\"held\"] is None):\n"
              "                c10[\"held\"] = raw\n"
              "                continue\n"
              "            if msg.get(\"method\") == \"Page.javascriptDialogOpening\":\n"
              "                c10[\"seen\"] = True\n"
              "            return raw\n")


def build():
    path = os.path.join(ROOT, "conformance", "cases", "P8-40", BASE + ".json")
    case = copy.deepcopy(json.load(open(path)))
    script = case["script"]
    # base: initialize, initialized, open, snap 390, snap (refused while the dialog stands), act dialog, snap, close
    steps = tool("iris_act", {"session": "$sid", "steps": [{"verb": "dialog", "value": "accept"},
                                                            {"verb": "click", "role": "button", "name": "go"}]})
    case["script"] = script[0:5] + [steps] + script[6:8]
    case.update({
        "id": "st-mcp-seam-viewport-reply-trails-the-dialog-it-raised",
        "owner": OWNER,
        "install": {"edit": {"iris/browser.py": [list(NOTE_ID), list(HOLD_REPLY)]}, "kind": "forced"},
        "note": ("FORCED (C-10, the viewport take-back; the edit holds the reply to the 390 override behind the dialog event the resize raised, the order "
                 "Chrome sometimes picks itself, so the state is NOT credited as reached and the case records what the Python does when it is forced). "
                 "The override landed but the send raised: the snap is not a picture, `viewport.applied` is false and it is NOT restored (`will_retry` true, "
                 "a stale record), a second snap while the dialog stands is `refused:dialog-open`, and the batch that answers the dialog clears the override "
                 "first (`cleared before the next step`) so its click runs at the session's own size and the next snap is 1280x800. The unfixed frozen "
                 "Python kept no record of the size it came from, never cleared the override and said `snapped` for a 390 picture. A Rust viewport port "
                 "keeps that record before it sends."),
    })
    return gsc.add(case)
