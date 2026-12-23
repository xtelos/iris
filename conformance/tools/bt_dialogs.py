"""P8-10 group 12: JavaScript dialogs are reported, never silently hung (P7-20).

`tests/test_dialogs.py` runs the real binary on pages that `alert`, `confirm` and `prompt` (on load, on a click, in a session).
A one-shot (`shoot`, `observe --url`) meets a dialog on load and must return a named non-pass in seconds; a session HOLDS a confirm
for the caller, who answers it with the `dialog` verb (`accept` or `dismiss`, and `text` for a prompt). The pages are inline and
build their strings in script (no raw control byte). Browser cases; the one-shots are CLI face, the sessions are MCP face (P8-40).
`TestTheHook...` and the arm ranking are pure and not boundary tests, and the tests that patch a seam are not on the list.
"""
from gen_boundary_cases import case, cli, drop, mcp, pending
from gen_security_cases import ENV_B, PNG_MIN_BYTES, closed, opened, tool

ALERT_LOAD = "<!doctype html><title>Alert</title><script>alert('hello from the page')</script><h1>after the alert</h1>"
CONFIRM = ("<!doctype html><title>Confirm</title><button id=ask onclick=\"var r=confirm('Delete everything?');this.textContent='r='+r\">"
           "Ask</button><button>Other</button>")
PROMPT = ("<!doctype html><title>Prompt</title><button id=ask onclick=\"var r=prompt('Name?','dflt');this.textContent='got='+r\">"
          "Ask</button>")
ALERT_CLICK = "<!doctype html><title>Alert click</title><button onclick=\"alert('careful');this.textContent='done'\">Go</button>"
CONFIRM_LOAD = "<!doctype html><title>On load</title><script>window.r=confirm('on load?')</script><button>Go</button>"
PLAIN = "<!doctype html><title>Plain</title><button onclick=\"this.textContent='clicked'\">Go</button>"
RANGES = {"stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES}}


def sess(cid, page, steps, note, tag="dialog"):
    script = [opened("$FIXTURE_URL/index.html")] + list(steps) + [closed()]
    return mcp(cid, "P8-40", script, note, tag, env=ENV_B, session_rules=True, needs=["browser"],
               fixture={"files": {"index.html": page}}, timeout_s=150,
               expect={"messages[*].payload.dialogs[*].at": {"rule": "range", "min": 1000000000}})


def act(**kw):
    return tool("iris_act", dict({"session": "$sid"}, **kw))


def dialog(value, **kw):
    return act(verb="dialog", value=value, **kw)


def observe():
    return tool("iris_observe", {"session": "$sid", "settle": 0})


def _build():
    cli("bt-dlg-shoot-alert-on-load", "P8-30", ["shoot", "$FIXTURE_URL/index.html", "--json"],
        "a page that alerts on load is `unverified` (not a 33-second hang) and the reason names the message", "dialog-arms", env=ENV_B,
        needs=["browser"], fixture={"files": {"index.html": ALERT_LOAD}}, timeout_s=120,
        expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}, "stdout.png_bytes": {"rule": "range", "min": PNG_MIN_BYTES},
                "stdout.dialogs[*].at": {"rule": "range", "min": 1000000000}})
    cli("bt-dlg-observe-alert-on-load", "P8-35", ["observe", "--url", "$FIXTURE_URL/index.html", "--json"],
        "a one-shot observe of an alert page RETURNS (named, not a stall) instead of waiting for ever", "dialog-arms", env=ENV_B,
        needs=["browser"], fixture={"files": {"index.html": ALERT_LOAD}}, timeout_s=120,
        expect={"stdout.session": {"rule": "bind", "name": "session"}, "stdout.watched": {"rule": "range", "min": 0, "max": 30},
                "stdout.stable_for": {"rule": "range", "min": 0, "max": 30}})
    sess("bt-dlg-confirm-accept", CONFIRM, [act(verb="click", role="button", name="Ask"), dialog("accept"), observe()],
         "a click that raises a confirm is HELD for the caller; `dialog accept` answers true and the page continues (the button reads `r=true`)")
    sess("bt-dlg-confirm-dismiss", CONFIRM, [act(verb="click", role="button", name="Ask"), dialog("dismiss"), observe()],
         "`dialog dismiss` answers a confirm false (the button reads `r=false`)")
    sess("bt-dlg-prompt-text", PROMPT, [act(verb="click", role="button", name="Ask"), dialog("accept", text="Ada"), observe()],
         "a prompt takes the text the caller sends: the button reads `got=Ada`")
    sess("bt-dlg-prompt-dismissed", PROMPT, [act(verb="click", role="button", name="Ask"), dialog("dismiss"), observe()],
         "a dismissed prompt answers null: the button reads `got=null`")
    sess("bt-dlg-nothing-open", PLAIN, [dialog("accept"), observe()],
         "a `dialog` verb with nothing open is refused, and is not logged as a step")
    sess("bt-dlg-bad-value-and-ref", CONFIRM, [dialog("maybe"), dialog("accept", ref="e1")],
         "a value that is not accept or dismiss, and a ref beside the dialog verb, are each refused by name")
    sess("bt-dlg-alert-dismissed-named", ALERT_CLICK, [act(verb="click", role="button", name="Go"), observe()],
         "an alert raised by a click is dismissed AND named in the act result, and the session carries on (the button reads `done`)")
    sess("bt-dlg-no-dialog-reports-none", PLAIN, [act(verb="click", role="button", name="Go")],
         "a step that raised no dialog reports `dialogs` none (null), not an empty claim")
    mcp("bt-dlg-confirm-on-load-opens-named", "P8-40", [tool("iris_open", {"url": "$FIXTURE_URL/index.html", "ttl": 120}), tool("iris_sessions", {})],
        "a confirm on load opens the session NAMED (a dialog is open and the state says so), not as a timeout", "dialog",
        env=ENV_B, session_rules=True, needs=["browser"], fixture={"files": {"index.html": CONFIRM_LOAD}}, timeout_s=150)


_build()

D = "dialogs::"
case(D + "TestAnAlertOnLoadIsNotAThirtyThreeSecondHang::*", "bt-dlg-shoot-alert-on-load",
     note="the 3-second bound is a duration the case runner's timeout (120 s) does not pin; the named non-pass is the golden")
case(D + "TestEveryOneShotDoorAnswersInsteadOfHanging::*", "bt-dlg-observe-alert-on-load")
case(D + "TestASessionHoldsAConfirmForTheCaller::confirm_then_accept_then_check_works", "bt-dlg-confirm-accept")
case(D + "TestASessionHoldsAConfirmForTheCaller::dismissing_answers_false", "bt-dlg-confirm-dismiss")
case(D + "TestASessionHoldsAConfirmForTheCaller::a_prompt_takes_the_text_and_a_dismissed_one_answers_null", "bt-dlg-prompt-text", "bt-dlg-prompt-dismissed")
case(D + "TestASessionHoldsAConfirmForTheCaller::a_dialog_verb_with_nothing_open_is_refused_and_not_logged", "bt-dlg-nothing-open")
case(D + "TestASessionHoldsAConfirmForTheCaller::a_bad_value_and_a_ref_are_refused", "bt-dlg-bad-value-and-ref")
case(D + "TestASessionHoldsAConfirmForTheCaller::an_alert_is_dismissed_and_named_and_the_session_carries_on", "bt-dlg-alert-dismissed-named")
case(D + "TestASessionHoldsAConfirmForTheCaller::a_step_that_raised_no_dialog_reports_none", "bt-dlg-no-dialog-reports-none")
case(D + "TestASessionHoldsAConfirmForTheCaller::a_confirm_on_load_opens_the_session_named_not_a_timeout", "bt-dlg-confirm-on-load-opens-named")
