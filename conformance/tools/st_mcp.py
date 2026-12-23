"""P8-12 batch 2, group C: the step and reading states of a live session, over MCP on a real browser (owner P8-40, the first row where the MCP face is the
port and not the frozen Python). One session on one page that holds each defect; one tool call per state, each answer a state of the contract. A session does
not outlive one CLI process, so these states are reachable at the boundary only through the MCP server (the CLI answers `no-such-session` or
`refused:not-live-here` for the same verbs, which `st-cli-*-not-live-here` hold).

The pages are language-neutral HTML. A case here holds its answers as the golden's `messages`, and every state a step reads is found by `coverage_report.py`
as the first token of a reply's state or arm.
"""
import gen_security_cases as gsc
from bt_lib import act, sess_case
from gen_security_cases import tool
from sec_cred import take_rules

OWNER = "P8-40"

SELECT_PAGE = """<!doctype html><title>States</title>
<select id=sel aria-label=Pick><option value="">Choose one</option><option value=a selected>Alpha</option><option value=b>Beta</option></select>
<select id=rev aria-label=Rev><option value=a selected>Alpha</option><option value=b>Beta</option></select>
<div role=button id=nofocus>Div button</div>
<button id=ok>Ok</button>
<script>
rev.addEventListener('change', function () { rev.value = 'a'; });
</script>"""


def call(name, **args):
    return tool(name, dict({"session": "$sid"}, **args))


ENV_LIVE = dict(gsc.ENV_B, IRIS_LIVE_RECORDING="1")


def live_cases():
    # P8-40 moved this case to P8-46 (C-16): it drives `iris_record_start` and `iris_record_stop`, the live take that row ports
    sess_case("st-mcp-live-take-running-and-elsewhere", "P8-46", "live-take",
              {"index.html": SELECT_PAGE},
              [call("iris_record_start", out="film.mp4"), call("iris_record_start"), tool("iris_record_start", {"session": "$sid2"}), call("iris_pause", seconds=1.2),
               call("iris_record_stop")],
              "with the human's switch on, a second `iris_record_start` on the session already being filmed is `refused:live-take-running`, and a start on ANOTHER session of "
              "the same server is `refused:live-take-elsewhere` (one take per session and per server); the take is then stopped and answered `recorded`",
              sessions=(("$sid", {}), ("$sid2", {})), env=ENV_LIVE,
              expect=dict(take_rules(), **{"messages[*].payload.film.frames.relayed": {"rule": "range", "min": 1, "max": 100000},
                                           "messages[*].payload**.movie_duration_s": {"rule": "range", "min": 0, "max": 1800},
                                           "messages[*].payload.pump.frames.after_stop": {"rule": "range", "min": 0, "max": 100000},
                                           "messages[*].payload.pump.deferral.high_water_bytes": {"rule": "range", "min": 0, "max": 4 << 20}}))


# `iris_version` is null, not the Python's `0.3.0.dev0`: the port replaying a recording that names the frozen build reports drift the Python does not (C-19; P8-40 stage 5)
ODD_FLOW = {"json": {"format": 3, "header": {"iris_version": None, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None,
                                              "network_policy": "target", "swiftshader": None, "device": None}, "steps": [{"kind": "teleport"}]}}


def flow_cases():
    sess_case("st-mcp-flow-unknown-step-and-offtree-hand", OWNER, "act-steps",
              {"index.html": SELECT_PAGE},
              [call("iris_flow", action="run", path="odd.json"),
               act(verb="click", offtree="span.nothing", humanize=True),
               act(verb="dialog", value="accept")],
              "a flow with a step kind iris does not know is never skipped: the run is `unverified:unknown-step`; a humanized click on an off-tree node, which has no ref to "
              "glide to, is refused `unverified:no-hand-offtree`; a `dialog` answer when none is open is read as it is",
              state={"files": {"$CFG/iris/flows/odd.json": ODD_FLOW}})


def build():
    flow_cases()
    live_cases()
    sess_case("st-mcp-act-select-and-focus-states", OWNER, "act",
              {"index.html": SELECT_PAGE},
              [act(role="combobox", name="Pick", verb="select"),
               act(role="combobox", name="Pick", verb="select", value="Atlantis"),
               act(role="combobox", name="Rev", verb="select", value="Beta"),
               act(role="button", name="Div button", verb="press", value="Enter"),
               act(role="button", name="Ok", verb="press", value="NoSuchKey"),
               act(at="9999,9999", verb="click")],
              "a select with no value is `unverified:no-value` and leaves the field alone; a value that matches no option is `unverified:no-option`; a page that puts "
              "the selection back is `unverified:select-reverted`; a key press on a div that cannot take focus is `unverified:not-focusable`; a key name iris does not "
              "know is `unverified:unknown-key`; a pixel outside the viewport is `unverified:offscreen`, refused and never scrolled to")
    sess_case("st-mcp-wait-and-flow-refusals", OWNER, "wait",
              {"index.html": SELECT_PAGE},
              [call("iris_wait", until="present", text="text that never appears on this page", timeout=0.3),
               call("iris_flow", action="run", path="../outside.flow.json")],
              "two refusals of a live session on one page: a wait that times out is `unverified:wait-timeout` (never a pass, never a fail), and a flow path that leaves the "
              "flows directory is `unverified:flow`",
              expect={"messages[*].payload.polls": {"rule": "range", "min": 1, "max": 7}})
