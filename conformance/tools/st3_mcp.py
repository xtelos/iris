"""P8-12 batch 3, group G: more states of a live session over MCP on a real browser (owner P8-40), one session on one page, one tool call per state."""
from bt_lib import act, sess_case
from gen_security_cases import tool
from st_mcp import OWNER, call

COVER = """<!doctype html><title>Cover</title>
<button id=buy style="position:absolute;left:300px;top:200px;width:140px;height:40px">Buy now</button>
<script>
buy.addEventListener('mouseenter', function () {
  var d = document.createElement('div');
  d.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.3)';
  document.body.appendChild(d);
});
</script>"""


def build():
    ref_cases()
    flow_cases()
    sess_case("st-mcp-act-a-cover-appears-on-hover", OWNER, "act",
              {"index.html": COVER},
              [act(role="button", name="Buy now", verb="click")],
              "a page that lays a cover over its own button the moment the pointer arrives: the press is refused before it lands, `unverified:moved-under-cursor`, and nothing is pressed")


REF_PAGE = """<!doctype html><title>Refs</title>
<button id=t>Target</button>
<button onmouseover="document.getElementById('t').textContent='Renamed'">Rename</button>
<button onmouseover="document.getElementById('t').remove()">Remove</button>"""


def ref_cases():
    obs = tool("iris_observe", {"session": "$sid"}, bind={"t": "payload.nodes[0].ref"})
    for slug, control, note in (("renamed", "Rename", "the node a ref names keeps its place and takes another accessible name (`Target` to `Renamed`) before the act: the ref is refused, and the answer names what the node became"),
                                ("removed", "Remove", "the node a ref names is removed from the page before the act: the ref is refused, and nothing is clicked")):
        sess_case("st-mcp-ref-after-the-node-is-" + slug, OWNER, "reidentify", {"index.html": REF_PAGE},
                  [obs, act(verb="hover", role="button", name=control), act(ref="$t", verb="click")], note)


def flow_cases():
    hdr = {"iris_version": None, "browser_build": None, "profile": None, "route": None, "viewport": None, "dpr": None, "network_policy": "target", "swiftshader": None, "device": None}
    step = {"kind": "act", "verb": "teleport", "locator": {"role": "button", "name": "Target"}}
    sess_case("st-mcp-flow-act-step-with-an-unknown-verb", OWNER, "act-steps", {"index.html": REF_PAGE}, [call("iris_flow", action="run", path="odd-verb.json")],
              "a flow whose act step names a verb iris does not have is never skipped or guessed at: the step is `unverified:unknown-verb`",
              state={"files": {"$CFG/iris/flows/odd-verb.json": {"json": {"format": 3, "header": hdr, "steps": [step]}}}})
    sess_case("st-mcp-flow-navigate-step-with-a-url-chrome-would-misread", OWNER, "act-steps", {"index.html": REF_PAGE}, [call("iris_flow", action="run", path="odd-url.json")],
              "a flow whose navigate step names `http:evil.example` (no `//`, which Chrome would read as another host than the text names) is refused before anything is sent: `refused:url`",
              state={"files": {"$CFG/iris/flows/odd-url.json": {"json": {"format": 3, "header": hdr, "steps": [{"kind": "navigate", "url": "http:evil.example/"}]}}}})
