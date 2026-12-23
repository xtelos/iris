"""P8-40 stage 6: the two seams of the done-when that need two requests in flight at once, RECORDED from the frozen Python like every other case.

The harness answers one request at a time unless a raw step says `reply: none`: that line is written and not awaited, and `stamped: true` says the server WILL answer it (so the stamp
check counts one answered invocation). The long call is `iris_pause`, which holds its session for N seconds and answers `paused`.

  * `st-mcp-ping-while-another-session-runs-a-long-call`: a `ping` (and a call on the OTHER session) sent while a 1.5 s pause is in flight. The frozen server is serial, so the
    ping waits out the pause (C-20, entry `mcp-ping-wait`); the Rust server answers it at once. The case declares the one range that holds for both (0 to 30 s), and the Rust bound (inside
    100 ms) is `rust/crates/iris/tests/mcp_seams.rs`. Every other field is exact: the long call's own answer arrives as an unsolicited line in both servers, and it must be the same line.
  * `st-mcp-cancel-of-a-queued-call-leaves-the-session-usable`: a `notifications/cancelled` for a call queued behind the pause. The frozen server drops a QUEUED call
    unanswered and ignores a cancel for a running one (it cannot interrupt a call), so only the queued form is a case; the running form is a Rust-only behaviour listed in
    `ALLOWED-DIFFERENCES.md` (intended differences, C-20) and held by `mcp_seams.rs`. The next call on the same session is answered: the session is usable.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B, INIT, closed, opened, tool

OWNER = "P8-40"
PAGE = "<!doctype html><meta charset=utf-8><title>Seam</title><button id=a>Save</button><p>Some words on the page.</p>"
ENV = dict(ENV_B, IRIS_BROWSER_SLOTS="4")


def _pause(sid, seconds):
    """A `tools/call iris_pause` written and not awaited (`$RPC_ID` is the id the harness numbers it with); the server answers it, so it stamps."""
    return {"raw": '{"jsonrpc":"2.0","id":$RPC_ID,"method":"tools/call","params":{"name":"iris_pause","arguments":{"session":"%s","seconds":%s}}}' % (sid, seconds),
            "reply": "none", "stamped": True}


def build():
    s1 = opened("$FIXTURE_URL/index.html")
    s1["bind"] = {"sid1": "payload.session"}
    s2 = opened("$FIXTURE_URL/index.html")
    s2["bind"] = {"sid2": "payload.session"}
    script = [s1, s2, _pause("$sid1", 1.5), {"method": "ping", "time": True},
              tool("iris_observe", {"session": "$sid2", "settle": 0}), closed("$sid1"), closed("$sid2")]
    gsc.mcp("st-mcp-ping-while-another-session-runs-a-long-call", OWNER, script,
            "two sessions; a 1.5 s `iris_pause` on the first is in flight when a `ping` and an `iris_observe` of the second arrive. The frozen server answers them after the pause "
            "(it is serial, C-20), the Rust server at once; the case holds what is the same (every answer, the pause's own answer as an unsolicited line) and a range on the ping's wait",
            "mcp-protocol", env=ENV, session_rules=True, needs=["browser"], fixture={"files": {"index.html": PAGE}},
            expect={"messages[*].elapsed_s": {"rule": "range", "min": 0, "max": 30}}, timeout_s=120)
    script = [s1, _pause("$sid1", 1.5),
              {"raw": '{"jsonrpc":"2.0","id":$RPC_ID,"method":"tools/call","params":{"name":"iris_observe","arguments":{"session":"$sid1","settle":0}}}', "reply": "none"},
              {"notify": "notifications/cancelled", "params": {"requestId": 4}},
              tool("iris_observe", {"session": "$sid1", "settle": 0}), closed("$sid1")]
    gsc.mcp("st-mcp-cancel-of-a-queued-call-leaves-the-session-usable", OWNER, script,
            "a 1.5 s `iris_pause` is in flight on the session and an `iris_observe` of it (request 4) queues behind it; the client cancels request 4. The queued call is dropped unanswered "
            "(one stamp line fewer than calls sent), and the NEXT `iris_observe` of the same session is answered: a cancel leaves the session usable",
            "mcp-protocol", env=ENV, session_rules=True, needs=["browser"], fixture={"files": {"index.html": PAGE}}, timeout_s=120)
