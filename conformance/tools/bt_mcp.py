"""P8-10 group 6: the MCP server's protocol, its two eras, its argument doors and its transport, over real stdio.

`tests/test_mcp_server.py`, `test_mcp_survives.py`, `test_mcp_schema.py` and `test_mcp_tools_run.py` call `mcp_server.handle`,
`_call` and `serve` in-process. A case drives `iris mcp` over stdio with the same messages and records every line the server
writes (an unsolicited line is part of the answer). All are MCP-face cases, so every owner is P8-40 (`mcp-protocol`, `mcp-face`).
The tests that RAISE inside a tool (a patched `TOOL_IMPL`, a closed stdout) cannot be made at the boundary without a seam: they
are dropped as `stand-in`, to be reached by P8-40's fault row and P8-11's stand-in.
"""
from gen_boundary_cases import case, drop, dup, extra, mcp
from gen_security_cases import raw_call, tool

OWNER = "P8-40"
ENV = {"IRIS_CHROME": "/nonexistent"}
META_KEY = "io.modelcontextprotocol/protocolVersion"
MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def meta(version=MODERN):
    return {"_meta": {META_KEY: version}}


def req(method, params=None):
    step = {"method": method}
    if params is not None:
        step["params"] = params
    return step


def case_(cid, script, note, tag="mcp-protocol", init=False, **kw):
    kw.setdefault("env", ENV)
    return mcp(cid, OWNER, script, note, tag, init=init, **kw)


def line(text, reply="any"):
    return {"raw": text, "reply": reply}


def _build():
    # the handshake ------------------------------------------------------------------------------------------------------------
    case_("bt-mcp-init-empty-params", [req("initialize", {})], "initialize with empty params answers the server's own protocol version")
    case_("bt-mcp-init-echoes-version", [req("initialize", {"protocolVersion": v}) for v in ("2025-11-25", "2025-03-26", "2024-11-05")],
          "initialize echoes a legacy version the client asked for, instead of answering with the server's own")
    case_("bt-mcp-init-unknown-version", [req("initialize", {"protocolVersion": "1900-01-01"})],
          "an unrecognised handshake version falls back to the server's own")
    case_("bt-mcp-init-legacy-asks-modern", [req("initialize", {"protocolVersion": MODERN})],
          "a legacy initialize that names the modern version is NOT negotiated up: the answer is the server's legacy version")
    case_("bt-mcp-init-under-modern-meta", [req("initialize", dict({"protocolVersion": "2025-06-18"}, **meta()))],
          "initialize is never decorated, even under modern _meta: it answers 2025-06-18 with no resultType")
    # the two eras --------------------------------------------------------------------------------------------------------------
    case_("bt-mcp-discover", [req("server/discover", meta())], "server/discover answers `complete`, supports 2026-07-28 only, names the server")
    case_("bt-mcp-modern-tools-list", [req("tools/list", meta())],
          "a modern tools/list is complete, cacheable (ttlMs, cacheScope) and carries the same annotations as the legacy one")
    case_("bt-mcp-modern-unsupported-version",
          [req("tools/list", meta("1900-01-01"))] + [req("tools/list", meta(v)) for v in LEGACY],
          "an unsupported modern version, and each LEGACY revision named in modern _meta, is the spec error -32022 naming what is supported "
          "(the era is the VALUE of the key, not its presence)")
    case_("bt-mcp-modern-bad-version-cannot-smuggle-a-call", [dict(req("tools/call", dict({"name": "iris_verify", "arguments": {}}, **meta("1900-01-01"))))],
          "an unsupported version is refused BEFORE dispatch: a tools/call under it is -32022 and runs nothing")
    case_("bt-mcp-malformed-meta", [req("tools/list", {"_meta": m}) for m in ("nope", 42, [], {META_KEY: 7})],
          "a malformed _meta (a string, a number, a list, a non-string version) is read as legacy: the result is exactly {tools}")
    case_("bt-mcp-legacy-gains-no-modern-field", [req("tools/list"), req("ping"), req("initialize", {"protocolVersion": "2025-11-25"}),
                                                  req("tools/call", {"name": "iris_doctor", "arguments": {}})],
          "with no modern _meta, no answer gains resultType, ttlMs or cacheScope")
    # tools/call doors ---------------------------------------------------------------------------------------------------------
    case_("bt-mcp-legacy-call-doors", [req("tools/call", {"name": "iris_doctor", "arguments": {}}),
                                       req("tools/call", {"name": "nope", "arguments": {}}),
                                       req("tools/call", {"name": "iris_shoot", "arguments": {}}),
                                       req("tools/call", "junk"),
                                       req("tools/call", {"name": "iris_doctor", "arguments": "x"})],
          "a legacy tools/call never gains resultType: a success, an unknown tool, a missing required argument, junk params and "
          "non-object arguments are each an undecorated answer (an isError result, never a crash)")
    case_("bt-mcp-modern-call-doors", [req("tools/call", dict({"name": "iris_doctor", "arguments": {}}, **meta())),
                                       req("tools/call", dict({"name": "nope", "arguments": {}}, **meta())),
                                       req("tools/call", dict({"name": "iris_shoot", "arguments": {}}, **meta())),
                                       req("tools/call", dict({"name": "iris_doctor", "arguments": "x"}, **meta()))],
          "under modern _meta EVERY tools/call result carries resultType `complete`, isError replies included: success, unknown tool, "
          "missing required argument, non-object arguments")
    case_("bt-mcp-legacy-revision-in-meta-call", [req("tools/call", dict({"name": "iris_doctor", "arguments": {}}, **meta("2025-06-18")))],
          "a tools/call that names a LEGACY revision in modern _meta is refused (-32022), not decorated")
    case_("bt-mcp-initialize-beside-a-modern-call",
          [req("initialize", {"protocolVersion": "2025-06-18"}), req("tools/call", dict({"name": "iris_doctor", "arguments": {}}, **meta()))],
          "initialize stays undecorated beside a modern tools/call on the same server")
    case_("bt-mcp-ping-both-eras", [req("ping"), req("ping", meta())], "ping answers in both eras, decorated only under modern _meta")
    case_("bt-mcp-unknown-method-both-eras", [req("nope/nothing"), req("nope/nothing", meta())],
          "an unknown method is a JSON-RPC method-not-found error in both eras, never decorated")
    # notifications never run a tool -----------------------------------------------------------------------------------------
    for slug, params in (("legacy", {}), ("modern", meta())):
        mcp("bt-mcp-%s-notification-runs-nothing" % slug, OWNER,
            [{"notify": "tools/call", "params": dict({"name": "iris_shoot", "arguments": {"url": "$FIXTURE_URL/x.html", "out": "n.png"}}, **params)},
             req("ping")],
            "a tools/call with no id is a notification: no answer is due and the tool does not run for effect either (`iris_shoot` "
            "would have written n.png and spawned a browser; the PNG is absent and a ping is still answered)", "mcp-protocol",
            env={"IRIS_CHROME": "$REAL_CHROME"}, needs=["browser"], fixture={"files": {"x.html": "<!doctype html><title>x</title><body>x</body>"}},
            files={"forbid": ["$TMP/artifacts/n.png"], "tree": ["$TMP"]}, timeout_s=60)
    # argument doors -------------------------------------------------------------------------------------------------------
    case_("bt-mcp-bad-typed-args", [tool("iris_ports", {"port": "abc"}), tool("iris_verify", {"repo": "x", "dpr": "notint"}),
                                     tool("iris_shoot", {"url": "--help"})],
          "an argument of the wrong type, and a url that is a flag, is an isError tool result for each: argparse's exit never "
          "ends the server and its help text never lands on the JSON-RPC channel (an unsolicited line would show in the golden)",
          tag="mcp-face")
    case_("bt-mcp-missing-required-arg", [tool("iris_shoot", {})], "a missing required argument is a clean named error that names `url`",
          tag="mcp-face")
    case_("bt-mcp-loop-survives-a-bad-call", [tool("iris_ports", {"port": "abc"}), tool("iris_ports", {"port": 5999})],
          "a bad call in the middle does not stop the server: the next call is answered", tag="mcp-face", init=True)
    case_("bt-mcp-enum-refused-by-name",
          [tool("iris_act", {"session": "s", "verb": "explode"}), tool("iris_check", {"session": "s", "check": "vibes"}),
           tool("iris_record", {"url": "http://x/", "path": "x.mp4", "cursor": "laser"})],
          "a value outside a closed vocabulary is refused by property name and value with `choose one of`", tag="mcp-face", init=True)
    case_("bt-mcp-enum-not-a-string", [tool("iris_act", {"session": "s", "verb": v}) for v in (5, None, ["click"], {"v": 1}, True)],
          "a non-string where a vocabulary word belongs is refused, never stringified, and the refusal names `verb`", tag="mcp-face", init=True)
    case_("bt-mcp-enum-hostile-value", [tool("iris_act", {"session": "s", "verb": "click\x1b[2J‮" + "A" * 5000})],
          "a hostile enum value is escaped and bounded in the refusal: no ESC, no bidi override, under 600 characters", tag="mcp-face",
          init=True, forbid=[{"regex": "[\\x1b‮]"}])
    case_("bt-mcp-enum-member-passes", [tool("iris_act", {"session": "nope", "verb": "click"})],
          "the control: a member of the enum passes the door and is refused LATER (unknown session), not with `choose one of`",
          tag="mcp-face", init=True)
    case_("bt-mcp-tools-callable", [tool("iris_doctor", {}), tool("iris_ports", {"port": 59997}),
                                    tool("iris_shoot", {"url": "http://localhost:59997/nope"}), tool("iris_verify", {"repo": "no-such-repo"}),
                                    tool("iris_shoot", {"url": "http://localhost:59997/nope", "dpr": 2})],
          "each tool answers a client's minimal arguments through tools/call with no isError: the doctor, ports, a shoot of a dead port "
          "(not a pass), a verify of an unknown repo (unverified), and a shoot with the dpr its schema advertises", tag="mcp-face",
          init=True)
    # the transport --------------------------------------------------------------------------------------------------------
    ping = req("ping")
    case_("bt-mcp-parse-error-null-id", [line("{not json"), ping], "an unparseable line is answered with a -32700 parse error whose id is null, and the next request is answered")
    case_("bt-mcp-deeply-nested-line", [line('{"jsonrpc":"2.0","id":9,"method":"ping","params":' + "[" * 5000 + "]" * 5000 + "}"), ping],
          "a deeply nested line is answered (-32700), not dropped: the client would wait on its id forever")
    case_("bt-mcp-non-object-messages", [line("5"), line('"s"'), line("null"), line("true"), ping],
          "a message that is not an object is -32600 invalid request, four times, and the next request is answered")
    case_("bt-mcp-batch-of-non-objects", [line("[1, 2]"), ping], "a list is a batch, and each member that is not an object is its own -32600 error in ONE array line")
    case_("bt-mcp-batch-reply-one-array", [line('[{"jsonrpc":"2.0","id":11,"method":"ping"},{"jsonrpc":"2.0","id":12,"method":"ping"}]'), ping],
          "a batch of two pings is answered with ONE array line")
    case_("bt-mcp-notification-method-with-an-id", [{"raw": '{"jsonrpc":"2.0","id":$RPC_ID,"method":"notifications/initialized"}'},
                                                     line('{"jsonrpc":"2.0","method":"notifications/initialized"}', "none"), ping],
          "`notifications/initialized` sent WITH an id is answered -32600 for that id; sent without one it gets no reply at all")
    case_("bt-mcp-cancel-finished-or-unknown", [req("ping"), {"notify": "notifications/cancelled", "params": {"requestId": 1}},
                                                {"notify": "notifications/cancelled", "params": {"requestId": 99}}, req("ping")],
          "a cancel for a request that already finished, and one for an id nobody sent, changes nothing: no reply, and the next ping is answered")
    case_("bt-mcp-blank-lines", [line("", "none"), line("   ", "none"), ping], "a blank line and a line of spaces are skipped, and a valid request after them is answered")


_build()

_EXTRAS = {
    "bt-mcp-modern-unsupported-version": "TestDualEra's unsupported-version tests build their message through a helper this rule does not list; the property is boundary",
    "bt-mcp-modern-bad-version-cannot-smuggle-a-call": "the version check runs before dispatch (its test stubs a tool to see that nothing ran; here the call is iris_verify with no repo, so a run would be a different error)",
    "bt-mcp-legacy-revision-in-meta-call": "the legacy-revision-in-meta test asserts through a helper that is not on the list",
    "bt-mcp-initialize-beside-a-modern-call": "initialize beside a modern call, same server, one script",
    "bt-mcp-ping-both-eras": "ping in both eras has no listed test of its own; it is the control the other era cases lean on",
    "bt-mcp-unknown-method-both-eras": "method-not-found in both eras has no listed test of its own",
    "bt-mcp-init-under-modern-meta": "TestDualEra's `initialize is never decorated` builds its message through a helper off the list",
    "bt-mcp-discover": "server/discover (TestDualEra, off the list because it builds the message through a helper)",
    "bt-mcp-modern-tools-list": "the modern tools/list (TestDualEra, off the list for the same reason)",
}
for _cid, _why in _EXTRAS.items():
    extra(_cid, _why)

R = "mcp_server::"
case(R + "TestProtocol::initialize_returns_the_protocol_version", "bt-mcp-init-empty-params")
dup(R + "TestProtocol::tools_list_returns_every_tool", "sec-ro-tools-list-annotations", note="the golden of tools/list holds every tool whole")
case(R + "TestProtocol::unknown_tool_is_a_tool_error_not_a_crash", "bt-mcp-legacy-call-doors")
case(R + "TestProtocol::non_dict_params_is_a_tool_error_not_an_attributeerror", "bt-mcp-legacy-call-doors")
drop(R + "TestProtocol::a_call_with_no_id_is_a_notification_and_the_tool_does_not_run", "stand-in",
     "asserts a patched tool did not run: at the boundary the same property is `bt-mcp-legacy-notification-runs-nothing` (a real "
     "`iris_shoot` would have left a PNG), which needs a browser, so the no-browser form is that case's twin only in the full leg")
case(R + "TestDualEra::no_legacy_response_gains_a_modern_only_field", "bt-mcp-legacy-gains-no-modern-field")
case(R + "TestDualEra::legacy_initialize_never_negotiates_a_modern_version", "bt-mcp-init-legacy-asks-modern")
case(R + "TestDualEra::initialize_now_echoes_the_clients_version_instead_of_ignoring_it", "bt-mcp-init-echoes-version")
case(R + "TestDualEra::an_unrecognised_handshake_version_still_falls_back", "bt-mcp-init-unknown-version")
case(R + "TestDualEra::a_malformed_meta_is_read_as_legacy_not_as_a_crash", "bt-mcp-malformed-meta")
case(R + "TestModernToolsCall::a_legacy_call_never_gains_result_type_success_or_error", "bt-mcp-legacy-call-doors")
case(R + "TestModernToolsCall::a_legacy_call_with_junk_params_stays_undecorated", "bt-mcp-legacy-call-doors")
case(R + "TestEveryToolsCallDoor::every_result_door_is_decorated_exactly_when_modern", "bt-mcp-modern-call-doors", "bt-mcp-legacy-call-doors")
case(R + "TestEveryToolsCallDoor::a_notification_gets_no_reply_in_either_era", "bt-mcp-legacy-notification-runs-nothing",
     "bt-mcp-modern-notification-runs-nothing")
case(R + "TestRealStdioRoundTripInBothEras::the_legacy_era_round_trip_has_no_result_type_anywhere", "bt-mcp-legacy-call-doors",
     "bt-mcp-legacy-gains-no-modern-field")
case(R + "TestRealStdioRoundTripInBothEras::the_modern_era_round_trip_decorates_every_tools_call_reply", "bt-mcp-modern-call-doors",
     "bt-mcp-modern-tools-list", "bt-mcp-discover")
case(R + "TestMalformedArgsDoNotKillTheServer::a_bad_typed_arg_is_an_isError_not_a_SystemExit", "bt-mcp-bad-typed-args")
case(R + "TestMalformedArgsDoNotKillTheServer::argparse_output_does_not_corrupt_stdout", "bt-mcp-bad-typed-args")
case(R + "TestMalformedArgsDoNotKillTheServer::a_missing_required_arg_is_a_clean_named_error", "bt-mcp-missing-required-arg")
case(R + "TestMalformedArgsDoNotKillTheServer::the_whole_serve_loop_survives_a_bad_tool_call", "bt-mcp-loop-survives-a-bad-call")
case("mcp_tools_run::TestEveryToolIsActuallyCallable::every_tool_survives_being_called_through_handle", "bt-mcp-tools-callable")
case("mcp_schema::TestTheVocabulariesAreEnums::the_handler_refuses_a_value_outside_the_enum_by_name", "bt-mcp-enum-refused-by-name")
case("mcp_schema::TestTheVocabulariesAreEnums::a_non_string_value_is_refused_not_stringified", "bt-mcp-enum-not-a-string")
case("mcp_schema::TestTheVocabulariesAreEnums::a_hostile_value_is_escaped_and_bounded_in_the_refusal", "bt-mcp-enum-hostile-value")
case("mcp_schema::TestTheVocabulariesAreEnums::a_member_still_passes_the_gate_it_is_only_a_door", "bt-mcp-enum-member-passes")
dup("mcp_diet::TestNothingIsPastTheClientsCut::the_served_list_is_the_checked_list", "sec-ro-tools-list-annotations",
    note="the golden of tools/list holds every tool, schema and description whole, so a description past the client's cut is a difference")
dup("mcp_server::TestToolListSizeCeiling::*", "sec-ro-tools-list-annotations",
    note="the measured size of the served list is the size of its golden; the ceiling itself is a property of the Rust list, checked by its schema-hash row (P8-40)")
case("mcp_schema::TestEveryNumberIsBounded::a_bound_the_server_advertises_is_one_it_keeps_dpr", "sec-num-mcp-shoot",
     "bt-mcp-tools-callable", note="the dpr bound is the schema's (in the tools/list golden) and is kept by the door (sec-num-mcp-shoot)")

# test_mcp_survives -- the transport half is cases, the half that needs a tool to raise is not -------------------------------
S = "mcp_survives::"
case(S + "TestServeNeverSwallowsARequest::an_unparseable_line_is_answered_with_a_null_id_parse_error", "bt-mcp-parse-error-null-id")
case(S + "TestServeNeverSwallowsARequest::a_deeply_nested_line_is_answered_not_dropped", "bt-mcp-deeply-nested-line")
case(S + "TestServeNeverSwallowsARequest::a_message_that_is_not_an_object_is_an_invalid_request", "bt-mcp-non-object-messages")
case(S + "TestServeNeverSwallowsARequest::a_list_is_a_batch_and_each_member_that_is_not_an_object_is_its_own_error", "bt-mcp-batch-of-non-objects")
case(S + "TestServeNeverSwallowsARequest::a_notification_method_sent_with_an_id_is_answered", "bt-mcp-notification-method-with-an-id")
case(S + "TestServeNeverSwallowsARequest::a_blank_line_is_still_skipped_and_a_valid_request_answered", "bt-mcp-blank-lines")
case(S + "TestBatches::serve_writes_a_batch_reply_as_one_array_line", "bt-mcp-batch-reply-one-array")
drop(S + "TestServeNeverSwallowsARequest::an_undecodable_chunk_does_not_end_the_loop", "unobservable",
     "feeds a UnicodeDecodeError out of the input STREAM object; over a real pipe the byte that causes it (0xFF) cannot be written "
     "in a case, which is JSON text. The invalid-UTF-8 line is a Rust unit test of the line reader")
drop(S + "TestServeNeverSwallowsARequest::an_input_that_cannot_be_read_ends_the_loop_without_raising", "unobservable",
     "an input that raises OSError on read has no real-pipe form a case can set up (EIO on stdin)")
drop(S + "TestInvalidUtf8IsRefusedNotRewritten::*", "unobservable",
     "the bad line is invalid UTF-8 bytes, which a case (JSON text) cannot carry; the neighbours-answered half is `bt-mcp-parse-error-null-id`")
drop(S + "TestCallAnswersForAnyException::*", "stand-in",
     "needs a tool that raises: the frozen Python's only way is a replaced `TOOL_IMPL` entry, a seam; P8-40's fault row (one failing "
     "call does not end the server) reaches the same property with a stand-in browser fault, and the -32603 spelling is owned there")
drop(S + "TestNoCredentialInAnyErrorAnswer::*", "stand-in",
     "needs a tool that raises an exception whose message holds a configured password: a seam; the property (no credential in any error "
     "answer) is held at the boundary by the P8-09 credential rows, and by P8-40's fault row for the raise")
drop(S + "TestShortPasswordsDoNotMangleEveryErrorMessage::*", "white-box",
     "asserts the scrub function over short passwords on a synthetic message; no boundary input makes iris print such a message")
