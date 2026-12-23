"""P8-10 group 4: the read-only readers (`flow validate`, `profiles`, `sessions`) against what a caller or a file can throw at them.

`tests/test_mcp_readers.py` calls `mcp_server._call` in-process with HOME, TMPDIR and the XDG dirs on a fresh box. The cases run
the binary: `flow validate` and `profiles` and `sessions` on the CLI face (owners P8-22), the MCP-only behaviour (a flag-shaped
argument refused as a tool error, a digested answer) on the MCP face (P8-40). The in-process "writes nothing" snapshots are
`bt_readonly.py`; the three tests that PATCH a seam (a fake `_capture_json`, a lowered cap) are white-box and are not on the list.
"""
import json

from gen_boundary_cases import case, cli, drop, dup, mcp
from gen_security_cases import tool
import neutral

ENV = {"IRIS_CHROME": "/nonexistent"}
ESC = "\x1b"
BIDI = "‮"


def flow(steps, extra=None):
    d = {"format": 2, "header": {"iris_version": "x"}, "steps": steps}
    d.update(extra or {})
    return {"json": d}


GO = {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}}


def fv(cid, owner_note, path, state=None, files=None, **kw):
    return cli(cid, "P8-22", ["flow", "validate", path, "--json"], owner_note, "flow-validate", env=ENV, state=state or {},
               **({"files": files} if files else {}), **kw)


def _build():
    fv("bt-fv-valid", "a valid format-2 flow with one act step says `valid`, arm null, and names no session", "$TMP/f.json",
       {"files": {"$TMP/f.json": flow([GO])}})
    fv("bt-fv-invalid-typo-key", "a step with a mistyped key (`dwel`) is `invalid`, arm `invalid`, with the problems listed", "$TMP/f.json",
       {"files": {"$TMP/f.json": flow([dict(GO, dwel=3)])}})
    fv("bt-fv-missing-file", "a missing file is `unreadable`, never `invalid`", "$TMP/nope.json")
    fv("bt-fv-hostile-document", "a document whose step kind holds an ESC, an OSC title, a bidi override and a forged line is "
       "`invalid`, and the escape bytes never reach stdout: they are escaped once", "$TMP/f.json",
       {"files": {"$TMP/f.json": flow([{"kind": "x%s]0;pwn\x07%s forged line" % (ESC, BIDI), "verb": "click"}])}},
       forbid=[{"regex": "[\\x1b\\x07‮ ]"}])
    fv("bt-fv-hostile-path", "a path with ESC `[2J` and a bidi override names no file: `unreadable`, the path escaped once",
       "no%s[2Jfile%s.json" % (ESC, BIDI), forbid=[{"regex": "[\\x1b‮]"}])
    fv("bt-fv-climbs-out", "a relative path that climbs out of the flows directory is `unreadable`", "../../etc/passwd")
    fv("bt-fv-over-cap", "a file of 16 MiB and 5 bytes (a hole: nothing is read to find out) is `unreadable`, `larger than` the cap",
       "$TMP/huge.json", {"sparse": {"$TMP/huge.json": 16 * 1024 * 1024 + 5}})
    fv("bt-fv-deeply-nested", "5000 nested `[` is `unreadable` with a bounded reason that names the nesting, exit 1, JSON on stdout "
       "and no traceback (it was a RecursionError out of `json.loads`)", "$TMP/deep.json",
       {"files": {"$TMP/deep.json": '{"format": 2, "steps": [], "x": ' + "[" * 5000 + "]" * 5000 + "}"}})
    fv("bt-fv-nested-but-loadable", "a document nested 400 deep still answers (valid or invalid, never unreadable)", "$TMP/nested.json",
       {"files": {"$TMP/nested.json": '{"format": 2, "steps": [], "x": ' + "[" * 400 + "]" * 400 + "}"}})
    fv("bt-fv-device", "`/dev/zero` is `unreadable`, `not a regular file`, and nothing waits on it", "/dev/zero")
    fv("bt-fv-directory", "a directory is `unreadable`, `not a regular file`", "$TMP/home")
    fv("bt-fv-fifo", "a FIFO is `unreadable`, `not a regular file`, and the call does not wait for a writer", "$TMP/pipe.json",
       {"fifos": ["$TMP/pipe.json"]}, timeout_s=20)
    mcp("bt-fv-mcp-valid", "P8-40", [tool("iris_flow_validate", {"path": "$TMP/f.json"})],
        "over MCP `iris_flow_validate` needs no session and says `valid`: the payload has arm null and no `session`", "mcp-face",
        env=ENV, state={"files": {"$TMP/f.json": flow([GO])}})
    mcp("bt-fv-mcp-flag-shaped-path", "P8-40", [tool("iris_flow_validate", {"path": "--session=x"})],
        "a path that is shaped like a flag is a TOOL ERROR naming `path`, never passed on to the CLI as an option", "mcp-face", env=ENV)
    mcp("bt-fv-mcp-hostile-path", "P8-40", [tool("iris_flow_validate", {"path": "no%s[2Jfile%s.json" % (ESC, BIDI)})],
        "a hostile path over MCP: the answer carries it escaped, never raw", "mcp-face", env=ENV,
        forbid=[{"regex": "[\\x1b‮]"}])
    mcp("bt-fv-mcp-nested-answers", "P8-40", [tool("iris_flow_validate", {"path": "$TMP/deep.json"}),
                                              tool("iris_flow_validate", {"path": "$TMP/nested.json"})],
        "over MCP a 5000-deep nest is an unreadable ANSWER (not isError, not JSON-RPC -32603), and a modest nest still answers",
        "mcp-face", env=ENV,
        state={"files": {"$TMP/deep.json": '{"format": 2, "steps": [], "x": ' + "[" * 5000 + "]" * 5000 + "}",
                         "$TMP/nested.json": '{"format": 2, "steps": [], "x": ' + "[" * 400 + "]" * 400 + "}"}})
    mcp("bt-fv-mcp-very-large-problem-list", "P8-40", [tool("iris_flow_validate", {"path": "$TMP/many.json"})],
        "a document with 1000 bad steps comes back BOUNDED (the reply text under 120000 bytes) and a digested answer still names its "
        "arm `invalid`", "mcp-face", env=ENV,
        state={"files": {"$TMP/many.json": json.dumps({"format": 2, "header": {"iris_version": "x"}, "steps": [{"kind": "bogus"}] * 1000})}})

    cli("bt-pl-no-credential", "P8-22", ["profiles", "--json"],
        "no credential KEY or word reaches the listing: `login` is a boolean, and `password` and `passwd` appear nowhere, in any "
        "case", "profiles", env=ENV, forbid=[{"regex": "(?i)passw(or)?d"}])
    cli("bt-pl-repo-demo", "P8-22", ["profiles", "--repo", "demo", "--json"],
        "`--repo demo` narrows the listing to that one profile file", "profiles", env=ENV, state=neutral.with_local())
    cli("bt-pl-hostile-repo", "P8-22", ["profiles", "--repo", "nope%s[2J%s" % (ESC, BIDI), "--json"],
        "a hostile repo name is `unknown-repo` and is escaped once in the answer", "profiles", env=ENV,
        forbid=[{"regex": "[\\x1b‮]"}])
    mcp("bt-pl-mcp-flag-shaped-repo", "P8-40", [tool("iris_profiles", {"repo": "--everyone"})],
        "a repo named `--everyone` is never passed on as a flag: the answer lists no profiles", "mcp-face", env=ENV)
    mcp("bt-pl-mcp-hostile-repo", "P8-40", [tool("iris_profiles", {"repo": "nope%s[2J%s" % (ESC, BIDI)})],
        "a hostile repo name over MCP: `unknown-repo`, every string printable", "mcp-face", env=ENV,
        forbid=[{"regex": "[\\x1b‮]"}])

    cli("bt-sess-missing-not-created", "P8-22", ["sessions", "--json"],
        "with no state file, `sessions` lists nothing, says `persisted: false`, and creates neither the file nor a directory for it",
        "sessions-list", env=ENV, files={"tree": ["$TMP"], "forbid": ["$SESSIONS", "$IRIS_STATE", "$TMP/artifacts", "$TMP/slots"]})
    cli("bt-sess-corrupt-left-alone", "P8-22", ["sessions", "--json"],
        "a corrupt state file lists nothing, says `persisted: false` (a corrupt file is never 'no sessions'), and is left "
        "byte-identical", "sessions-list", env=ENV, state={"files": {"$SESSIONS": "{ not json at all \x00"}},
        files={"must": [{"path": "$SESSIONS", "kind": "text"}], "tree": ["$TMP"]})


_build()

# --- test_mcp_readers ---
case("mcp_readers::TestSessionsListingIsReadOnly::a_missing_state_file_is_not_created_and_reads_as_not_persisted",
     "bt-sess-missing-not-created", "bt-ro-cli-sessions", "sec-ro-writes-nothing-sessions")
case("mcp_readers::TestSessionsListingIsReadOnly::a_corrupt_state_file_is_left_byte_identical", "bt-sess-corrupt-left-alone")
case("mcp_readers::TestSessionsWithNothingRecorded::the_empty_box_is_untouched", "bt-sess-missing-not-created", "sessions-empty")
case("mcp_readers::TestProfilesListing::lists_every_shipped_profile_with_kind_and_remote", "profiles-list", "bt-ro-cli-profiles",
     "sec-ro-writes-nothing-profiles")
case("mcp_readers::TestProfilesListing::a_credential_key_never_appears", "bt-pl-no-credential")
case("mcp_readers::TestProfilesListing::one_repo_narrows_and_an_unknown_one_is_a_named_state", "bt-pl-repo-demo", "profiles-unknown-repo")
case("mcp_readers::TestProfilesListing::a_hostile_repo_name_is_escaped_and_cannot_pass_as_a_flag", "bt-pl-hostile-repo",
     "bt-pl-mcp-hostile-repo", "bt-pl-mcp-flag-shaped-repo")
case("mcp_readers::TestProfilesListing::a_declared_sandbox_is_listed_as_a_remote_sandbox_copy", "bt-sbx-list-row",
     note="sandboxes.json with a CA file and a pinned SPKI: the row is `sandbox`, remote, and carries no key material")
case("mcp_readers::TestFlowValidateOverMcp::it_needs_no_session_and_says_valid", "bt-fv-valid", "bt-fv-mcp-valid",
     "bt-ro-cli-flow-validate", "sec-ro-writes-nothing-flow-validate")
case("mcp_readers::TestFlowValidateOverMcp::an_invalid_document_lists_its_problems_and_is_not_a_pass", "bt-fv-invalid-typo-key")
case("mcp_readers::TestFlowValidateOverMcp::a_missing_file_is_unreadable_not_invalid", "bt-fv-missing-file")
case("mcp_readers::TestFlowValidateOverMcp::hostile_strings_in_the_document_are_escaped", "bt-fv-hostile-document")
case("mcp_readers::TestFlowValidateOverMcp::a_hostile_path_is_escaped_and_cannot_pass_as_a_flag", "bt-fv-hostile-path",
     "bt-fv-mcp-hostile-path", "bt-fv-mcp-flag-shaped-path")
case("mcp_readers::TestFlowValidateOverMcp::a_path_that_climbs_out_of_the_flows_directory_is_refused", "bt-fv-climbs-out")
case("mcp_readers::TestFlowValidateOverMcp::a_file_over_the_cap_is_refused_and_never_read_whole", "bt-fv-over-cap",
     note="the hole is never read to find out: the golden's reason is `larger than`; that no read exceeds the cap is a Rust unit test")
case("mcp_readers::TestFlowValidateOverMcp::a_deeply_nested_file_is_unreadable_not_an_internal_error", "bt-fv-mcp-nested-answers")
case("mcp_readers::TestFlowValidateOverMcp::a_deeply_nested_file_on_the_cli_is_json_and_exit_one_not_a_traceback", "bt-fv-deeply-nested")
case("mcp_readers::TestFlowValidateOverMcp::a_nested_but_loadable_file_still_answers", "bt-fv-nested-but-loadable", "bt-fv-mcp-nested-answers")
case("mcp_readers::TestFlowValidateOverMcp::a_device_a_directory_and_a_pipe_are_refused_not_read_or_waited_on", "bt-fv-device",
     "bt-fv-directory", "bt-fv-fifo")
case("mcp_readers::TestFlowValidateOverMcp::a_document_with_a_very_large_problem_list_comes_back_bounded", "bt-fv-mcp-very-large-problem-list")
