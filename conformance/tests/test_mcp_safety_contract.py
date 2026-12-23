"""What the MCP tools claim about themselves, read from the Rust tree's own tool table (the first half of the old `tests/test_safety_contract.py`).

Every assertion here is a decision someone already made deliberately. If you are here because a check went red, that is the file working: you
widened iris's reach or changed what it claims about itself, and the diff is asking you to say so out loud. Widening is allowed. Widening by
accident is not.

The subject is `rust/crates/iris-mcp/data/tools.json`, the descriptors `tools/list` answers (compiled into `iris-mcp`; the Rust test
`rust/crates/iris-mcp/tests/table.rs` holds it byte-equal to `conformance/contract/mcp.json`, which the frozen Python's server wrote). This
file reads no Python and no binary. The set below is a LITERAL, deliberately not read from the contract it is compared with.

The rule (CLAUDE.md, Directives): a tool that CHANGES anything claims NOTHING, because plan mode ignores `permissions.allow` for MCP and
honours only the annotation, so the annotation is the one thing between a prompt and a tool that spawns a process without asking. A tool
earns `readOnlyHint` only by a measurement (nothing written, nothing spawned that outlives the call), never by an argument that it "only reads
the page": the hint is about what the TOOL does to the box.

What is not carried from the Python file: "every declared tool is implemented" (`TOOLS` against `TOOL_IMPL` of the deleted `mcp_server.py`;
the Rust half is the dispatch table's own tests in `iris-mcp`), and the proof set `test_mcp_readers.PROVEN` (the measurements live in the gotchas
and in the Rust `the_five_read_only_tools_write_nothing`).

It also holds the other thing the old file pinned about the tree's source: no source names the full ms-playwright chromium, and none runs
Chrome's one-shot screenshot flag (an unbounded blind wait on `load`), scanned over the Rust crates, with the two files that name the flag to
REFUSE it listed by name.
"""
import json
import os
import shutil
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS_JSON = os.path.join(REPO, "rust", "crates", "iris-mcp", "data", "tools.json")
CONTRACT = os.path.join(REPO, "conformance", "contract", "mcp.json")

#: The ONLY tools that CHANGE nothing: nothing written, and nothing spawned that outlives the call or leaves a trace behind it.
#: `iris_doctor` execs the binary (`--version`), which created no file under an empty HOME, TMPDIR and XDG dirs (re-measured, pinned
#: by `rust/crates/iris/tests/doctor_native.rs`); `iris_ports` shells out to lsof on the same terms; `iris_flow_validate` reads one file
#: and runs a pure validator; `iris_profiles` lists in-memory profiles and a declared-sandbox file; `iris_sessions` reads the registry
#: write-free. `validate` is a SEPARATE tool and not a mode of `iris_flow`, because a mode of a tool that acts cannot honestly claim the hint.
MAY_CLAIM_READ_ONLY = {"iris_doctor", "iris_ports", "iris_flow_validate", "iris_profiles", "iris_sessions"}

TRIPLE = {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False}


def _tools():
    with open(TOOLS_JSON, encoding="utf-8") as fh:
        return json.load(fh)


def _tool(name):
    return next(t for t in _tools() if t["name"] == name)


class TestReadOnlyClaimsAreTrue(unittest.TestCase):
    def test_only_the_readers_claim_read_only(self):
        claiming = {t["name"] for t in _tools() if t.get("annotations", {}).get("readOnlyHint")}
        self.assertEqual(claiming, MAY_CLAIM_READ_ONLY)

    def test_the_writers_claim_nothing(self):
        # iris_shoot and iris_verify spawn a browser and write PNGs. A prompt on them is CORRECT behaviour. Claiming readOnlyHint to
        # buy a quieter plan mode would be a false green, which is the one thing iris exists to refuse.
        for t in _tools():
            if t["name"] not in MAY_CLAIM_READ_ONLY:
                self.assertNotIn("annotations", t, "%s spawns or writes; it must claim nothing" % t["name"])

    def test_readers_ship_the_full_triple(self):
        for t in _tools():
            if t["name"] in MAY_CLAIM_READ_ONLY:
                self.assertEqual(t["annotations"], TRIPLE, t["name"])

    def test_the_set_is_the_contracts_set_and_the_tool_names_are_the_contracts(self):
        with open(CONTRACT, encoding="utf-8") as fh:
            contract = json.load(fh)
        self.assertEqual(set(contract["read_only_tools"]), MAY_CLAIM_READ_ONLY)
        self.assertEqual([t["name"] for t in _tools()], [t["name"] for t in contract["tools"]])

    def test_the_tools_the_contract_is_about_are_there_so_it_is_not_vacuous(self):
        # `iris_serve` / `iris_down` (lifecycle), `iris_open` / `iris_close` (a browser spawned and killed), `iris_observe` (drives a live
        # browser: "it only reads the page" is the argument that would justify a hint here, and it is wrong).
        names = {t["name"] for t in _tools()}
        for name in ("iris_serve", "iris_down", "iris_open", "iris_close", "iris_observe", "iris_measure", "iris_wait", "iris_upload",
                     "iris_record_start", "iris_record_stop", "iris_flow", "iris_shoot", "iris_verify"):
            self.assertIn(name, names)
            self.assertNotIn(name, MAY_CLAIM_READ_ONLY)
            self.assertNotIn("annotations", _tool(name), name)

    def test_the_waiting_tool_says_it_is_not_read_only(self):
        # `iris_wait` changes nothing on the page, and that is the argument that would justify a hint: it drives a live session's browser
        # (a network-idle wait switches the Network domain on for its length), holds the call lease (a write) for up to 120 s and writes
        # a `wait` step into the session log.
        self.assertIn("not read-only", _tool("iris_wait")["description"])

    def test_the_upload_tool_says_it_sends_a_local_file_into_a_page(self):
        # `iris_upload` reads a LOCAL FILE into a page that may be remote: the clearest tool in the list that must prompt.
        tool = _tool("iris_upload")
        self.assertIn("not read-only", tool["description"])
        self.assertIn("THE PAGE CAN READ WHAT IT IS GIVEN", tool["description"])
        self.assertIs(tool["inputSchema"]["additionalProperties"], False)
        self.assertEqual(set(tool["inputSchema"]["properties"]), {"session", "ref", "paths"})

    def test_the_live_take_tools_claim_nothing_and_say_so(self):
        for name in ("iris_record_start", "iris_record_stop"):
            tool = _tool(name)
            self.assertIn("not read-only", tool["description"], name)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False, name)
        self.assertEqual(set(_tool("iris_record_start")["inputSchema"]["properties"]),
                         {"session", "out", "outside_root", "show_typing"})

    def test_a_mode_of_a_tool_that_acts_does_not_claim_the_hint(self):
        # `flow validate` is its own read-only tool. `iris_flow` saves and replays into a live session, so it claims nothing, and it
        # must not grow a `validate` mode that borrows the hint.
        flow = _tool("iris_flow")
        self.assertNotIn("annotations", flow)
        self.assertNotIn("validate", flow["inputSchema"]["properties"]["action"]["enum"])
        self.assertIn("iris_flow_validate", MAY_CLAIM_READ_ONLY)

    def test_the_read_only_listings_carry_no_session_argument(self):
        # A session-carrying call takes the box-wide call lease (a write), skipped only for a tool that claims read-only; a listing has
        # no session to lease, so none is accepted.
        for name in ("iris_profiles", "iris_sessions", "iris_flow_validate"):
            self.assertNotIn("session", _tool(name)["inputSchema"].get("properties", {}), name)


#: The Rust files that spell the screenshot flag in order to REFUSE it (a launcher's refusal list, and the test that drives it). Any other
#: source naming it is a use.
NAMES_THE_FLAG_TO_REFUSE_IT = {
    "rust/crates/iris-cdp/src/launch.rs",
    "rust/crates/iris-cdp/tests/real_navigation.rs",
}


def _rust_files(root):
    """Every file under `<root>/rust/crates`, any depth, as bytes' paths. Bytes, not text, so a file in any encoding is read."""
    for here, dirs, names in os.walk(os.path.join(root, "rust", "crates")):
        dirs[:] = sorted(d for d in dirs if d not in ("target", "__pycache__"))
        for name in sorted(names):
            yield os.path.join(here, name)


def _offenders(root, needle):
    needle = needle.encode()
    found = []
    for path in _rust_files(root):
        with open(path, "rb") as fh:
            if needle in fh.read():
                found.append(os.path.relpath(path, root))
    return found


class TestIrisNeverUsesTheBrokenBinary(unittest.TestCase):
    def test_no_source_references_the_full_chromium_glob(self):
        self.assertEqual(_offenders(REPO, "chromium-*/chrome-linux64"), [],
                         "references the full-chromium glob; it hangs on this box and must never be a fallback")

    def test_no_source_runs_the_screenshot_flag_except_to_refuse_it(self):
        self.assertEqual(set(_offenders(REPO, "--screenshot")) - NAMES_THE_FLAG_TO_REFUSE_IT, set(),
                         "uses --screenshot, an unbounded blind wait on load")

    def test_the_two_refusing_files_do_name_it_so_the_list_is_not_stale(self):
        self.assertEqual(set(_offenders(REPO, "--screenshot")), NAMES_THE_FLAG_TO_REFUSE_IT)

    def test_iris_doctor_does_not_check_for_the_hook(self):
        # Ruled 2026-09-22: doctor is about the browser and stays read-only.
        self.assertEqual(_offenders(REPO, "hooksPath"), [])
        self.assertEqual(_offenders(REPO, ".githooks"), [])

    def test_the_scans_read_what_the_tree_contains_not_a_subset(self):
        seen = {os.path.join(h, n) for h, ds, ns in os.walk(os.path.join(REPO, "rust", "crates"))
                if not {"target", "__pycache__"} & set(h.split(os.sep)) for n in ns}   # what _rust_files leaves out, and a Rust test that runs a
        # python helper in the tree (tests/data/tls_scenarios.py) writes a __pycache__ there, beside this one when the gate runs them together
        self.assertEqual(set(_rust_files(REPO)), seen)
        self.assertTrue(any(p.endswith(".rs") for p in seen))

    def test_the_scans_reach_a_planted_file_at_any_depth_in_any_kind_of_file(self):
        root = tempfile.mkdtemp(prefix="iris-scan-test-")
        self.addCleanup(shutil.rmtree, root, True)
        for rel, body in (("rust/crates/a/src/ok.rs", "fn x() {}\n"),
                          ("rust/crates/a/src/deep/er/bad_glob.rs", "const P: &str = \"chromium-*/chrome-linux64\";\n"),
                          ("rust/crates/a/assets/flag.js", "go('--screenshot')\n"),
                          ("rust/crates/a/target/skipped.rs", "'--screenshot'\n"),
                          ("rust/crates/a/tests/data/__pycache__/helper.cpython-310.pyc", "--screenshot\n")):
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(body)
        self.assertEqual(_offenders(root, "chromium-*/chrome-linux64"), ["rust/crates/a/src/deep/er/bad_glob.rs"])
        self.assertEqual(_offenders(root, "--screenshot"), ["rust/crates/a/assets/flag.js"])


if __name__ == "__main__":
    unittest.main()
