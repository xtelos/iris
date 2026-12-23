"""P8-10 group 5: per-sandbox profiles (`remote-demo@<name>`) at every door that takes a repo name.

`tests/test_sandbox_surfaces.py` declares a sandbox in `sandboxes.json` (a private `XDG_CONFIG_HOME`) and calls `cli.main` and
`mcp_server._call` in-process. A case seeds the same `$CFG/iris/sandboxes.json` and a CA file and runs the binary. The two
promises at each door: a sandbox name resolves to the sandbox's own origin or is REFUSED with a reason, and it never degrades to
the base profile's own origin, and never reaches a pid teardown. Owners: P8-22 (the listing: `sandboxes`), P8-32 (verify, serve, sweep:
`remote`), P8-34 (`session open`), P8-35 (`observe`), P8-40 (MCP).
"""
import base64
import json

import neutral

from gen_boundary_cases import case, cli, drop, dup, extra, mcp, pending
from gen_security_cases import tool

ENV = {"IRIS_CHROME": "/nonexistent"}
SPKI = base64.b64encode(bytes(range(32))).decode()
CA = "$CFG/sbx-ca.crt"
FQDN = "remote-demo.example.test"
HOSTILE = "p5\x1b[31m‮evil\x07\nFORGED"
FORBID_RAW = [{"regex": "[\\x1b\\x07‮]"}]


def entry(**over):
    e = {"base": neutral.REMOTE, "port": 18443, "connect": "127.0.0.1", "ca_file": CA, "spki": SPKI}
    e.update(over)
    return e


def declared(table):
    text = table if isinstance(table, str) else json.dumps(table)
    return neutral.with_remote({"files": {"$CFG/iris/sandboxes.json": text, CA: "not a real certificate, the profile layer only needs a file\n"}})


def _build():
    one = declared({"p5": entry()})
    # C-16: `verify` of a name that signs in (`remote-demo`, `remote-demo@...`) goes whole to the Python from argv alone (C-6) until P8-39 ports the sign-in, so these three cases moved
    # forward by name from P8-32 (tag `remote`) to P8-39 (tag `signin`)
    cli("bt-sbx-verify-undeclared", "P8-39", ["verify", "remote-demo@p5", "/signin/", "--json"],
        "verify of an undeclared sandbox is `unverified`, exit 1, and the reason says `sandbox` and names `remote-demo@p5`: it never "
        "falls back to the base profile", "signin", env=ENV, state=neutral.with_remote())
    cli("bt-sbx-verify-unsafe", "P8-39", ["verify", "remote-demo@p5", "/signin/", "--json"],
        "verify of a declared sandbox whose `connect` is not loopback is `unverified` and the reason says `loopback`", "signin",
        env=ENV, state=declared({"p5": entry(connect="10.1.2.3")}))
    # C-16: `session open` of a sandbox name (`<remote>@<name>`) goes whole to the Python from argv alone (C-6) until P8-39 ports the sign-in the copy of remote-demo is for,
    # so `bt-sbx-refuse-session-open` moved forward by name from P8-34 (tag `remote`) to P8-39 (tag `signin`), as the three `verify` ones did at P8-32
    # C-16 (P8-35): `observe` of a sandbox name goes whole to the Python the same way (`observe_cli::target_handoff`, `Why::SandboxOrigin`), so `bt-sbx-refuse-observe`
    # moved forward by name from P8-35 (tag `remote`) to P8-39 (tag `signin`)
    for slug, owner, tag, argv in (("observe", "P8-39", "signin", ["observe", "--repo", "remote-demo@p5", "--json"]),
                                   ("serve", "P8-32", "remote", ["serve", "remote-demo@p5", "--json"]),
                                   ("sweep", "P8-42", "remote", ["sweep", "remote-demo@p5", "--json"]),
                                   ("profiles", "P8-22", "remote", ["profiles", "--repo", "remote-demo@p5", "--json"]),
                                   ("session-open", "P8-39", "signin", ["session", "open", "--repo", "remote-demo@p5", "--json"])):
        cli("bt-sbx-refuse-%s" % slug, owner, argv,
            "`%s` with an undeclared sandbox name refuses with a reason that says `sandbox`, exit 1, and is never a pass" % " ".join(argv[:2]),
            tag, env=ENV, state=neutral.with_remote())
    cli("bt-sbx-hostile-name", "P8-39", ["verify", "remote-demo@" + HOSTILE, "/signin/", "--json"],
        "a declared sandbox whose NAME holds an ESC, a bidi override and a forged line is refused with the name escaped once",
        "signin", env=ENV, state=declared({HOSTILE: entry()}), forbid=FORBID_RAW)
    cli("bt-sbx-unknown-repo-as-before", "P8-32", ["verify", "no-such-repo", "/", "--json"],
        "an ordinary unknown repo still reads `unknown repo 'no-such-repo'; known: ...`", "remote", env=ENV)
    cli("bt-sbx-list-row", "P8-22", ["profiles", "--json"],
        "a declared sandbox gets a row `remote-demo@p5` after the file profiles' rows, with the fixed key set, host, port 18443, scheme https, "
        "`login: true`, kind `sandbox`, remote, and no key material (no `remote-demo-dev`, no pinned key, no CA path)", "sandboxes", env=ENV,
        state=one, forbid=["remote-demo-dev", SPKI, "sbx-ca.crt"])
    cli("bt-sbx-list-one", "P8-22", ["profiles", "--repo", "remote-demo@p5", "--json"],
        "`--repo remote-demo@p5` narrows the listing to the sandbox's one row", "sandboxes", env=ENV, state=one)
    cli("bt-sbx-list-broken-file", "P8-22", ["profiles", "--json"],
        "a broken sandboxes.json never breaks the listing of the profile files", "sandboxes", env=ENV, state=declared("{broken"))
    mcp("bt-sbx-mcp-verify", "P8-40", [tool("iris_verify", {"repo": "remote-demo@p5", "route": "/signin/"})],
        "iris_verify of an undeclared sandbox name is `unverified` and says `sandbox`", "mcp-face", env=ENV, state=neutral.with_remote())
    # P8-40 moved this case to P8-42 (C-16): it calls `iris_sweep`, whose verb the Rust server runs as a child of the frozen `bin/iris` (stamped `python`) until P8-42 ports it
    mcp("bt-sbx-mcp-other-tools", "P8-42",
        [tool("iris_open", {"repo": "remote-demo@p5"}), tool("iris_observe", {"repo": "remote-demo@p5"}), tool("iris_sweep", {"repo": "remote-demo@p5"}),
         tool("iris_serve", {"repo": "remote-demo@p5"})],
        "the other four repo tools each answer with a tool error or a refusal that names the sandbox", "sweep", env=ENV, state=neutral.with_remote())
    mcp("bt-sbx-mcp-hostile-name", "P8-40", [tool("iris_open", {"repo": "remote-demo@" + HOSTILE})],
        "a hostile sandbox name over MCP is escaped: no control character from the name, no line it can start", "mcp-face", env=ENV,
        forbid=FORBID_RAW, state=neutral.with_remote())


_build()

case("sandbox_surfaces::TestTheCliRefusesWithAReason::verify_of_an_undeclared_sandbox_is_unverified_and_says_why", "bt-sbx-verify-undeclared")
case("sandbox_surfaces::TestTheCliRefusesWithAReason::verify_of_a_declared_but_unsafe_sandbox_is_unverified", "bt-sbx-verify-unsafe")
case("sandbox_surfaces::TestTheCliRefusesWithAReason::every_other_verb_that_takes_a_repo_refuses_without_a_traceback",
     "bt-sbx-refuse-observe", "bt-sbx-refuse-serve", "bt-sbx-refuse-sweep", "bt-sbx-refuse-profiles", "bt-sbx-refuse-session-open")
case("sandbox_surfaces::TestTheCliRefusesWithAReason::a_hostile_name_is_escaped_in_every_refusal", "bt-sbx-hostile-name")
case("sandbox_surfaces::TestTheCliRefusesWithAReason::an_ordinary_unknown_repo_still_reads_as_it_did", "bt-sbx-unknown-repo-as-before")
case("sandbox_surfaces::TestTheListing::with_nothing_declared_the_listing_is_the_shipped_profiles_exactly", "profiles-list")
case("sandbox_surfaces::TestTheListing::a_declared_sandbox_gets_a_row_with_the_fixed_shape_and_no_credential", "bt-sbx-list-row", "bt-sbx-list-one")
case("sandbox_surfaces::TestTheListing::a_broken_file_never_breaks_the_listing_of_the_shipped_profiles", "bt-sbx-list-broken-file")
case("sandbox_surfaces::TestTheMcpToolsAcceptTheName::the_other_repo_tools_return_a_tool_error_naming_the_sandbox", "bt-sbx-mcp-other-tools")
case("sandbox_surfaces::TestTheMcpToolsAcceptTheName::a_hostile_name_over_mcp_is_escaped", "bt-sbx-mcp-hostile-name")
extra("bt-sbx-mcp-verify", "the MCP half of `bt-sbx-verify-undeclared`: the test calls `TOOL_IMPL['iris_verify']` in-process, which is not "
      "a boundary entry, so the case is its twin over the tool door")
