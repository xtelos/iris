"""P8-10 group 3: profile FILES (`~/.config/iris/profiles/<name>.json`) read through every surface that lists or names them.

`tests/test_local_profiles.py`, `test_local_profiles_surfaces.py` and `test_profile_collisions_and_budgets.py` write a file into
a private `XDG_CONFIG_HOME`, then call `run_cli(...)` (an in-process `cli.main`) or `mcp_server._call`. A case seeds the same file
under `$CFG/iris/profiles/` and runs the binary; the profile document helper `profile_files.doc` is `doc()` here.
Owners: `profiles` (P8-22), `doctor` (P8-21), `verify` (P8-32); MCP-face cases are P8-40.
"""
from gen_boundary_cases import case, cli, drop, dup, mcp, pending
from gen_security_cases import tool
import neutral

PD = "$CFG/iris/profiles"
ENV = {"IRIS_CHROME": "/nonexistent"}


def doc(name="myapp", **over):
    out = {"format": 1, "name": name, "port": 39291, "routes": ["/", "/about"]}
    out.update(over)
    return {k: v for k, v in out.items() if v is not ...}


def put(name, document=None, raw=None, filename=None):
    return {"%s/%s" % (PD, filename or name + ".json"): raw if raw is not None else {"json": document if document is not None else doc(name)}}


def files(*parts):
    """Seed profile files, each mode 0600: iris refuses a file that group or others can write, and a seeded file would take the
    caller's umask (0664 here), so the mode is part of the case."""
    out = {}
    for p in parts:
        out.update(p)
    return {"files": out, "modes": {path: "600" for path in out}}


def _build():
    cli("bt-pf-list-local-only-last", "P8-22", ["profiles", "--json"],
        "a local-only file `zeta` is listed, sorted by name, with source `local` (iris ships no profile, so it is the only row)", "profiles", env=ENV,
        state=files(put("zeta", doc("zeta", port=43005))))
    cli("bt-pf-repo-written", "P8-22", ["profiles", "--repo", "afterwards", "--json"],
        "a profile file is read per call: `afterwards` is a local profile on port 43001, shadows nothing, is not remote", "profiles",
        env=ENV, state=files(put("afterwards", doc("afterwards", port=43001))))
    cli("bt-pf-repo-edited", "P8-22", ["profiles", "--repo", "edited", "--json"],
        "an edited file is what the next call reads: the routes are the file's, `/a` and `/b`", "profiles", env=ENV,
        state=files(put("edited", doc("edited", routes=["/a", "/b"]))))
    cli("bt-pf-list-shadowing", "P8-22", ["profiles", "--json"],
        "a file `demo` (port 43002) is listed with source `local` and `shadows: false`: iris ships no profile, so no file name shadows one "
        "(the case predates the removal of the shipped rows, when this name did)", "profiles", env=ENV, state=files(put("demo", doc("demo", port=43002))))
    cli("bt-pf-list-refused-shadow", "P8-22", ["profiles", "--json"],
        "a REFUSED file (`{`) named `demo` is not listed as a profile, and nothing is shipped to show in its place: the listing is empty", "profiles",
        env=ENV, state=files(put("demo", raw="{")))
    cli("bt-pf-repo-both-cli", "P8-22", ["profiles", "--repo", "both", "--json"],
        "the CLI half of the CLI-and-MCP agreement on one file (`both`, port 43003); the MCP half is `bt-pf-repo-both-mcp`",
        "profiles", env=ENV, state=files(put("both", doc("both", port=43003))))
    mcp("bt-pf-repo-both-mcp", "P8-40", [tool("iris_profiles", {"repo": "both"})],
        "the MCP half: the same file, the same listing as `bt-pf-repo-both-cli` (its payload is the CLI's `profiles` list)",
        "mcp-face", env=ENV, state=files(put("both", doc("both", port=43003))))
    mcp("bt-pf-mcp-sees-file-while-running", "P8-40",
        [tool("iris_profiles", {"repo": "livefile"}),
         {"fs": {"write": {"%s/livefile.json" % PD: __import__("json").dumps(doc("livefile", port=43004))},
                 "modes": {"%s/livefile.json" % PD: "600"}}},
         tool("iris_profiles", {"repo": "livefile"}),
         {"fs": {"remove": ["%s/livefile.json" % PD]}},
         tool("iris_profiles", {"repo": "livefile"})],
        "a RUNNING server sees a file written (then removed) between two calls: unknown-repo, then the local profile on 43004, "
        "then unknown-repo again", "mcp-face", env=ENV, state={"dirs": [PD]})
    cli("bt-pf-verify-refused-file", "P8-32", ["verify", "typo", "/", "--json"],
        "verify of a repo whose file was refused is `unverified` and the reason names `typo.json` and the offending key `start`",
        "verify", env=ENV, state=files(put("typo", raw='{"format": 1, "name": "typo", "port": 1, "start": "x"}')))
    cli("bt-pf-verify-source-local", "P8-32", ["verify", "localapp", "/", "--json"],
        "the verdict of a local profile carries `profile_source: local` (port 1: nothing listens)", "verify", env=ENV,
        state=files(put("localapp", doc("localapp", port=1))))
    cli("bt-pf-verify-source-none-for-url", "P8-32", ["shoot", "http://127.0.0.1:1/", "--json"],
        "a verdict for a bare URL has no `profile_source` key", "verify", env=ENV)
    cli("bt-pf-doctor-lists", "P8-21", ["doctor", "--json"],
        "doctor lists what files did: local-only, widening and invalid, each with its key (a file named for the remote profile of other cases is only a local-only file here)",
        "doctor", env=ENV,
        state=files(put("mine"), put("demo", doc("demo", port=45001)),
                    put("wide", doc("wide", port=39292, allow_hosts=["cdn.example.com", "*.fonts.example.org"])),
                    put("broken", raw='{"format": 1, "name": "broken", "port": 1, "start": "x"}'),
                    put("typo", doc("typo", colour="red")), put("remote-demo", doc("remote-demo", port=443))))
    cli("bt-pf-doctor-escaped", "P8-21", ["doctor", "--json"],
        "every string doctor prints about a file is escaped whatever the file or its NAME holds: a file name with an escape "
        "sequence, a bidi override and a newline, and a document key that holds one", "doctor", env=ENV,
        state=files(put("x", raw="{", filename="a\x1b]0;pwn\x07‮\nFORGED.json"),
                    put("y", doc("y", **{"k\x1b‮": 1}))))
    cli("bt-pf-doctor-human", "P8-21", ["doctor"],
        "the human form of doctor (no --json) prints the profile block with `mine` and the refused one, and exits without a "
        "traceback", "doctor", env=ENV, parse={"stdout": "text"}, state=files(put("mine"), put("bad", raw="{")))
    cli("bt-pf-collision-shipped-port", "P8-21", ["doctor", "--json"],
        "a local-only file on port 8100 collides with nothing (iris ships no profile, so no shipped port is taken), and doctor claims no widening that "
        "URL lookups never see (the case predates the removal of the shipped rows)", "doctor", env=ENV,
        state=files(put("clash", doc("clash", port=8100, allow_hosts=["cdn.example.com"]))))
    cli("bt-pf-collision-two-local", "P8-21", ["doctor", "--json"],
        "two local-only files on one port collide and the first by name wins URL lookups", "doctor", env=ENV,
        state=files(put("aaa", doc("aaa", port=45010)), put("bbb", doc("bbb", port=45010))))
    cli("bt-pf-collision-replaces-by-name", "P8-21", ["doctor", "--json"],
        "a lone file `demo` on port 8100 is not a collision (the case predates the removal of the shipped rows, when a file by a shipped name replaced one)", "doctor", env=ENV,
        state=files(put("demo", doc("demo", port=8100))))
    cli("bt-pf-overcap-file", "P8-21", ["doctor", "--json"],
        "a profile over the routes cap (65 routes) is skipped, and doctor names the file and the key `routes`", "doctor", env=ENV,
        state=files(put("big", doc("big", routes=["/r%d" % i for i in range(65)]))))
    cli("bt-pf-overcap-verify", "P8-32", ["verify", "big", "/", "--json"],
        "verify of an over-cap file's name is `unverified`, and the reason names `big.json` and `routes`", "verify", env=ENV,
        state=files(put("big", doc("big", routes=["/r%d" % i for i in range(65)]))))


_build()

# test_local_profiles -----------------------------------------------------------------------------------------------------
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::a_profile_written_after_the_server_module_loaded_is_listed_on_the_next_call",
     "bt-pf-repo-written", "profiles-unknown-repo", "bt-pf-mcp-sees-file-while-running",
     note="the unknown-repo half is the seed case; the written half is the file read per call")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::an_edit_is_seen_on_the_next_call", "bt-pf-repo-edited")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::the_full_listing_includes_a_local_only_profile_after_the_shipped_ones",
     "bt-pf-list-local-only-last")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::the_listing_marks_a_shadowing_file_and_leaves_shipped_rows_shipped",
     "bt-pf-list-shadowing")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::a_refused_file_is_not_listed_as_a_profile_and_the_shipped_row_stays",
     "bt-pf-list-refused-shadow")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::the_cli_and_the_mcp_tool_agree_on_the_same_file",
     "bt-pf-repo-both-cli", "bt-pf-repo-both-mcp")
case("local_profiles::TestTheSurfacesSeeAFileWithoutARestart::a_running_mcp_server_process_sees_a_file_written_while_it_runs",
     "bt-pf-mcp-sees-file-while-running")
case("local_profiles::TestVerifyRefusalsNameTheFile::verify_of_a_repo_whose_file_was_refused_says_so", "bt-pf-verify-refused-file")
case("local_profiles::TestTheVerdictCarriesTheSource::a_local_profiles_verdict_says_local", "bt-pf-verify-source-local")
case("local_profiles::TestTheVerdictCarriesTheSource::a_verdict_for_a_url_has_no_profile_source", "bt-pf-verify-source-none-for-url")

# test_local_profiles_surfaces --------------------------------------------------------------------------------------------
dup("local_profiles_surfaces::TestDoctorListsWhatFilesDid::with_no_directory_it_says_absent_and_names_the_path", "doctor-no-browser",
    note="the golden's `profiles` block is `state: absent` with the directory named")
case("local_profiles_surfaces::TestDoctorListsWhatFilesDid::local_only_shadowing_widening_and_invalid_are_each_listed", "bt-pf-doctor-lists")
dup("local_profiles_surfaces::TestDoctorListsWhatFilesDid::a_shipped_profiles_own_list_does_not_make_it_widening", "doctor-no-browser",
    note="the golden's `widening` is empty with no file")
case("local_profiles_surfaces::TestDoctorListsWhatFilesDid::every_string_is_escaped_whatever_a_file_or_a_name_holds", "bt-pf-doctor-escaped")
case("local_profiles_surfaces::TestDoctorListsWhatFilesDid::the_human_form_prints_without_raising", "bt-pf-doctor-human")

# test_profile_collisions_and_budgets -------------------------------------------------------------------------------------
case("profile_collisions_and_budgets::TestAnOriginIsNotAnExemption::doctor_names_the_collision_*", "bt-pf-collision-shipped-port")
dup("profile_collisions_and_budgets::TestAnOriginIsNotAnExemption::doctor_has_no_collisions_without_a_file_on_a_shipped_port",
    "doctor-no-browser")
case("profile_collisions_and_budgets::TestAnOriginIsNotAnExemption::two_local_only_files_on_one_port_*", "bt-pf-collision-two-local")
case("profile_collisions_and_budgets::TestAnOriginIsNotAnExemption::a_file_that_replaces_the_shipped_profile_by_name_is_not_a_collision",
     "bt-pf-collision-replaces-by-name")
case("profile_collisions_and_budgets::TestAnOverCapFileIsRefusedByName::*", "bt-pf-overcap-file", "bt-pf-overcap-verify")
