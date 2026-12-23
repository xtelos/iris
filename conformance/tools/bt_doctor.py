"""P8-10 group 2: `iris doctor` and what it says about a browser that will not run and a state directory that cannot be used.

`tests/test_doctor.py` runs `cli.main(["doctor", "--json"])` against scripts it writes (a `chrome-headless-shell` that exits
127, prints nothing, prints garbage). A case seeds the same script as a private file with its mode bit and names it in
`IRIS_CHROME`; the answer, exit code included, is the golden. No browser is needed: the script is the "browser", and `doctor` only
execs `--version` (the claim P8-10 snapshots in `bt_readonly.py`). Owner P8-21 (it flips `doctor`).

`tests/test_state_write_free.py` asserts the same fields through `iris_doctor` over MCP; `doctor` is the same code on both faces,
so the CLI case is the earlier one (an MCP-face case could only be owned by P8-40). The harness gives both registries one root,
so the "only the servers directory is unwritable" variants cannot be set up (named in the ledger).
"""
from gen_boundary_cases import case, cli, drop, dup

STUB = "$TMP/stub/chrome-headless-shell"
MODES = {STUB: "755"}


def script(body):
    return {"files": {STUB: "#!/bin/sh\n" + body}, "modes": dict(MODES)}


def doctor(cid, note, state=None, env=None, **kw):
    return cli(cid, "P8-21", ["doctor", "--json"], note, "doctor", env={"IRIS_CHROME": STUB} if env is None else env,
               state=state or {}, **kw)


def _build():
    doctor("bt-doctor-exit-127-libs", "the shape of the real incident: the loader refuses, the message is on stderr, exit 127 is "
           "`will-not-run`, never `not installed`",
           script("echo 'error while loading shared libraries: libnss3.so: cannot open shared object file' >&2\nexit 127\n"))
    doctor("bt-doctor-exit-3", "an installed binary that exits 3 is `will-not-run`, a different state from the absent one (the "
           "absent one is `doctor-no-browser`)", script("exit 3\n"))
    doctor("bt-doctor-exit-0-no-version", "a binary that exits 0 WITHOUT a version is not ok: `true` renamed is not a browser",
           script("exit 0\n"))
    doctor("bt-doctor-version-on-stderr", "a version printed on stderr still counts, so a build that uses the other stream is "
           "not a false red", script("echo 'Weird Chrome 9.9' >&2\n"))
    doctor("bt-doctor-exit-9-silent", "a binary that says nothing still gets a reason: the exit status is in it", script("exit 9\n"))
    doctor("bt-doctor-a-directory", "a directory is `will-not-run`, not absent: `exists` is true for it, executing it tells them apart",
           {"dirs": ["$TMP/adir"]}, env={"IRIS_CHROME": "$TMP/adir"})
    doctor("bt-doctor-not-executable", "a file with no execute bit is `will-not-run`",
           {"files": {STUB: "not a binary"}, "modes": {STUB: "644"}})
    doctor("bt-doctor-garbage-stderr", "non-UTF-8 bytes on a broken binary's stderr still serialise, and the STATE is "
           "`will-not-run` (not `unprobed`, which would blame iris for chrome's fault)",
           script("printf '\\377\\376bad\\n' >&2\nexit 1\n"))
    doctor("bt-doctor-loud-binary", "a loud binary is capped to ONE line of 300 characters and an ellipsis (900 characters on the "
           "first line, 200 more lines after it)",
           script("echo '%s' >&2\n%sexit 1\n" % ("L" * 900, "".join("echo 'noise %d' >&2\n" % n for n in range(200)))))
    doctor("bt-doctor-override-missing", "an override that names nothing names the VARIABLE in the note, and never says to run "
           "`npx playwright install`", {}, env={"IRIS_CHROME": "/nonexistent/chrome-headless-shell"})
    doctor("bt-doctor-state-dir-unwritable", "the state directory (one root for both registries here) cannot be written: the "
           "answer says so with the path, and the note says sessions cannot be opened and is not `ready`",
           {"files": {"$TMP/impl.log": ""}, "modes": {"$TMP": "500"}}, env={"IRIS_CHROME": "/nonexistent"})
    doctor("bt-doctor-sessions-corrupt", "a corrupt sessions file is NAMED with the recovery (`move`), and the file is left alone",
           {"files": {"$SESSIONS": "{ truncated"}}, env={"IRIS_CHROME": "/nonexistent"},
           files={"must": [{"path": "$SESSIONS", "kind": "text"}]})
    doctor("bt-doctor-servers-corrupt", "a corrupt servers file is named per registry, and sessions are not blamed",
           {"files": {"$IRIS_STATE": "{ truncated"}}, env={"IRIS_CHROME": "/nonexistent"},
           files={"must": [{"path": "$IRIS_STATE", "kind": "text"}]})
    doctor("bt-doctor-sessions-unreadable", "a sessions file that cannot be opened (mode 000) is named in the note, and doctor "
           "writes nothing: the file is still there, still mode 000",
           {"files": {"$SESSIONS": "{}"}, "modes": {"$SESSIONS": "000"}}, env={"IRIS_CHROME": "/nonexistent"},
           files={"tree": ["$TMP"]})


_build()

case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_present_binary_that_exits_nonzero_is_not_ok", "bt-doctor-exit-127-libs")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::installed_and_will_not_run_is_a_DIFFERENT_state_from_absent",
     "bt-doctor-exit-3", "doctor-no-browser", note="the two states are two goldens, equal to each other's difference")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_binary_that_exits_0_WITHOUT_a_version_is_not_ok", "bt-doctor-exit-0-no-version")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_version_on_STDERR_still_counts", "bt-doctor-version-on-stderr")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_binary_that_says_nothing_still_gets_a_reason", "bt-doctor-exit-9-silent")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_directory_is_will_not_run_rather_than_absent", "bt-doctor-a-directory")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_file_that_is_not_executable_is_will_not_run", "bt-doctor-not-executable")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::binary_garbage_on_stderr_still_serialises", "bt-doctor-garbage-stderr")
case("doctor::TestABinaryThatWillNotRunFailsDoctor::a_very_loud_binary_is_capped_to_one_line", "bt-doctor-loud-binary")
case("doctor::TestTheOverridePathIsExercisedTheSameWay::*", "bt-doctor-override-missing")
dup("doctor::TestTheHealthyCaseStillReportsWhatItReported::a_binary_that_prints_a_version_is_ok_and_exits_zero",
    "bt-ro-cli-doctor-stub", note="the stub prints a version and the answer is ok, exit 0")
case("doctor::TestTheHealthyCaseStillReportsWhatItReported::a_real_installed_binary_is_ok_and_exits_zero", "doctor-real-browser",
     "bt-ro-cli-doctor-real", note="the real browser, the `--version` exec, and the root left as found")
dup("doctor_media::TestIrisDoctorIsUnchanged::plain_doctor_json_carries_no_media_keys", "doctor-no-browser",
    note="the golden holds the whole key set, so a media key added to the plain answer is a difference")

case("state_write_free::TestDoctorReportsTheStateDirsWritability::a_writable_dir_is_reported_writable", "doctor-no-browser")
case("state_write_free::TestDoctorReportsTheStateDirsWritability::an_unwritable_dir_is_reported_with_its_path", "bt-doctor-state-dir-unwritable")
case("state_write_free::TestDoctorReportsTheStateDirsWritability::doctor_says_sessions_cannot_be_trusted_when_the_file_is_corrupt",
     "bt-doctor-sessions-corrupt")
case("state_write_free::TestDoctorReportsTheStateDirsWritability::the_doctor_call_writes_nothing_anywhere_near_the_state",
     "bt-ro-cli-doctor-stub", "sec-ro-writes-nothing-doctor")
drop("state_write_free::TestDoctorWordsEachRegistryAndNamesACorruptFile::only_the_*", "unobservable",
     "needs the sessions and servers registries in DIFFERENT directories, one writable and one not; the harness gives both one "
     "private root (a case cannot set IRIS_SESSIONS or IRIS_STATE). The two-directory form is a Rust unit test of the writability probe")
case("state_write_free::TestDoctorWordsEachRegistryAndNamesACorruptFile::a_corrupt_sessions_file_is_named_with_the_recovery",
     "bt-doctor-sessions-corrupt")
case("state_write_free::TestDoctorWordsEachRegistryAndNamesACorruptFile::a_corrupt_servers_file_is_named_per_registry",
     "bt-doctor-servers-corrupt")
case("state_write_free::TestDoctorWordsEachRegistryAndNamesACorruptFile::an_unreadable_file_is_named_too_and_doctor_writes_nothing",
     "bt-doctor-sessions-unreadable")
case("state_write_free::TestDoctorWordsEachRegistryAndNamesACorruptFile::doctor_over_a_corrupt_file_changes_nothing",
     "bt-doctor-sessions-corrupt", note="the file is read back as `must`: still the corrupt bytes")
