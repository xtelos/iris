"""P8-10 group 15: uploads (`tests/test_uploads_real.py`), on static pages.

The pages are the ones `tests/upload_fixture.py` serves (`FORM`, `SHADOW`, `TRICKS`), read from that file so a case and the test cannot
drift, and served by the harness's static fixture server (their `fetch('/sink')` POST gets a 404 there and the page does not look). The tests
spy on `Browser.call`, read staged files in the session's artifact directory and ask the page through a raw evaluate; over the boundary the
same facts are the `iris_upload` answers (`state`, `upload.files`, `page_can_read`, the cause) and what a later `iris_observe` shows. An
upload needs a ref, so each case observes first (`settle: 0`, which reads `observed-partial` and leaves the session verdict unverified: a
case here holds no `session_verdict`). The root is in `$EXT`, as the P8-09 `sec-upload-*` cases have it.
"""
import importlib.util
import os

from gen_boundary_cases import case, cli, drop, dup, extra
from gen_security_cases import ENV_B, closed, mcp, opened, secret, tool
from sec_upload import BASE_FILES, ENV_ROOT, IN, ROOT, upload

_spec = importlib.util.spec_from_file_location("bt_upload_fixture", os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "tests", "upload_fixture.py"))
_fx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fx)

P = "uploads_real::"
OK = IN + "/ok.txt"
MANYCAP = ("<!doctype html><title>Many</title><label>Plainmulti <input type=file id=m multiple></label><script>"
           "document.getElementById('m').addEventListener('change',function(e){var dt=new DataTransfer();"
           "for(var i=0;i<40;i++)dt.items.add(new File(['q'],'f'+i+'-'+'y'.repeat(2000)+'.txt'));e.target.files=dt.files})</script>")
PAGES = {"form.html": _fx.FORM.decode(), "shadow.html": _fx.SHADOW.decode(), "tricks.html": _fx.TRICKS.decode(), "manycap.html": MANYCAP}


def observe():
    return tool("iris_observe", {"session": "$sid", "settle": 0})


def typed(pw):
    return tool("iris_act", {"session": "$sid", "verb": "type", "role": "textbox", "name": "Password", "value": pw})


def ucase(slug, page, steps, note, state=None, forbid=None, open_args=None, observe_first=True, close=True, **kw):
    files = dict(BASE_FILES)
    files.update((state or {}).get("files", {}))
    st = {"files": files}
    for k in ("links", "fifos", "dirs", "modes", "hardlinks"):
        if k in (state or {}):
            st[k] = state[k]
    args = {"allow_uploads": IN}
    args.update(open_args or {})
    script = [opened("$FIXTURE_URL/" + page, **args)] + ([observe()] if observe_first else []) + list(steps) + ([closed()] if close else [])
    extra = dict(kw)
    if forbid:
        extra["forbid"] = forbid
    return mcp("bt-up-%s" % slug, "P8-40", script, note, "uploads", env=ENV_ROOT, session_rules=True, needs=["browser"],
               fixture={"files": {page: PAGES[page]}}, state=st, timeout_s=120, **extra)


def _build():
    ucase("page-empties-the-input", "form.html", [upload([OK], ref="e4")],
          "a page whose change handler empties the input (`value = ''`): `unverified:upload-readback`, `upload.files` empty, never `uploaded`")
    ucase("page-removes-the-input", "form.html", [upload([OK], ref="e5")],
          "a page whose change handler removes the input from the document: `unverified:upload-readback`, and the reason says it is no "
          "longer in the page")
    ucase("shadow-roots", "shadow.html", [upload([OK], ref="e1"), upload([OK], ref="e2")],
          "an input inside an OPEN and one inside a CLOSED shadow root each take a file: `uploaded`, one file named ok.txt")
    ucase("readback-same-name-other-size", "tricks.html", [upload([OK], ref="e4")],
          "a page that replaces the file with one of the same name and another size: `unverified:upload-readback`; the count matches, so "
          "only the name and size comparison can catch it")
    ucase("readback-other-name-same-size", "tricks.html", [upload([OK], ref="e5")],
          "a page that replaces the file with another name of the same size: `unverified:upload-readback`, the reported name is other.txt")
    ucase("readback-spoofing-page-world", "tricks.html", [upload([OK], ref="e7")],
          "a page that redefines `files` and the File getters in its own world cannot move iris's reading: the isolated world reads the "
          "real, empty input, `unverified:upload-readback`, count 0")
    ucase("name-count-and-length-are-bounded", "manycap.html", [upload([IN + "/n00.txt", IN + "/n01.txt", IN + "/n02.txt"], ref="e1")],
          "a handler that makes the input hold 40 files with 2000-character names: `unverified:upload-readback`, `count` 40, and the "
          "names reported are capped in number and in length",
          state={"files": {IN + "/n%02d.txt" % i: "z" for i in range(3)}})
    pw1, pw2 = secret("bt-up-pw-in-a-name"), secret("bt-up-pw-straddle")
    ucase("pw-in-a-name-the-handler-gave", "tricks.html", [typed(pw1), observe(), upload([OK], ref="e3")],
          "a password typed into a field and used by the page's handler as the NAME of the file it puts in the input: the upload is "
          "`unverified:upload-readback`, the password is in no field of any answer, and the name is there, scrubbed (`note-`)",
          forbid=[pw1], observe_first=False)
    ucase("pw-straddles-the-print-limit", "tricks.html", [typed(pw2), observe(), upload([OK], ref="e4")],
          "the password sits across the print limit of a 150-character name: it is scrubbed whole before the cut, so no prefix of it is "
          "left in any answer", forbid=[pw2], observe_first=False)
    ucase("confirm-in-the-change-handler", "tricks.html",
          [upload([OK], ref="e6"), upload([OK], ref="e6"), tool("iris_act", {"session": "$sid", "verb": "dialog", "value": "dismiss"})],
          "a `confirm()` in the change handler: `unverified:dialog` (not a refusal), `page_can_read` true, the dialog is named and the "
          "staged name is ok.txt; a second upload while it is open is `refused:dialog-open` and carries the `upload` block with "
          "`page_can_read` false; the dialog is then dismissed")
    ucase("accept-filter-is-not-enforced", "tricks.html", [upload([OK], ref="e9")],
          "an input with `accept=\".png\"` takes a .txt file: Chrome enforces no filter on this call and iris says nothing about it, "
          "`uploaded`")
    ucase("hostile-name-is-escaped", "form.html", [upload([IN + "/a‮txt.exe"], ref="e1")],
          "a file name with a right-to-left override: `uploaded`, and the name iris prints replaces or escapes the control character",
          state={"files": {IN + "/a‮txt.exe": "zz"}})
    ucase("control-character-in-the-name-is-replaced", "form.html", [upload([IN + "/tidy.txt"], ref="e1")],
          "a link named tidy.txt to a file named `two\\nlines.txt`: the page is handed the original base name with the newline replaced, "
          "`upload.files` names two_lines.txt",
          state={"files": {IN + "/two\nlines.txt": "hello upload\n"}, "links": {IN + "/tidy.txt": IN + "/two\nlines.txt"}})
    ucase("dash-path-is-a-value-not-a-flag", "form.html", [upload(["--session=x"], ref="e1")],
          "a path that begins with a dash is a value: `refused:upload-path` (no such file), never read as an option")
    ucase("copies-go-with-the-session", "form.html", [upload([OK], ref="e1")],
          "after an upload the session is closed: no staged copy and no artifact directory is left in the tree",
          files={"tree": ["$TMP"], "tree_ignore": ["home/.cache"]})
    mcp("bt-up-mcp-inputs-are-closed", "P8-40",
        [tool("iris_upload", {"session": "s1", "ref": "e1", "paths": "a.txt"}), tool("iris_upload", {"session": "s1", "ref": "e1", "paths": [5]}),
         tool("iris_upload", {"session": "s1", "ref": "e1", "paths": ["a"], "extra": 1})],
        "the MCP inputs are closed: a string for `paths`, a number inside it and an unknown key are each an `isError` answer before any "
        "session is looked up", "uploads", env={"IRIS_CHROME": "/nonexistent"})
    cli("bt-up-cli-max-upload-mb-without-the-flag", "P8-34", ["session", "open", "--url", "$FIXTURE_URL/form.html", "--keep-open",
                                                           "--max-upload-mb=5", "--json"],
        "`--max-upload-mb` without `--allow-uploads` is `refused:upload-root` and opens nothing", "uploads", env=ENV_B,
        needs=["browser"], fixture={"files": {"form.html": PAGES["form.html"]}}, timeout_s=60)
    cli("bt-up-cli-record-has-no-upload-flag", "P8-20", ["record", "x.json", "--allow-uploads=/tmp/x"],
        "`record` has no upload flag: argparse refuses it with its usage block and exit 2", "uploads", parse={"stdout": "text"}, silent=True)


_build()

U = P + "TestTheTarget::"
case(U + "a_page_that_empties_the_input_is_unverified_not_uploaded", "bt-up-page-empties-the-input")
case(U + "a_page_that_removes_the_input_is_unverified_not_uploaded", "bt-up-page-removes-the-input")
case(U + "open_and_closed_shadow_roots_take_a_file", "bt-up-shadow-roots")
case(P + "TestTheReadBackComparesNamesAndSizes::the_same_name_with_another_size_is_unverified", "bt-up-readback-same-name-other-size")
case(P + "TestTheReadBackComparesNamesAndSizes::another_name_with_the_same_size_is_unverified", "bt-up-readback-other-name-same-size")
case(P + "TestTheReadBackComparesNamesAndSizes::a_page_that_fakes_files_and_file_name_in_its_own_world_moves_no_reading",
     "bt-up-readback-spoofing-page-world", note="the test also reads what the PAGE's world claims (1 file); the case holds iris's reading of the real input")
case(P + "TestTheReadBackComparesNamesAndSizes::at_most_the_count_cap_of_names_is_reported_whatever_the_input_holds",
     "bt-up-name-count-and-length-are-bounded", note="the page adds its handler itself (the test evaluates it in); the three files are `n00` to `n02`")
case(P + "TestATypedCredentialNeverReachesAnUploadResult::a_password_in_a_name_the_handler_gave_the_file_reaches_no_result_and_no_log",
     "bt-up-pw-in-a-name-the-handler-gave", note="PARTLY: the session's in-memory step log and `ledger_verdict` are not boundary reads; every answer is searched in every escaped form")
case(P + "TestATypedCredentialNeverReachesAnUploadResult::a_password_that_straddles_the_print_limit_is_scrubbed_whole_before_the_cut",
     "bt-up-pw-straddles-the-print-limit", note="PARTLY: the in-memory step log is not a boundary read")
case(P + "TestADialogDuringTheDispatchIsNotARefusal::a_confirm_in_the_change_handler_is_the_dialog_state_and_the_page_can_read",
     "bt-up-confirm-in-the-change-handler", note="the test then reads the page's `files.length` and `__confirmed` through an evaluate; the case holds the dialog dismissed (not accepted)")
case(P + "TestTheTargetUnderAttack::an_accept_filter_is_not_enforced_by_chrome_on_this_call_and_iris_says_nothing_about_it",
     "bt-up-accept-filter-is-not-enforced")
case(P + "TestWhatIsRecorded::a_hostile_file_name_is_escaped_where_it_is_printed", "bt-up-hostile-name-is-escaped")
case(P + "TestTheCopyIsWhatThePageReads::the_page_sees_the_original_base_name_with_a_control_character_replaced", "bt-up-control-character-in-the-name-is-replaced",
     note="the test also reads the name in the page's world (a evaluate); the case holds iris's `upload.files`")
case(P + "TestOffByDefaultOnBothFaces::the_mcp_inputs_are_closed_and_a_dash_path_is_a_value_not_a_flag", "bt-up-mcp-inputs-are-closed", "bt-up-dash-path-is-a-value-not-a-flag",
     note="the tool's schema (`additionalProperties` false) and its annotations are the `tools/list` answer, held by the P8-40 cases of that list")
case(P + "TestOffByDefaultOnBothFaces::max_upload_mb_without_the_flag_is_refused", "bt-up-cli-max-upload-mb-without-the-flag")
extra("bt-up-cli-record-has-no-upload-flag", "the argparse refusal of an upload flag on `record` (TestOffByDefaultOnBothFaces.test_record_has_no_upload_flag, off the list because it parses with `cli.build_parser` and catches SystemExit)")
case(P + "TestTheCopyIsWhatThePageReads::the_copies_go_when_the_session_closes_and_the_artifact_directory_goes_with_them", "bt-up-copies-go-with-the-session",
     note="PARTLY: the test first sees the `uploads` directory while the session is open (the harness reads its tree only after the run, so it cannot); the case holds that nothing is left")
dup(P + "TestWhatIsRecorded::flow_save_refuses_an_upload_step_and_no_path_is_in_the_log", "sec-flow-save-after-upload",
    note="the P8-09 case holds the refusal of the upload step in `skipped`, and the flow file with no step and no path; the in-memory step log the test also reads is not a boundary read")
drop(P + "TestTheDoneWhen::the_exposure_is_real_the_page_sent_the_bytes_to_its_server", "unobservable",
     "reads what the page's own POST delivered to the FIXTURE SERVER (`srv.received()`): the harness serves static files and reads nothing back from a fixture server, and the page's read of the file is what `page_can_read` already says")
drop(P + "TestTheCopyIsWhatThePageReads::a_second_upload_to_the_same_input_replaces_its_copy_and_another_input_keeps_its_own", "unobservable",
     "counts the files in the session's `uploads` staging directory between two uploads and reads two inputs back through a raw evaluate: the staging directory is read only while the session is open, and the harness reads its tree after the run")
