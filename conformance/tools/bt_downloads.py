"""P8-10 group 14: downloads (`tests/test_downloads_real.py`), on the popup fixture server.

The tests read the saved file with `os.lstat` and `os.listdir` under the session's artifact directory, which they get from
`Session.artifact_dir`. Over the boundary the same facts are the `download` block of the act that started the download
(`download.downloaded {name, bytes, path, sha256, state}`, the count and the state), and the files under the artifact directory
the harness lists (`files.tree`, `$TMP`). `/dl?size=&name=` sends `size` bytes of a fixed pattern, so the sha256 is the same every run.
What needs the CLI `downloads` verb on a live session (a session does not outlive one CLI process) or a read of a sampled byte count
while a stream runs stays pending or is dropped by name below.
"""
from gen_boundary_cases import case, cli, drop, dup
from gen_security_cases import ENV_B, ENV_NB, closed, mcp, opened, secret, tool
from bt_tabs import act, button, link, observe, pause, tcase

P = "downloads_real::"
TREE = {"tree": ["$TMP"], "tree_ignore": ["home/.cache"]}


def dcase(cid, steps, note, allow=True, **kw):
    kw.setdefault("files", TREE)
    open_args = dict(kw.pop("open_args", {}))
    if allow:
        open_args["allow_downloads"] = True
    return tcase(cid, steps, note, keep_tabs=None, path="/downloads.html", tag="downloads", **open_args, **kw)


def _build():
    dcase("bt-dl-small-attachment", [link("Small")],
          "a 1 KiB `attachment` is saved under its sanitised name and reported on the act that caused it: `download.downloaded` names "
          "report.csv, 1024 bytes, `completed`, the sha256 of the fixed pattern, never opened or run (`never opened or run` in the "
          "reason); the tree listing shows the one file under the artifact directory's `downloads/`")
    dcase("bt-dl-evil-name", [link("Evil name")],
          "a header naming `../../evil.sh` cannot leave the directory: the saved name ends `evil.sh.download` (not runnable by its "
          "name), and the tree holds no byte outside the downloads directory")
    dcase("bt-dl-names-taken-get-numbers", [link("Same name"), link("Same name"), link("Same name")],
          "the names taken get numbers and nothing is replaced: same.txt, same-2.txt, same-3.txt")
    dcase("bt-dl-seventeenth-refused", [link("Same name")] * 17,
          "the seventeenth file is refused and no seventeenth lands: the 17th act is `acted` with `download.state` "
          "`refused-too-many`, `written` false, no name, `not saved` in the reason", timeout_s=240)
    dcase("bt-dl-deny-is-the-default", [link("Small")],
          "a session that did not opt in writes no file: `iris_open` reports `downloads: {allowed: false}`, the act's `download` is "
          "`refused-by-iris` with `written` false and no `downloaded` key, `iris refused it` in the reason, and the tree has no "
          "downloads directory", allow=False)
    dcase("bt-dl-thirty-mib-over-the-cap", [link("Thirty MiB")],
          "thirty MiB with a known length under the default 25 MiB cap is cancelled at the first progress event: `refused-too-large`, "
          "`written` false, the reason names `cap of 25 MiB`, and the tree holds no partial", timeout_s=240)
    dcase("bt-dl-unknown-length-over-the-cap", [link("Unknown length")],
          "an unknown length is cancelled by the growing file against a 5 MiB cap: `refused-too-large`, and the partial is deleted",
          open_args={"max_download_mb": 5}, timeout_s=240)
    dcase("bt-dl-popup-download", [link("Popup download")],
          "a download started in a popup is saved too: the act is `acted`, `download.downloaded` names popup.csv, and the act reports "
          "the one popup it opened (`opened_pages_total` 1)")
    dcase("bt-dl-under-the-cap-saved", [link("Small")], "a file under a 5 MiB cap is saved: `completed`, 1024 bytes, one file in the tree",
          open_args={"max_download_mb": 5})
    dcase("bt-dl-fast-unknown-length-refused", [link("Fast unknown")],
          "at loopback speed an unknown-length stream during a step is still refused and deleted: `refused-too-large` on the act and an "
          "no file survives the close (the partial is swept either way, so the act result is the evidence)", open_args={"max_download_mb": 5}, timeout_s=240)
    dcase("bt-dl-fast-known-length-refused", [link("Fast known")],
          "a known length over the cap during a step is refused and deleted too: `refused-too-large`, and no file survives the close",
          open_args={"max_download_mb": 5}, timeout_s=240)
    dcase("bt-dl-browser-drives-after-a-cancel", [button("Timer unknown"), pause(2.0), observe(), link("Small")],
          "after a download was cancelled the browser still drives: `observe` answers, and a small download afterwards is `completed`",
          open_args={"max_download_mb": 5}, timeout_s=240)
    pw1, pw2, pw3 = (secret("bt-dl-pw-" + k) for k in ("name", "url", "plain"))
    typed = lambda pw: act(verb="type", role="textbox", name="Password", value=pw)
    dcase("bt-dl-pw-in-the-file-name", [typed(pw1), button("Pw in name")],
          "a password typed into a field and then used by the page as the downloaded file's NAME renames the file `download-1.csv` "
          "(`renamed` true) and reaches no field of any answer or the tree", forbid=[pw1])
    dcase("bt-dl-pw-in-the-download-url", [typed(pw2), button("Pw in url")],
          "a password carried in the download URL is scrubbed from the act result and the saved file keeps its name `ok.csv` "
          "(`renamed` false)", forbid=[pw2])
    dcase("bt-dl-pw-typed-then-a-plain-name-is-kept", [typed(pw3), link("Small")],
          "typing a password does not rename a download whose name does not carry it: report.csv, `renamed` false", forbid=[pw3])
    mcp("bt-dl-max-mb-without-opt-in", "P8-40", [tool("iris_open", {"url": "$FIXTURE_URL/downloads.html", "max_download_mb": 5}),
                                                  tool("iris_sessions", {})],
        "`max_download_mb` without `allow_downloads` is `refused:downloads` over MCP, and no session was opened", "downloads", env=ENV_B,
        needs=["browser"], fixture={"server": "popup"}, timeout_s=60)
    cli("bt-dl-cli-max-mb-without-opt-in", "P8-34", ["session", "open", "--url", "$FIXTURE_URL/downloads.html", "--keep-open",
                                                    "--max-download-mb", "5", "--json"],
        "the CLI face refuses `--max-download-mb` without `--allow-downloads` the same way: `refused:downloads`, exit 1", "downloads",
        env=ENV_B, needs=["browser"], fixture={"server": "popup"}, timeout_s=60)
    tcase("bt-dl-string-false-opt-in", [], "`allow_downloads` given as the TEXT `false` does not turn the opt-in on: `downloads` reads `{allowed: false}`",
          keep_tabs=None, path="/downloads.html", tag="downloads", allow_downloads="false")


_build()

O = P + "TestTheOptIn::"
case(O + "a_one_kib_attachment_is_saved_named_private_and_reported_on_the_act", "bt-dl-small-attachment",
     note="the mode 0600, the single link and the directory modes the test reads with `os.lstat` are not in the tree listing (names, kinds, sizes)")
case(O + "a_header_naming_a_path_cannot_leave_the_directory_and_is_not_runnable_by_its_name", "bt-dl-evil-name")
case(O + "the_names_taken_get_numbers_and_nothing_is_replaced", "bt-dl-names-taken-get-numbers")
case(O + "the_seventeenth_file_is_refused_and_no_seventeenth_lands", "bt-dl-seventeenth-refused")
D = P + "TestDenyIsTheDefault::"
case(D + "a_session_that_did_not_opt_in_writes_no_file_anywhere", "bt-dl-deny-is-the-default",
     note="the test also compares the box's real `~/Downloads` before and after; a case never names the box's real state, so only the private tree is read")
drop(D + "the_downloads_verb_on_a_deny_session_is_refused_by_name", "unobservable",
     "runs the CLI verb `downloads --session` against a session the test opened in its own process; a session does not outlive one CLI invocation, so at the boundary the verb answers `no-such-session` and never `refused:no-downloads`")
C = P + "TestTheCapIsEnforcedWhileItDownloads::"
case(C + "thirty_mib_under_the_default_cap_is_cancelled_at_the_first_event_and_nothing_stays", "bt-dl-thirty-mib-over-the-cap",
     note="the test also samples the peak bytes on disk every 4 ms (a bound of cap plus a few chunks); the sampler is a thread beside the call and not a boundary read, so the case holds the answer (no file survives the close, but that holds either way)")
case(C + "an_unknown_length_is_cancelled_by_the_growing_file_not_only_the_final_check", "bt-dl-unknown-length-over-the-cap",
     note="the peak-bytes sampler is not a boundary read; the answer is (no file survives the close, but that holds either way)")
B = P + "TestBothFaces::"
case(B + "a_string_false_does_not_turn_the_opt_in_on", "bt-dl-string-false-opt-in")
case(B + "max_download_mb_without_the_opt_in_is_refused_on_both_faces", "bt-dl-max-mb-without-opt-in", "bt-dl-cli-max-mb-without-opt-in")
dup(B + "the_cli_and_mcp_opens_agree_and_the_records_ride_the_act_result", "bt-dl-small-attachment", "bt-dl-unknown-length-over-the-cap",
    note="the MCP half (an open with a 5 MiB cap reports `downloads {allowed, max_mb}`; the act carries the record); the CLI open answer and `downloads --session` need a session across a process")
case(O + "a_download_started_in_a_popup_is_saved_too", "bt-dl-popup-download")
drop(O + "a_click_that_starts_twenty_saves_at_most_sixteen", "timing",
     "one click starts twenty downloads at once and WHICH sixteen Chrome finishes first, and in what order, differs between two runs of the same case (the act's `download.downloads` rows and the saved names came out f2,f3 then f3,f2 in the recording's own pair): the case cannot be recorded stable, and the only Exact-free fact (at most sixteen files) has no rule on a list length. The sixteen-file cap itself is `bt-dl-seventeenth-refused`")
drop(O + "a_symlink_planted_at_the_name_is_never_followed", "needs-fixture",
     "plants a symlink at `same.txt` INSIDE the session's artifact `downloads/` directory after the open: a case cannot write into a directory whose name is the session id of this run, and the harness has no step that writes a file into a session's own directory")
case(C + "a_file_under_the_cap_is_saved", "bt-dl-under-the-cap-saved")
W = P + "TestWhatBoundsADownloadBetweenCalls::"
reason_cancel = ("the claim is that the NEXT iris call cancels a download that grew past the cap while nobody was calling, and the only boundary "
                 "reads of that are the `downloads --session` listing (CLI-only on a live session: a session does not outlive one CLI process, and no MCP "
                 "tool lists downloads) and the bytes on disk between the calls (a sampler thread); the harness reads its files tree only AFTER the "
                 "server exits, when the session's directory is gone either way, so a case would pass with the cancel deleted")
drop(W + "an_idle_download_is_cancelled_and_deleted_by_the_next_iris_call", "unobservable", reason_cancel)
drop(W + "any_iris_call_cancels_a_growing_download_not_only_an_act", "unobservable", reason_cancel)
drop(W + "the_idle_tick_cancels_a_slow_download_without_any_call", "timing",
     "calls `session.service_sessions()` itself at a chosen moment, between a measured peak (past the cap) and a bound on how far it went; the MCP server's idle tick runs on its own clock that a case cannot set, and no case holds the cancel-by-the-next-call fact: the two rows above say why no read of a download's growth between calls reaches the harness, so the disk-fill guard on a download between calls is NOT HELD by any case")
case(W + "a_fast_stream_during_a_step_is_refused_and_deleted", "bt-dl-fast-unknown-length-refused",
     note="the peak-bytes sampler (under 60 MiB) is a thread beside the call and not a boundary read; the answer is (no file survives the close, but that holds either way)")
case(W + "a_fast_known_length_during_a_step_is_refused_and_deleted_too", "bt-dl-fast-known-length-refused")
case(W + "the_browser_still_drives_after_a_download_was_cancelled", "bt-dl-browser-drives-after-a-cancel",
     note="PARTLY: holds that the session keeps driving (`observe` answers, a later download is `completed`), NOT that the cancel happened: the test reads the `downloads` listing for that, a CLI read on a live session")
H = P + "TestADownloadsSessionLoadsAndStoresExactlyLikeAPlainOne::"
for t in ("a_heavy_page_load_keeps_a_session_cookie", "a_heavy_page_load_replaces_no_chrome_child_process", "the_smallest_cap_changes_none_of_it",
          "a_plain_session_is_the_control"):
    drop(H + t, "white-box",
         "reads Chrome's own cookie jar (`Network.getAllCookies`) and its process list (`SystemInfo.getProcessInfo`) over CDP through `Browser.call`, and sets a cookie with a raw evaluate: no tool exposes either, so no case can tell a replaced network service from a kept one")
X = P + "TestATypedCredentialNeverReachesADownloadRecordOrAFileName::"
case(X + "a_password_in_the_file_name_renames_the_file_and_reaches_no_field", "bt-dl-pw-in-the-file-name",
     note="PARTLY: the `downloads` listing and the session's in-memory step log (`self.sess.steps`) are not boundary reads; the act result, every answer and the tree (searched in every escaped form) are")
case(X + "a_password_in_the_download_url_is_scrubbed_from_every_record", "bt-dl-pw-in-the-download-url",
     note="PARTLY: the `downloads` listing is a CLI read on a live session")
drop(X + "a_password_in_the_path_is_scrubbed_even_when_something_else_put_it_there", "white-box",
     "hands `actions.scrub_typed` a hand-built result carrying the password in `path`: it tests the sink against a producer that missed, and no real producer at the boundary puts the password there")
case(X + "a_name_without_the_password_is_not_renamed", "bt-dl-pw-typed-then-a-plain-name-is-kept",
     note="the test starts the download with a bare `location.href` evaluate and a name of its own; the case clicks the page's Small link (report.csv) after typing")
drop(P + "TestWhatTheSessionLeavesBehind::a_download_that_finished_after_the_last_act_is_named_by_the_listing", "unobservable",
     "a download Chrome finished after the last act is NAMED by the `downloads --session` listing (the verb does the naming, the file's name on disk is still the guid before it): CLI-only on a live session, and no MCP tool lists downloads, so no boundary read can tell the two apart")
