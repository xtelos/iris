"""P8-12: why a state, a plain word or a tag has no case that reaches it yet. Data only, read by `coverage_report.py`.

Three kinds, and the report says which:

  reserved   the contract has the state and the frozen Python emits it from nowhere (`unverified:sign-in`)
  cannot     no case at the boundary can reach it, with the reason
  deferred   the frozen Python DOES reach it and a case could be written; the case is the owning row's work or this row's batch 2
             (the 808 verb-shaped fixture tests, R6 section 1), and the text names the mechanism the case needs

A deferred state is NOT counted as covered anywhere in the report. A state with no entry here and no case is an unexplained gap, and the
test fails on it; an entry for a state that now HAS a case is stale, and the test fails on that too, so this file shrinks as cases land.
"""

#: (states, kind, why). Order is the order of the report's groups. Batch 2 (P8-12b) built cases for 49 of the 86 states batch 1 deferred; what is left is below,
#: each group with the mechanism it needs and, where a try was made, what the try read.
STATE_GROUPS = [
    (["unverified:sign-in"], "reserved",
     "ARM-RANK row 6 reserves the slot; P7-15 did not build it (`tests/test_moved.py::test_a_visible_password_field_does_not_mint_a_sign_in_arm`) "
     "and no `iris/` module writes the literal, so no case can reach it. `arms.JUDGE_ARMS` lists it and `ARM_ORDER` does not."),
    (["refused:cursor-style"], "cannot",
     "`cut.check_cursor_style` is the only emitter and `--cursor-style` is an argparse `choices` flag (`ring`, `arrow`, `dot`): a bad value exits 2 as a usage error before `cut` runs, "
     "and `cut` has no MCP tool, so no caller reaches the refusal. The usage error itself is a case of the `exit-2` tag."),
    (["refused:use"], "cannot",
     "`ffmpeg._pipeline` refuses a use outside the closed list (`remux`, `aac`, `loudnorm`), and the only verb that names one, `media remux`, hard-codes `remux`; the other two are "
     "called by `cut` with literals. No argument a caller supplies can name another use."),
    (["refused:shadows-shipped"], "cannot",
     "`learn --write --name NAME` refused a NAME that was a shipped LOCAL profile (it would have shadowed the row). Since 2026-12-18 iris ships no profile, so there is no shipped name to shadow and no "
     "caller reaches the refusal; the case that held it (`st-cli-learn-shadows-shipped`) was retired with the shipped rows. The state stays in the contract because the frozen Python emitted it."),
    (["unverified:profile-invalid"], "cannot",
     "the demotion of a `pass` to `unverified:profile-invalid` is made when a profile FILE named for a SHIPPED profile is invalid and the shipped profile answered in its place (`profile_source` "
     "`local-invalid-fell-back`). Since 2026-12-18 iris ships no profile, so an invalid file has nothing to fall back to and answers `unknown-repo` (`st-cli-verify-an-invalid-profile-file-over-a-shipped-one` "
     "keeps that answer); the code path is kept and is a no-op with an empty table, and no case reaches the state. The state stays in the contract because the frozen Python emitted it."),
    (["refused:no-downloads"], "cannot",
     "emitted only by `cli.cmd_downloads`, after `session.live()` found a LIVE session: a CLI process holds none (`iris downloads --session X` answers `no-such-session` or "
     "`refused:not-live-here`), and over MCP there is no downloads tool (measured: `unknown tool 'iris_downloads'`; `iris_tabs` does not list downloads). Reachable in-process only."),
    (["unverified:login"], "deferred",
     "stated only for a profile that DECLARES a sign-in (`profiles.Profile.login`): a local profile FILE has no such key (`localprofiles.DATA_KEYS` holds no `login`, and an exec or credential key "
     "is refused), so the profile with a login is a remote profile FILE (`remote-demo`), which iris never starts and which needs the remote host and the `remote-demo-dev` credential. A `remote-demo@<sandbox>` copy declares the "
     "same login and pins a loopback fixture (P8-40: `sec-signin-*` sign in through one over MCP and reach `refused:login`), so a verify of such a copy with a credential the page refuses reaches "
     "this verdict arm and no case drives it yet."),
    (["unverified:no-capture", "unverified:no-console"], "cannot",
     "the stand-in's `error-reply` fault was TRIED on both: a refused `Page.captureScreenshot` and a refused `Runtime.enable` each read `unverified:not-looked` (cases "
     "`st-si-shoot-capture-refused` and `st-si-shoot-console-refused`: the verb refuses before the judge runs), not the arm, and no page can stop the capture or the console collection. No other "
     "fault of the closed vocabulary (`no-frames`, `held-dialog`, `swallowed-override`, `target-crash`, `never-answers`, `event-flood`) fails the capture AFTER the verb's own pre-checks; the arms are "
     "pinned by `tests/test_ritual.py` and the by-reason tests, not at the boundary."),
    (["refused:busy"], "cannot",
     "the slot pool is full only while other processes HOLD every slot's `flock` (`slots.py`): a one-shot browser holds a slot for its own run, a HELD session holds none (P7-17: measured by "
     "`st-mcp-the-browser-slots-are-full`, whose second `iris_open` reads `opened` with the pool at one slot), MCP calls are serial, and no CLI verb starts a second one-shot browser while its first is "
     "open (the two verbs with two `browser.Browser(` call sites, `learn` and `cut --gif`, start the second after the first has closed: read in `cli.py` and `cut.py`). The harness has no "
     "process that holds a `flock`, and `refused:busy` is held by a FORCED case only (`st-cli-session-open-every-slot-is-held` replaces the kernel's `flock` answer with the one a held slot gives: "
     "it records what the Python does, and is not credited)."),
    (["unverified:gif-failed", "unverified:gif-output"], "cannot",
     "the GIF stage asks the scratch page for `frames` frames in `GIF_FORMAT` and then checks that the page reports exactly those (`cut._gif_stage`: `fmt_quantize`, `fmt_apply`) and that the bytes read "
     "back as that many frames at the asked delay: the parameters of the question and of the check are the same variables, so the arms fire only for a page that answers another question (a failed page "
     "state, or an encoder that lies). TRIED with a documented constant: `GIF_COLOURS` at 0, 1 and 1000 (measured: each still produced a GIF, `st-cli-cut-gif-*` goldens are not these) and `GIF_FORMAT`, which "
     "moves the question and the check together. No bound and no CDP command makes the encoder fail or misreport; the arms are held by FORCED cases only (`st-cli-cut-gif-encoder-not-asked-in-rgb444`, "
     "`st-cli-cut-gif-output-is-not-what-was-asked`: the check is rewritten to always fire, which is not a reach)."),
    (["unverified:gif-network"], "cannot",
     "two ways in (`cut._gif_stage`, `iris/cut.py:4724-4739`): the scratch browser's own command line does not carry the resolver blackhole (`rule_in_process`, `:4558`), or the scratch page asked for an address "
     "outside itself. The page is iris's own file and requests nothing outside it (the unseamed `st-cli-cut-gif-*` goldens read `requests_seen` and an empty `left_the_page`), and the rule in the argv "
     "comes from `preflight.resolver_args` (`:4594`), which no flag, environment variable, profile or file a case can seed changes. The one constant the check reads, `GIF_RESOLVER_RULE`, is the "
     "EXPECTED value of an equality (`resolver_rules_in(cmdline) == [GIF_RESOLVER_RULE]`, `:4563`): swapping it (`st-cli-cut-gif-blackhole-rule-is-not-the-expected-one`) makes the check disagree with a browser that "
     "really carries the right rule, and the reason it records (\"the flag is missing\") is untrue of it, so the case is FORCED. `st-cli-cut-gif-page-reaches-outside` is FORCED too (the check rewritten to always fire). "
     "Neither is credited."),
    (["unverified:live-take-failed"], "cannot",
     "reached by a real run only as a RACE, so no case can hold it exactly (standing rule 6: a flake between two states is fixed, never masked). With the documented constant "
     "`live_film.FINISH_BOUND_S[\"stop\"]` at 0 (`st-mcp-live-take-the-finish-bound-runs-out`) a take reads `unverified:live-take-partial` when the spool had already appended a chunk, and "
     "`unverified:live-take-failed` (\"the film is truncated at chunk 1 of 2\", nothing kept) when it had not: MEASURED under 24 CPU burners, 2 of 14 replays of a 3.6 s take read failed and the "
     "rest partial, so that case is a 9.6 s take that reads partial in 16 of 16. The other way in, an exception out of `cam.finish` (`wrap_up`'s own catch), is held by a FORCED case only "
     "(`st-mcp-live-take-the-camera-fails-while-finishing`: a method renamed), which is not credited."),
    (["unverified:live-take-lost"], "cannot",
     "`end_live_take`'s close hook catches an exception out of `take.wrap_up` or `take.block`, and both are written not to raise (`wrap_up` catches the camera's own failures, `block` only reads the "
     "session's own ledger); `live_take.py` names no CDP command a rename could make Chrome refuse (`.call(\"Domain.method\"` appears in neither it nor `live_film.py`) and holds no bound that makes either "
     "raise. The state is held by a FORCED case only (a key of the log renamed: `st-mcp-live-take-the-log-cannot-be-built-at-close`), which is not credited."),
    (["refused:downloads-root-no-modes", "refused:unconfirmable"], "cannot",
     "`downloads-root-no-modes` is refused when the artifact root sits on a filesystem with no permission bits (`paths.downloads_modes_refusal`: vfat, some network mounts), and `unconfirmable` "
     "when iris cannot read back an exe and start time for the browser it just started (`session._confirmed`: an unreadable /proc entry). A case cannot make either: it runs on the box's own "
     "filesystem and /proc, and a mount or a `hidepid` option is not something a private root can change."),
]

#: plain non-pass words with no case. Same three kinds.
PLAIN_GROUPS = [
    (["leaked-server", "port-still-held", "started-unrecorded", "start-timeout"], "cannot",
     "dev-server supervision (`iris serve` / `down`, P8-32): each needs a server iris STARTED, and the one thing a case can ask iris to start is a shipped profile's command (`npm run dev`, "
     "`npx vite ...`) in a checkout seeded under HOME. Under the harness PATH (python3 only) the shell answers 127, so `start-failed` is a case (`st-cli-serve-a-wrapper-that-cannot-start`) and "
     "a server that answers, hangs, survives `down` or holds its port cannot be started: a local profile file refuses every exec key (`localprofiles._EXEC`), and `PATH` is not a case key."),
    (["pid-reused"], "cannot",
     "`procs.Registry.teardown` reads `pid-reused` only for a record that PASSED the registry's load and whose pid then names another process at signal time: MEASURED in the P8-09 containment cases, a "
     "record seeded with a live stranger's pid and a wrong start time is dropped at load as `not-recorded` (`sec-contain-outside-tmpdir-close`, `registry.sessions` empty afterwards), and the "
     "right start time reads `identity-unconfirmed` or the stranger's own survival. The word needs a pid that changes owner between the registry read and the signal, a race no case controls."),
    (["refused-total-size"], "cannot",
     "no `iris/` module writes the literal as a state (`plain_words_with_no_state_site` in `conformance/contract/states.json`): it is a word of a reason string, not a state a result carries."),
    (["resolve-failed", "stale-detached", "stale-mismatch"], "cannot",
     "`observe.RESOLVE_STATES` words of `reach.reidentify`: every act-level answer folds them into `unverified:stale-ref` (cases `st-mcp-ref-after-the-node-is-renamed` and `-removed` drive a "
     "renamed and a removed node and read `stale-ref` with none of the three words in the answer, measured by grepping both goldens), so no caller of the CLI or MCP sees the word."),
    (["leaked-browser"], "cannot",
     "a verb that closed its own browser and could not (`cmd_session_open` after a failed login, `cmd_look`, `cmd_measure`, `cmd_baseline`): `close_session` must answer something other than "
     "`closed`, `terminated`, `killed` or `already-gone`, which for a browser iris just started means `identity-unconfirmed` or `pid-reused` (see `pid-reused`: a race on the browser's own pid, "
     "or an unreadable /proc entry, `refused:unconfirmable`). A case controls neither, and a seam that forged the teardown state would claim a leak that did not happen."),
    (["spawn-failed"], "cannot",
     "`ffmpeg._run`'s own word: an ffmpeg that cannot be executed is read as `will-not-run` by detection and `unverified:ffmpeg-failed` by a use, and the word appears only INSIDE their reason "
     "(`... did not answer -version (spawn-failed)`, case `st-cli-doctor-media-ffmpeg-not-a-program` shows it), never as the state of a result."),
    (["unprobed"], "cannot",
     "`ffmpeg._probe` reads `unprobed` when `tempfile.mkdtemp` fails, but Python's `tempfile` falls back from an unwritable `$TMPDIR` to `/tmp` and `/var/tmp` (measured: a mode 500 `$TMP/tmp` left "
     "the probe `ok`), and `paths.probe_shell`'s `unprobed` needs a child that something else reaped. A case controls neither."),
]

#: A tag the map lists for a row that has no case yet, with why. A tag that gains a case must come out of this table (the test says so).
TAGS_WITHOUT_CASES = {
    ("P8-21", "browser-install"): ("rust-only", "the verb does not exist in the frozen Python: Rust only, no Python golden, expectations reviewed by hand (the map says so)."),
    ("P8-27", "unreachable"): ("deferred", "the frozen Python reaches `unreachable` and the cases that do are P8-30's (their golden needs the whole default path); "
                               "P8-27 ports the answer and proves it with real-browser cargo tests (`rust/crates/iris-ritual/tests/oneshot_real.rs`), "
                               "and the row's Cases: line names it as part of `shoot-early`'s scope."),
    ("P8-28", "settle"): ("deferred", "every case that exercises the sampler also carries, in its golden, the readings of the checks, the frame survey and the ink, so none can be "
                          "equal until P8-30 flips `shoot`; C-16 moved all 16 to P8-30 (`shoot-default`). The sampler is proved against those very goldens by "
                          "`rust/crates/iris-ritual/tests/settle_real.rs` (settled and the reason equal on the ten `--settle` pages), on a virtual clock by "
                          "`settle_loop.rs`, and its windows by `settle_contract.rs`."),
    ("P8-28", "network"): ("deferred", "the one case (`si-event-flood-shoot`, a stand-in flood) carries the whole result, so C-16 moved it to P8-30 (`arm-pairs`, the control of pair 13); the arm "
                           "itself is proved by `rust/crates/iris-ritual/src/netwatch.rs` and `tests/settle_real.rs`."),
    ("P8-29", "planted"): ("rust-only", "the planted proof is `python3 -m iris.checks` in the frozen Python, a side entry point and not a verb of `bin/iris`, so no golden can be recorded "
                           "from it (C-26 gives it the spelling `iris checks`). It is proved by real-browser cargo tests: every must-fail page fires its own `fail:` and every twin passes "
                           "(`rust/crates/iris-ritual/tests/planted_real.rs`), a missing planted file demotes the `fail:` to `unverified:unproven-check` per check (the same file, and "
                           "`tests/checks_contract.rs` for every file), and `iris checks` exits 0, 1 and 2 on the same three setups as the Python "
                           "(`rust/crates/iris/tests/side_pair.rs`). The planted pages themselves also run as `shoot` cases under `checks`."),
    ("P8-29", "graduation"): ("rust-only", "the graduation ledger is read and written by `python3 -m iris.graduation`, a side entry point with no `bin/iris` verb, so no golden exists. The ledger's rules, messages "
                              "and status are held to the live Python over 73 entries, 14 ledgers, 53 urls and 53 hosts (`rust/crates/iris-ritual/tests/checks_contract.rs`, data from "
                              "`conformance/tools/checks_contract.py`), and a row either side records is read equal by the other (`rust/crates/iris/tests/side_pair.rs`)."),
    ("P8-29", "side-checks"): ("rust-only", "`iris checks` is an addition under C-13 (C-26): the frozen Python has no such verb, only `python3 -m iris.checks`. Its exit codes, rows and `--list` table are "
                               "compared with the Python's own run on the same setups in `rust/crates/iris/tests/side_pair.rs`."),
    ("P8-30", "canvas"): ("deferred", "every `shoot` answer carries the canvas census (`canvases`, `canvas_unread_scopes`, and the pass sentence naming canvases not bounce-tested), so every `shoot-default` case exercises it, and the page that paints a canvas (`st-vt-modern-colour-10`) is tagged `shoot-default`; the census is proved by real-browser cargo tests in `rust/crates/iris-ritual` (`frames_real.rs`, `survey_race_real.rs`, `premises_real.rs`). A case tagged `canvas` alone could still be written."),
    ("P8-34", "remote"): ("deferred", "the one case (`bt-sbx-refuse-session-open`, `session open --repo remote-demo@p5`) moved to P8-39 (`signin`, C-16): a `<remote>@<name>` name goes whole to the Python from argv alone "
                          "(C-6) until the sign-in the copy of `remote-demo` is for is ported; a remote profile can never be STARTED here (`serve`, `down`: P8-32's cases) and a session opens on a url, never on a pid."),
    ("P8-34", "session-scope"): ("deferred", "`all` means MINE, `--everyone` is estate-wide and a named close is explicit: the scope is held by the eight `owner-scope` cases (the refusals of a bad tag, and the "
                                 "one of a tag alone), by `rust/crates/iris-ritual/tests/sessions_real.rs` (`a_peer_takes_nothing_of_a_live_holders_session_under_all_and_only_a_named_close_or_everyone_does`) and, "
                                 "between a Rust and a Python process with real browsers, by `rust/crates/iris/tests/session_interop.rs`. A case needs a session a CLI process holds LIVE, which it cannot (T-25) "
                                 "past its own process: the cases that could say it are MCP-face and P8-40's (standing rule 8)."),
    ("P8-29", "side-graduation"): ("rust-only", "`iris graduation status|record` is an addition under C-13 (C-26): the frozen Python has no such verb, only `python3 -m iris.graduation`. Status, the record "
                                    "refusals, a dry run and a private page's keyed id are compared with the Python's own run in `rust/crates/iris/tests/side_pair.rs`."),
}
#: A row at or before this one, or a row whose glyph is `x`, may not list a tag with no case unless the tag is in `TAGS_WITHOUT_CASES` with its reason; a later OPEN row falls back to BATCH2.
TAG_CHECK_FROM = "P8-12"
BATCH2 = ("batch-2", "the row's own cases are written with the row, from the 808 verb-shaped fixture tests of its module (R6 section 1) and its boundary tests; none exists in the suite yet.")
