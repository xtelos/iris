# Allowed differences

The only way the comparator (`conformance/harness/`) ever treats a field as anything but exact
(SPEC standing rule 2, decisions C-18 and the "What D-4 means" section). The comparator reads the
fenced `json allowed-differences` block below and has no other path to skip, widen or normalise a
field. Nothing here can relax an Exact field: the loader refuses an entry whose field is `verdict`,
`state`, `arm`, an exit code, a key set, an enum, a count, a boolean, the leading `refused:x` or
`unverified:x` token of a reason, an MCP tool name, schema, annotation or error code, or static prose
(`conformance/harness/schema.py`: `EXACT_NAMES`, `is_exact_value`), and a case that names one is refused
when it loads.

How a case uses an entry: it declares `"expect": {"<field path>": {"rule": "<rule>"}}`, and the loader
requires an entry of that rule whose `fields` cover the path. An entry with a `when` applies only while the
condition holds on BOTH the golden and the replayed answer; otherwise the field is compared exactly. A
`normaliser` entry applies to every case, to the fields it names, on both sides. So does a `list-class` entry, to the list it names:
the rows its `where` selects are compared as a timing-derived class (a bounded count, a position that may split but not move, timing
in a range) and every other row of that list stays exact.

Adding an entry is a PR decision: it needs the D or C number that permits it and the row that added it, and
a field that is not on the Exact list. A row never adds an entry to make its own cases pass.

| id | kind | rule or op | decision | row | what it allows |
|---|---|---|---|---|---|
| `json-formatting` | rule | parsed-json | D-4 | P8-07 | JSON byte formatting: key order, float repr, ASCII escaping. Stdout is compared as parsed JSON. |
| `bound-ids` | rule | bind | D-4 | P8-07 | Session id, pid, holder, port, temp and artifact paths: first value binds, must recur. |
| `range-timings` | rule | range | D-4 | P8-07 | Timings, frame counts, durations, fps and sizes: a floor or cap the case declares. |
| `range-run-clock` | rule | range | D-4 | P8-09 | The same range class for two more readings of THIS run's clock that security cases meet: how long an act or a readiness wait waited (`waited`, `waited_s`), when a session was opened (`opened_at`, epoch seconds) how long a batch took (`elapsed`) and when a flow was saved (`recorded_at`). A floor or cap the case declares. |
| `range-dialog-clock` | rule | range | D-4 | P8-10 | The epoch second at which a JavaScript dialog opened (`dialogs[*].at`), a reading of the run's own clock as `opened_at` is. A floor the case declares; the dialog's type and message stay exact. |
| `range-flow-step-clock` | rule | range | D-4 | P8-10 | The epoch second at which a step was taken (`steps[*].at`, and `skipped[*].at` for a step the save left out), kept in each step of a saved flow FILE, a reading of the run's own clock as `recorded_at` is. A floor the case declares; the step's kind, verb, locator and value stay exact. |
| `range-settle-looks` | rule | range | D-4 | P8-10 | How many screenshots a per-call viewport's settle took (`viewport.settle.looks`): the watch keeps looking until `VIEWPORT_MIN_LOOKS` (8) agree across its window and the gap between looks is random, so the count is this run's (9 and 8, 8 and 10 on two runs of one case). A floor of that constant and a cap the case declares; `changes`, `window`, `budget` and `settled` stay exact. |
| `range-hold-measures` | rule | range | D-4 | P8-10 | What a held key or a long press measured in THIS run: how many repeats the key sent (`detail.repeats`) and how long it was held when a dialog ended the hold (`detail.held_for`). A floor of 0 and a cap the case declares from `actions_hold.REPEAT_DELAY` (0.5 s) and `REPEAT_PERIOD` (1/30 s): at most (hold minus the delay) times 30 plus one. The hold itself, `released` and `stuck_key` stay exact. |
| `range-glide-clock` | rule | range | D-4 | P8-44 | The seconds a humanised act's hand actually took (`glide_seconds`, MEASURED by the act, never the plan: `_humanize_to` times its dispatch against the run's own clock, so two runs of one path read different seconds). A floor of 0 and a cap the case declares (the glide's own bound is three seconds). A first act of a session has no origin to glide from and reads `null`, which no range covers, so a case ranges only the messages it knows carry a number; `humanize`, `glide_adjusted` and `state` beside it stay exact. |
| `range-take-timeline-clock` | rule | range | D-4 | P8-44 | The clock readings a RECORDED take (`iris record` with a film) prints in its timeline and container, each this run's: the instants a step acted and its pointer moved (`timeline.steps[*].t_acted`, `t_action`, `target.t`), the instant a `rect_of` region was read (`timeline.steps[*].regions[*].t`, P8-45: the stamp the compositor banked when the read began, the same class as `target.t`; the region's name, source, moment, rect, reason, zoom_crop and match count stay Exact), the instant a `still` was taken (`timeline.steps[*].still.t`, P8-45: the stamp the compositor banked at the capture, the same class as `target.t`) and a chapter's film time (`timeline.chapters[*].t`, P8-45: the step's own start stamp, the same class as `steps[*].start`; its `n`, `id` and `label` stay Exact); the picture's own path, size, scale, dpr, bytes and sha256 stay Exact), the film instants of a `mark` row (`timeline.marks[*].t_installed`, `t_stamped`, `t_last_absent`, `t_first_visible`, `t_watched_until`, and the time of each sample of its track, `track.samples[*][0]`, P8-45: each is the page's own `performance.now()` mapped onto the film's clock, or the stamp the compositor banked, the same class as `target.t`; a mark's name, source, `seen`, `visible_at_install`, `checks`, `matches`, rects, reason, the rest of a track's sample, `raw_count`, `capped`, `viewport_css`, `frame` and `dpr` stay Exact), the cursor's click time and the window about a click (`timeline.cursor.clicks[*].t` and `window`) and the TIME of each cursor sample (`timeline.cursor.samples[*][0]`; a sample row is `[t, x, y]`, and its x and y are positions of a seeded pointer, not a clock, so they stay Exact), the container's own seconds beside the recorder's (`clock.span_check.container_s`) and the signed difference of the two (`diff_s`: 0.011, -0.012 and 0.017 measured for one film). A floor and a cap the case declares from the take's own bound (`recorder.TAKE_CEILING_SECONDS`, 840 s): a reading that moves with the box and the length of a sign-in, which a case of a take with a camera cannot pin. `span_check.ok`, the step ledger, the verdict and every other field stay Exact. |
| `range-take-timeline-chars` | rule | range | D-4 | P8-44 | `timeline.chars` of the SUMMARY an `iris_record` answer carries in place of a timeline past the 12000-character budget (`digest.carry_timeline`): the size, in characters, of the full timeline `json.dumps` would print, which holds this run's clock readings and so moves with their digits. A floor (the budget, which is why it was cut) and a cap the case declares; `truncated`, `steps`, `version`, `in_sidecar` and the rest of the answer stay Exact. |
| `range-cut-measures` | rule | range | D-4 | P8-47 | What a finished `iris cut` measured in THIS run and prints in its answer and its sidecar: the output's frames, rate, length and bytes, the source frames presented and the loss that follows, the pass's wall time, where on the output's clock each span and speed segment began, the ramped frames, the sidecar's write time and the browser's pid. A floor and a cap the case declares from documented bounds (30 fps of film, the pass's own limit, the output's length, `pid_max`); the take's own hash, sizes and frame counts, the plan and every sentence stay Exact. |
| `range-cut-gif-measures` | rule | range | D-4 | P8-47 | What a finished `iris cut --gif` measured in THIS run beyond what `range-cut-measures` covers: the intermediate film's length-dependent figures that `--gif` prints under `cut_*` and in `intermediate_cut` and `derived_from.cut` (its frames, rate, bytes and length), the GIF's own bytes, the pass's wall time, the page's own draw and encode milliseconds per frame, the largest palette of a frame, the length the frames were sampled over and the GIF browser's pid. A floor and a cap the case declares from documented bounds; the GIF's frame count, size, delay, rate, format, the encoder's pin, the network monitor's counts and every sentence stay Exact. |
| `any-cut-gif-source-hash` | rule | any-string | D-4 | P8-47 | The SHA-256 of the intermediate film a `--gif` cut handed to its GIF pass (`gif.cut_sha256` of the answer): Chrome's own bytes of a real-time recording, the same class as `any-film-hash`. |
| `one-of-cut-gif-film-seconds-source` | rule | one-of | D-4 | P8-47 | Scoped to `st-cli-cut-ok-gif` and one leaf (`gif_options.film_seconds_source`): whether the GIF's frames were sampled over the intermediate film's container length (`movie`) or its sample sum (`samples`, a tie or a run that presented nearly every frame), a word that follows this run's recording (13 of 40 frozen-Python recordings read `samples`). Exactly the string `movie` or the string `samples` on both answers and nothing else (a typo, an empty string, a third word, a number, a bool, `null` or a missing key is DIFFERENT); every other field of the sidecar stays Exact. |
| `range-cut-audio-measures` | rule | range | D-4 | P8-47 | What a finished `iris cut --audio` measured in THIS run beyond `range-cut-measures`: the audio decode's peak memory, the audio and video tracks' lengths and sample counts, the calibration's event times, where in the take the audio restarted and, across a ramp, each re-alignment's frames, held frames, correction, lag target, window jitter and held error. A floor and a cap the case declares from documented bounds; the delay applied and measured (stdout's too), the probe's decode, what the plan and the decoded length give (`audible_seconds`, `audible_until_output_s`, `silence_after_s`), the input's facts, what Chrome decoded and every sentence stay Exact. |
| `one-of-cut-ramp-audio-note` | rule | one-of | D-12 | P8-47 | Scoped to `st-cli-cut-ok-audio-ramp` and one leaf (`audio.muted_over_ramps_note`): the sentence that says what a ramp does to the audio, which D-12b rewords in the Rust (`ramp_resync_error_s` is an upper bound, a re-alignment is made only on steady frames). Exactly the frozen Python's text or the Rust's, type-exact, on both answers and nothing else. |
| `range-cut-ramp-resync-error` | rule | range | D-12 | P8-47 | Scoped to `st-cli-cut-ok-audio-ramp` and one leaf (`audio.ramp_resync_error_s`): the frozen figure (the worst residual) and the Rust's upper bound (the held residual, whose worst single frame is in it, plus the lag target's spread and the audio clock's terms), each in a range the case declares. `applied` and `why` are NOT held Exact for this case any more: the case is quarantined at six fields since 2026-12-12 (`conformance/QUARANTINE.md`, `st-cli-cut-ok-audio-ramp`), and a green replay of it proves nothing about the resync; the quiet-box test `iris/tests/cut_audio_ramp_real.rs` is what holds that a resync is applied and covered. |
| `settle-seconds-in-listing` | normaliser | mask-regex | D-4 | P8-10 | The two numbers at the end of a SETTLED observe's listing (`; unchanged for 0.3s after watching 0.6s`): how long the page had been still and how long iris watched, this run's. Only those two numbers are masked, only in `payload.listing` of an answer whose `payload.settled` is JSON `true` (any state word: `observed` and `observed-partial`; the owner, 2026-12-04, from `bt-dlg-observe-alert-on-load`); the template and every other part of the listing stay Exact. The `stable_for` and `watched` fields beside it are ranges. |
| `navigate-seconds` | normaliser | mask-regex | D-4 | P8-10 | The seconds of a navigate step's reason in a flow replay (`navigated to http://h/p in 0.011s`), this run's. Only that number is masked, only in `steps[*].reason`; the template and the url stay Exact. |
| `wait-seconds-in-steps` | normaliser | mask-regex | D-4 | P8-10 | The seconds of a met wait's reason inside a flow replay's `steps[*].reason` (`is visible after 0.006s (1 poll)`), this run's: the same number `wait-seconds` masks in a one-step answer. Only the number is masked; the template, the poll count and the clamp note stay Exact. |
| `learn-budget-seconds-in-reason` | normaliser | mask-regex | D-4 | P8-12 | The seconds iris watched in the reason of a `learn` budget check (`for 0.61s at a 1.0s budget`), this run's. Only that number is masked, only in `stdout.budget_check.reason`. |
| `recurrence-seconds-in-reason` | normaliser | mask-regex | D-4 | P8-12 | The seconds iris filmed in the reason of a recurrence finding (`iris filmed for 1.48s and the page painted 1 frame(s)`), this run's. Only that number is masked, only in `stdout.recurrence.reason`. |
| `cut-progress-lines` | normaliser | mask-regex | D-4 | P8-12 | A run of `iris cut` progress lines on stderr (`cut 1.0 / 3.5 s`): their count and text follow when Chrome painted, this run's. Only a run of lines of that exact shape is masked, only in `stderr`. |
| `learn-mount-seconds-in-reason` | normaliser | mask-regex | D-4 | P8-12 | The worst mount time in the closing line of a `learn` run (`worst mount 0.30s,`), this run's. Only that number is masked, only in `stdout.reason`; the route count and the settle clause stay Exact. |
| `range-learn-mounts` | rule | range | D-4 | P8-12 | The mount seconds `learn` measured per sample and the worst of them (`evidence[*].mounts[*]`, `evidence[*].worst_mount`): a floor of 0 and a cap the case declares. |
| `learn-stanza-port` | normaliser | mask-regex | D-4 | P8-12 | The fixture server's port in the stanza `iris learn` prints for a profile (`"zed", 46133,`), new on every run. Only the digits between the name's closing quote and the comma that ends the line are masked, only in `stdout.stanza`; the name, the routes and every other line stay Exact. |
| `learn-seconds-in-notes-and-the-human-form` | normaliser | mask-regex | D-4 | P8-43 | The seconds a `learn` run measured, where a case cannot range them: the seconds into the film a route was still repainting (`substantially 2.96s into a 3.0s film`) in an evidence note and in the human form, and the worst mount in the human form's closing line and EVIDENCE row (`worst mount 1.21s,`, `worst_mount=1.21s    canvases=`, with the column padding the number's own width decides, and the seconds the budget check watched in `NO settle= WAS EMITTED. iris watched ... for 2.48s at a 3.0s budget`). Only those numbers are masked; the route, the sample count, the canvas count and every word stay Exact. |
| `text-preflight-port` | normaliser | mask-regex | D-4 | P8-10 | The fixture server's port in the preflight dict a shot's HUMAN form prints (`'port': 44839`), new on every run. Only the numerals after `'port': ` are masked, only in a text stdout; the rest of the line and every other line stay Exact. |
| `range-keyboard-budget` | rule | range | D-4 | P8-10 | The seconds a `--keyboard` walk spent pressing Tab (`keyboard.budget_spent`, rounded to 0.01: 0.01 and 0.0 on two runs of one page). A floor of 0 and the documented cap `keyboard.MAX_BUDGET` (30 s, the largest budget a caller may ask); the counts, `finished` and every list beside it stay exact. |
| `bind-ffmpeg-identity` | rule | bind | D-4 | P8-10 | The device and inode of the `ffmpeg` file iris detected (`ffmpeg.identity`, the cache key of a detection): the file a case seeds is created fresh in each run's private root, so its inode is that run's (2745116 and 2756094 on two runs of one case). Bound, then exact: every occurrence in one answer must carry the same value. |
| `range-ffmpeg-mtime` | rule | range | D-4 | P8-10 | The modification time, in nanoseconds since the epoch, of the seeded `ffmpeg` file in `ffmpeg.identity`: the run's own clock. A floor (a date after 2001) the case declares; `size` beside it stays exact. |
| `range-process-starttime` | rule | range | D-4 | P8-10 | The kernel start time, in clock ticks since boot, of a process iris recorded: a session's `starttime` (its browser) and its `holder.starttime` (the server that holds it) in a registry file. This run's own clock, new on every run; a floor of 1 the case declares and no cap. The pids, the holder's `kind` and `owner` and every other key stay exact. |
| `bound-process-group` | rule | bind | D-4 | P8-10 | The browser's process group id in a registry record (`pgid`; a session leader's group id is its pid): bound, then exact, like the pid beside it. |
| `range-derived-pacing` | rule | range | D-4 | P8-10 | The dwell and the interval a screenplay's pacing derives from the gaps between recorded steps (`pacing[*].dwell`, `pacing[*].interval`, `iris_flow_validate`): the real gaps of THIS run (0.3112 and 0.3118 on two runs of one recording, 0.923 and 1.0397 for the gap that held the observe). A floor of 0, a cap the case declares (the dwell is clamped by `screenplay.DERIVED_DWELL_MAX`, 4 s; the interval by the session's own lifetime, 3600 s). The `source` of each and every step key stay exact. |
| `cli-seconds-in-step-reasons` | normaliser | mask-regex | D-4 | P8-10 | The seconds in a step's reason inside a CLI answer's `steps` (a rehearsal's rows): `navigated to http://h/p in 0.011s` and `is visible after 0.006s (1 poll)`, this run's: the CLI twin of `navigate-seconds` and `wait-seconds-in-steps`. Only those numbers are masked, only in `stdout.steps[*].reason`; the template, the url and the poll count stay Exact. |
| `settle-seconds-in-cli-listing` | normaliser | mask-regex | D-4 | P8-10 | The CLI twin of `settle-seconds-in-listing`: the two numbers at the end of a SETTLED observe's listing in `stdout.listing` while `stdout.settled` is JSON `true` (any state word; the owner, 2026-12-04, from `bt-dlg-observe-alert-on-load`). |
| `wait-timeout-measures-in-reason` | normaliser | mask-regex | D-4 | P8-12 | The seconds a timed-out wait waited and the readings it took, in its reason (`did not hold within 0.3s (waited 0.302s, 5 polls)`): this run's, and the poll count moves with the CPU the poller gets (`waits.FIRST_POLL` 0.05 s, `MAX_POLL` 0.25 s). Only the two numbers inside `(waited ..., ... polls)` are masked, only in an MCP answer's `payload.reason`; the asked condition, the timeout, the last reading and the closing sentence stay Exact, and the `polls` field is held by `range-wait-polls`. |
| `range-wait-polls` | rule | range | D-4 | P8-12 | How many readings a wait took (`polls`): at least one, and at most one per `waits.FIRST_POLL` (0.05 s) of the timeout plus the first (7 for a 0.3 s timeout), the smallest poll step the wait ever takes. A cap the case declares from that constant, never one recording. |
| `range-ready-polls` | rule | range | D-4 | P8-14 | How many readings a readiness wait (`--ready-*`, the MCP `ready` object) took, `ready.polls`: at least one and at most one per `presence.FIRST_POLL` (0.1 s) of its timeout plus the first (51 for the 5 s default, 11 for 1 s, 6 for 0.5 s), the smallest poll step the wait ever takes. A cap the case declares from that constant, never one recording. Measured: the same 0.5 s wait read 4 polls in the recording and 5 in 19 of 20 loaded replays, the 5 s wait 13 and 14 in 20 of 20; the state, the arm, `ready.met` and the reason's words stay Exact. |
| `ready-timeout-polls-in-reason` | normaliser | mask-regex | D-4 | P8-14 | The poll count a readiness wait that ran to its deadline prints in its reason (`was not met within 0.5s (4 poll(s), deadline 0.5s): ...`): the same number `ready.polls` holds, held by `range-ready-polls`. Only the digits before ` poll(s), deadline ` are masked, in a CLI `stdout.reason` and an MCP `payload.reason`; the asked condition, the timeout, the deadline, the last reading and the closing sentence stay Exact. |
| `range-film-attempts` | rule | range | D-4 | P8-12 | How many times a film's screencast was restarted before a frame came (`film.attempts`): between 1 and `motion.RETRIES` (3) plus the first try. |
| `range-record-take` | rule | range | D-4 | P8-12 | What a scripted take (`iris record`) measured in THIS run that no earlier entry covers: the seconds the recorder ran (`film_seconds`, `timeline.clock.span_check.recorder_span_s`), the frames it forwarded and dropped, the frames a step's motion decoded and relayed, and the compositor's stamp jitter. A floor of 0 and a cap the case declares from `recorder.TAKE_CEILING_SECONDS` (the seconds) or a loose upper bound (the counts). The state, the reason's template, the step ledger and every other field stay Exact. |
| `record-no-file-reason-measures` | normaliser | mask-regex | D-4 | P8-12 | The frames and the seconds in the reason of a take whose `--out` was empty (`2 frame(s) relayed over 0.04s`), this run's. Only those two numbers are masked, only in `stdout.reason` (and, since P8-44 stage 7, in the `messages[*].payload.reason` of an `iris_record` answer, the same take over the MCP face); the template, the step count and the verdict word stay Exact. |
| `held-seconds-in-step-reason` | normaliser | mask-regex | D-4 | P8-12 | The seconds a pause step held, in its reason (`held for 0.501s`): the clock of this run, 0.500 and 0.501 for a 0.5 s pause. Only that number is masked, only in `stdout.steps[*].reason` (and, since P8-44 stage 7, `messages[*].payload.steps[*].reason` of an `iris_record` answer), and only where the reason STARTS with `held for` (a failed release after a caller's own `--hold` says `was held for 0.9s` mid-sentence and stays Exact); the template stays Exact. |
| `recurred-measures-in-reason` | normaliser | mask-regex | D-4 | P8-12 | The three numbers of a recurrence's reason that follow how many frames Chrome delivered (`(4 frame(s), 0.48s apart) ... and 3 such pair(s) were found across 14 comparison(s)`): the seconds apart, the matched pairs and the comparisons, this run's. Only those three are masked, only in `stdout.reason` and `stdout.recurrence.reason`; the two frame numbers, the lag, the tolerance and the rest of the sentence stay Exact. |
| `session-cap-ages-in-reason` | normaliser | mask-regex | D-4 | P8-10 | The whole seconds each held session had lived, in the reason of a `refused:session-cap` answer (`...(owner x, age 0s); ... (untagged, age 1s)`): the age of a session opened a moment before, this run's (0 on a quiet box, 1 under load). Only the digits between `age ` and `s)` are masked, only while the state is `refused:session-cap`; the owners, the ids, the cap and the rest of the sentence stay Exact (the structured `open_sessions[*].age` is a range). |
| `mask-redirect-state` | normaliser | mask-regex | D-4 | P8-10 | The random `state=` the redirect fixture's `/state-login` puts on its redirect (12 hex digits, new on every request: the shape of an OAuth state or a CSRF nonce), in the baseline's final url and the reason that quotes it. Only the digits after `?state=` are masked, only in `stdout.baseline`; the path, the origin and every other part of the reason stay Exact. |
| `text-keyboard-budget` | normaliser | mask-regex | D-4 | P8-10 | The seconds a `--keyboard` walk spent (`'budget_spent': 0.01`) in the dict the human form of a shot prints: 0.0, 0.01 and 0.02 on three runs of one page under load. Only that number is masked, only in a text stdout; the rest of the dict and every other line stay Exact (the JSON form is the range `range-keyboard-budget`). |
| `cdp-request-id-in-timeout` | normaliser | mask-regex | D-4 | P8-11 | The number of the CDP request that went unanswered, in the reason of a capture a call that never answered ended (`browser failed during capture: CDP timeout after 15.0s waiting for id=15`), or of the rehearsal step it ended (`iris could not measure button "Go": CDP timeout after 15.0s waiting for id=27`): the implementation's own request counter, so it counts the questions THAT implementation asked before this one. Only the digits after `waiting for id=` are masked, only in `stdout.reason` and `stdout.steps[*].reason`; the seconds the timeout was set to and the rest of the sentence stay Exact. |
| `gif-monitor-dropped-count` | normaliser | mask-regex | D-4 | P8-12 | How many network events arrived past the event buffer cap in the reason of `refused:gif-monitor-overflow` (`browser._MAX_BUFFERED_EVENTS` lowered to 1 by a `constant` seam: 6 and 7 on runs of one case). Only the digits after `the network monitor dropped ` are masked, only in `stdout.reason`; the state and the rest of the sentence stay Exact. |
| `gif-timeout-numbers` | normaliser | mask-regex | D-4 | P8-13 | The limit and the frame count in the reason of `unverified:cut-timeout` from the GIF pass (`cut.GIF_TIMEOUT_BASE_S` given -1000 s by a `constant` seam): the limit is a function of the frame count (`-1000 s` plus 0.75 s a frame, printed with `%.0f`), and the count is the cut's own length, 34 to 36 on runs of one take, so the pair is one of exactly three: `-974 s (34 frames)`, `-974 s (35 frames)` or `-973 s (36 frames)`. Only a pair of those three, right after `did not finish within `, is masked, only in `stdout.reason`; any other limit or count (`within 60 s`, `(999 frames)`, `-973 s (34 frames)`) is left as it is and reads DIFFERENT from the golden, and the state and the rest of the sentence stay Exact. |
| `range-achieved-bitrate` | rule | range | D-4 | P8-12 | `quality.achieved_bits_per_second` of a take: the kept file's bytes over the film's seconds, which Chrome's encoder moves between runs of one page (39361 and 37088 measured). A floor of 0 and a cap each case derives from what it keeps: a real film is capped at the recorder's own ask (2,500,000, `quality.video_bits_per_second`, which stays Exact in the same answer; a plain page spends below the ask), and the forced case that keeps TEN bytes is capped at 54 (80 bits over a film of at least the 0.5 s pause plus `recorder.TAIL_SECONDS` = 1.0 s), so a port that reads the encoder's own byte count (37088 measured) reads DIFFERENT. |
| `container-reason-bytes` | normaliser | mask-regex | D-4 | P8-12 | The byte count of Chrome's own film in the reason of `unverified:container` (`the take wrote 17245 byte(s) and the file does not hold together`: 17245 and 16249 on two runs of one case). Only the digits before ` byte(s) and the file does not hold together` are masked, only in `stdout.reason`; the state and the rest of the sentence stay Exact. |
| `chunked-take-reason-measures` | normaliser | mask-regex | D-4 | P8-44 | The chunk and byte counts in the reason of a `--chunked` take that did not finish: the chunk it reached of the chunks Chrome declared (`the film is truncated at chunk 7 of 9`, `3 of 9 fragment(s) could not be read`, `(7 of 9 chunk(s)) that were appended`, `the 5 chunk(s) already on disk`) and the bytes of the prefix it kept (`A PARTIAL file of 18432 byte(s)`), all of which follow when Chrome cut and delivered each fragment. Only those digits are masked, only in `stdout.reason`; the state, the leading state token and the rest of the sentence stay Exact. |
| `bind-chrome-node-ids` | rule | bind | D-4 | P8-09 | A DOM node id Chrome assigns (`backend_node_id`): bound, then exact, like a pid. |
| `range-take-measures` | rule | range | D-4 | P8-09 | The measurements of a live take's stop answer (and the deferral's high-water mark and the frames in flight at the stop): call and gap stamps, film byte counts and seconds, container samples and fps, frame counts (relayed, shielded, dropped), and the three counts that move with load: idle gaps, events queued and events waiting in the deferral, each bounded by a DOCUMENTED constant (see the reason), and the film's fragment and spooled-chunk counts. A floor or cap the case declares; P8-46 kept them as ranges (D-17 as corrected 2026-12-11: the Python's own counts move with load, so they cannot be Exact). |
| `range-shield-rechecks` | rule | range | D-4 | P8-10 | How many times the shield re-read a RELEASED field while it was typed into, and how many of those re-reads failed (`camera.shield.rechecks`, `rechecks_failed`): the re-read follows a key and a typing call has one key per character of its value (`live_film` `rechecks`, bumped once per re-read), so the count is at most the value's length, and a failure is a re-read, so `rechecks_failed` is at most `rechecks`. A caught page (renamed, retyped, rewritten, masked mid-typing) fails at a key that depends on the box's speed. A floor and cap the case declares. |
| `range-take-follow` | rule | range | D-4 | P8-10 | What a live take records about FOLLOWING a tab switch and about the container: the seconds from a switch to the new page's first frame (`follow.first_frame_s[*]`: 1.248 and 1.249, 0.893 and 0.848 measured for one script), the late frames of the old page the tap dropped (`stale_dropped`: 0 or 1, a race), whether Chrome answered the stop asked of the retired tab (`retire_answered`: 0 or 1) the movie header's duration (`container.movie_duration_s`: 2.237 and 2.229) and the host seconds another session's calls took inside the take (`server_busy.host_seconds`: 0.167 and 0.162). A floor of 0 and a cap the case declares: a second count is at most the take's wall cap (`live_take.WALL_CAP_S`, 1800 s) and a count of frames or answers at most the frames a take relays. |
| `range-server-busy-gaps` | rule | range | D-4 | P8-10 | How many `server-busy` gaps a take's film holds (`film.server_busy.gaps`): one stretch per call another session made while the take ran, and only a call above the floor is a gap, so the count is 0 or 1 for a script that makes one such call (0 on a quiet box, 1 under load: the call outlasted the floor). A floor of 0 and a cap the case declares (the number of such calls); the call count (`calls`) stays Exact. |
| `range-live-take-single-reader` | rule | range | D-17 | P8-46 | Exactly three counters of a live take's answers, and nothing else: `pump.deferral.events_replayed`, `pump.deferral.high_water_bytes` and `pump.frames.after_cap` (`messages[*].payload.` before each). The frozen Python reads frames only between calls, so its deferral queue holds page events and hands them back to a reader after a call (its goldens say 5 or more where the Rust says 0, and a high-water mark in bytes where the Rust says 0), and it counts the frames Chrome had in flight past a cap (3 where a Rust reader thread counted 1). The Rust reads frames on a thread, has no queue, and reports what it measures (D-17). A range with a floor of 0 and a cap the case declares, and only a case measured to differ on a field declares it. Exact in every P8-46 case (D-17 as corrected 2026-12-11, held by `TestD17AgainstTheCommittedCases`): `pump.deferral.cap_bytes`, `deferral_capped`, `capped_now`, `frozen_s`, and `camera.server_busy.calls` and `marks_failed`. `events_queued`, `events_waiting` and `high_water_bytes` are also D-4 ranges under `range-take-measures` (since P8-14: the Python's own counts move with load), and `camera.server_busy.host_seconds` a D-4 clock range under `range-take-follow` (since P8-10). |
| `range-shield-reraise-one-back-navigation` | rule | range | D-17a | P8-46 | The shield's re-raise counter on ONE case: `camera.shield.history_reraised` (`messages[*].payload.camera.shield.history_reraised`) in `bt-ls5-key-foreground-timer-control` only, whose page makes one back navigation that the frozen Python counts twice (its idle read sees it and its replay of the deferred event sees it again: golden 2) and the Rust once (1). The entry carries `cases`, so no other case id may declare the range (the loader refuses it, `unlisted-widening`, and the comparator reads another id Exact). A floor of 1 (the shield was re-raised at least once) and a cap of 2; the field stays Exact in every other case and the Rust keeps reporting the true count. |
| `take-stderr-bytes` | normaliser | mask-regex | D-4 | P8-10 | The film's byte count in the stderr line a take that ended by a cap writes (`ended by wall-cap (2 call(s), 2 step(s) logged; film written: film.mp4, 21026 byte(s))`): Chrome's bytes, this run's. Only the numerals before ` byte(s)` are masked; the cap's name, the call and step counts and the file name stay Exact. |
| `wait-seconds` | normaliser | mask-regex | D-4 | P8-09 | The seconds of a met wait's reason (`after 0.006s (1 poll)`), nothing else: the template, the poll count and the clamp note stay Exact. |
| `chrome-target-id` | normaliser | mask-regex | D-4 | P8-10 | The id Chrome assigns a page target (32 upper-case hex digits, new on every run), named by a popup row's `target` and by the `switch.target` of a tab-switch film gap beside the session's own tab id (`tab`, which stays Exact). Only a value of that exact shape is masked. |
| `chrome-frame-id` | normaliser | mask-regex | D-4 | P8-10 | The id Chrome assigns a frame (32 upper-case hex digits, new on every run of one page), in a listed node's `frame` and in the `--- frame: <url> [<id>]` line of an observe listing. Only a value of that exact shape is masked, in those two places; the url, the ref and every other key of the node stay Exact. |
| `chrome-frame-id-in-listing` | normaliser | mask-regex | D-4 | P8-10 | The same id as `chrome-frame-id`, in the `--- frame: <url> [<id>]` line an observe listing opens each frame's rows with. Only the 32 hex digits between the last pair of brackets of a line that begins with the frame marker are masked; the url and every row stay Exact. |
| `chrome-frame-id-in-reason` | normaliser | mask-regex | D-4 | P8-10 | The same id as `chrome-frame-id`, in the reason of the refusal of an act on a ref inside a frame (`... is inside frame <id>, and iris measures a frame in that frame's own coordinates`). Only the 32 hex digits after `inside frame ` are masked; the state token and the rest of the sentence stay Exact. |
| `chrome-blob-uuid` | normaliser | mask-regex | D-4 | P8-10 | The UUID path of a `blob:` URL Chrome mints for `URL.createObjectURL` (new every run), named by a closed popup's row and the act's reason. Only the UUID shape is masked; scheme, origin and `scheme_ok` stay Exact. |
| `any-film-hash` | rule | any-string | D-4 | P8-09 | The SHA-256 of a film Chrome encoded: bytes are Chrome's, so a case compares the film by decoded pixels, never by hash. |
| `free-take-stop-reason` | rule | free-text | D-4 | P8-09 | The prose of a live take's stop answer (`state` recorded), which carries byte counts and seconds. The state stays exact. |
| `free-take-partial-reason` | rule | free-text | D-4 | P8-12 | The prose of a live take's stop answer when the film was cut short (`state` `unverified:live-take-partial`): it names the chunk the write-out reached, the bytes of the kept prefix and the spool's own count, which are this run's. Only while the state is `unverified:live-take-partial`; the state and the leading state token stay exact. |
| `property-pixels` | rule | property | D-4 | P8-07 | Pixel-derived values (`dominant`, `colour`): a planted colour (`expected`) within a per-channel tolerance of at most 32. Never bytes, never a pattern. |
| `no-browser-reason` | rule | free-text | C-21 | P8-07 | The reason text of `refused:no-browser` names `iris browser install`; the state token is unchanged. |
| `no-browser-reason-wording-mcp` | normaliser | mask-regex | C-21 | P8-40 | The MCP twin of `no-browser-reason-wording`: the same three whole-string sentences for `refused:no-browser`, in `messages[*].payload.reason` and `messages[*].payload.preflight.reason`, and only while that payload's `arm` is `refused:no-browser` on both sides. Each becomes one token on both sides; any other text stays Exact. |
| `no-browser-reason-mcp` | rule | free-text | C-21 | P8-07 | The same text over the MCP face. |
| `no-browser-reason-wording` | normaliser | mask-regex | C-21 | P8-32 | The EXACT sentences a native verb says for `refused:no-browser` where the Python says `chrome-headless-shell not installed`: that sentence, `...; run: iris browser install`, the sentence the Python's `session.open_session` says (`...; run: npx playwright install chromium`, the one a one-shot `baseline` reaches, P8-33) and `...: IRIS_CHROME=<value>, and iris cannot see anything there` (an `IRIS_CHROME` that names nothing), whole-string, in `stdout.reason` and `stdout.preflight.reason` and only while `stdout.arm` is `refused:no-browser` on both sides. Each becomes one token on both sides, so a case that declares nothing for those fields compares them Exact after the mask and a reason in any other words fails. The four verify-path cases of P8-32 use this entry instead of `no-browser-reason`, which accepts any text. |
| `doctor-install-hint` | normaliser | mask-regex | C-21 | P8-21 | The command `iris doctor` names when no browser is installed: the Python says `run: npx playwright install chromium`, the Rust `run: iris browser install` (D-6). Only that clause of `stdout.note` is masked, to one token, and only while `stdout.chrome_shell_state` is `absent` on both answers (a plain `doctor`: the `--media` report has no such key, so P8-48's reworded note is judged by its own entry); the leading words, every clause after it (slots, state files) and every other key stay Exact. |
| `doctor-media-install-hint` | normaliser | mask-regex | C-21 | P8-48 | The command `iris doctor --media` names when no browser is installed: the Python says `chrome-headless-shell is not installed (run: npx playwright install chromium), so WebCodecs could not be checked`, the Rust `(run: iris browser install)` (D-6). Only the `run: ...` clause is masked, to one token, in `stdout.browser.error` and `stdout.note`, and only while `stdout.browser.state` is `absent` on both answers (the `--media` report is the only document with that key, so no other verb is touched and the plain `doctor` keeps its own entry, `doctor-install-hint`); the words before and after the clause (the `note`'s `the browser media check could not run: ` and its ffmpeg sentence) and every other key stay Exact. Three cases need it: the golden `absent` ones (`bt-dm-no-browser-is-a-nonzero-exit-and-still-reports-ffmpeg`, `st-cli-doctor-media-ffmpeg-not-a-program`, `st-cli-doctor-media-no-scratch-directory`). |
| `iris-version` | rule | any-string | C-19 | P8-07 | The value of `iris_version` names the build that answered. |
| `flow-environment-iris-version-now` | normaliser | mask-regex | C-19 | P8-39 | The version a flow replay names as `now` in a drift row of `iris_version` (`stdout.after.flow.environment[*].now`): each build writes its own. Only a value shaped like a version is masked, to `<version>`, and only in a row whose `field` is `iris_version`; the field name, `recorded`, the clause in every reason and the number of rows stay Exact. |
| `mcp-error-type-names` | normaliser | mask-regex | D-4 | P8-07 | Python exception and type names inside a JSON-RPC error message (the name only). |
| `mcp-tool-error-type-names` | normaliser | mask-regex | D-4 | P8-07 | The same names inside a tool's `isError` text. |
| `argparse-usage-wording` | normaliser | argparse-signature | C-22 | P8-07 | argparse's usage-block wrapping and `<prog>: error:` framing at exit 2. The refusing parser, the flags, the verb list and the error message stay Exact. |
| `mcp-server-version` | normaliser | mask-regex | C-19 | P8-40 | The version the MCP server names itself with (`initialize`: `serverInfo.version`; `server/discover`: `_meta."io.modelcontextprotocol/serverInfo".version`): the build that answered, as `iris_version` is. Only a value shaped like a version is masked, to `<version>`, in those two fields of a reply; the server's name, the protocol versions and every other key stay Exact. |
| `baseline-stamp-iris-version` | normaliser | mask-regex | C-19 | P8-40 | `environment.iris_version` of a baseline's stamp file (`files.*.json.environment.iris_version`): the frozen Python's `0.3.0.dev0` in the golden, this build's version in a replay. Only a version-shaped value, to `<version>`, in that one key; the file, the rest of the `environment` object, `bytes` and `name` stay Exact. |
| `baseline-stamp-browser-build` | recorded-null-vs-string | golden `null` against a replay non-empty string | D-13 | P8-40 | `environment.browser_build` of a baseline's stamp file: the frozen Python stamps `null` in every sidecar (its `Browser` has no `binary`), this port the launched path (a real check, D-13's confirmed extension). Forgiven only as golden `null` against a replay non-empty string, inside an object whose keys are exactly `bytes`, `environment`, `name`; a replay `null`, an empty or non-string value, a golden string and every other stamp key stay Exact. |
| `flow-header-iris-version` | normaliser | mask-regex | C-19 | P8-40 | `header.iris_version` of a saved flow: in the `saved` answer of `iris_flow` (`messages[*].payload.header.iris_version`) and in the flow file a case reads (`files.*.json.header.iris_version`): the frozen Python's `0.3.0.dev0` in the golden, this build's version in a replay. Only a version-shaped value, to `<version>`, in those two places; the rest of the header (`browser_build`, `device`, `dpr`, `network_policy`, `profile`, `route`, `swiftshader`, `viewport`), the steps and every other key stay Exact. |
| `mcp-ping-wait` | rule | range | C-20 | P8-07 | How long a `ping` waits behind a long call (a serial Python server only). |
| `not-text-spelling` | normaliser | mask-regex | C-22 | P8-07 | The `not-text:<type>` spellings, built from a Python type name. |
| `server-busy-marks` | normaliser | drop-rows | C-20 | P8-07 | The `server-busy` rows of a live take's gaps. Held to what Q-10 finds a downstream reader uses. |
| `film-gaps-no-frames-class` | list-class | no-frames rows of `film_gaps` | D-4 | P8-10 | The `no-frames` gaps of a take's film are a timing-derived class: how many there are (3 and 4, 2 and 3, 1 and 2, 3 and 2 on runs of one case), whether one stalled film splits into two, and whether the last stretch of a still page opens one all move with when Chrome's frames arrive. Their number is a range bounded by `timeline_schema.FILM_GAPS_MAX` (96, shared with the other page gaps) and by the film's own length over `FILM_GAP_MIN_SECONDS` (1.0 s); each must be at least that long, inside the film and after the one before; their `t0` and `t1` are the take-measure ranges. A `no-frames` gap may split, appear or go but not move across a gap of another kind; the page gaps must be in time order and apart, and a `no-frames` gap's place is read from time, not from the list index. Every OTHER gap in the list (`shield`, `tab-switch`, `dialog`, `viewport`, `card`, `idle`, `overflow`) is compared exactly, in order, with its `n` and `switch`: a missing or extra one reads different. Applies to every case that carries a `film_gaps` list. |
| `downloads-dir-in-opened-reason` | normaliser | mask-regex | D-4 | P8-37 | The directory a downloads session says it saves into, in the reason of its `opened` answer (`downloads are SAVED (opted in) into /tmp/.../s4242/downloads, at most 25 MiB each`): the session id in the path is the browser's pid, new on every run, and D-4 puts temp and artifact paths in Bound. Only the path between `into ` and `, at most` is masked, only in `stdout.reason`; the sentence, the cap and the file count stay Exact, and the `downloads.dir` field beside it is bound. |

Known gaps, so nobody reads silence as coverage: the argparse text an MCP tool returns after `bad arguments:` is Exact until P8-40 adds a signature entry for it (it is the CLI's text with its newlines folded, and it does not parse the same way); the `film.server_busy` summary of C-20 is NOT covered (it
is a count of the dropped rows; Q-10 decides it); argparse's abbreviation behaviour (SPEC "unruled", P8-20).

## Intended differences (behaviours the answer does not carry, so the comparator has no field for them)

An entry above widens how the comparator reads a FIELD. A difference in what a process does inside itself, which no result key shows, has no field to
widen and is never a loosened comparison: it is listed here, with the decision that permits it, the row that adds it, the Python's behaviour and the test
that shows the Rust's. A row never adds one to make its own cases pass (standing rule 2); each is a thing the Python gets wrong or leaves open, and the
Rust does not copy it.

- **a-value-iris-never-read-is-not-kept** (decision: a security fix, I-5, a credential never reaches a file; found on the shipped build 2026-12-22).
  - *The frozen Python:* a `type` (or `select`, or a one-character `press`) whose locator did not resolve, whose ref was stale or whose gate could not measure the target is logged WITH its value, and `flow.save` writes it into the flow. A `check` of an element that was never read is logged with its expectation and saved the same way.
  - *The Rust:* a value is kept in the session's step log only where the gate read the target and found it is no credential field (`iris_ritual::batch::act_once`), an expectation of a locator check only where the element was read (`iris/src/mcp/held.rs`). Otherwise the row holds `null` and `value_withheld`, and `flow save` names the step in `skipped` with `refused:credential-step`. A named key for `press` is not text and is kept. No recorded case saves after such a step, so no golden moved.
  - *The tests:* `iris/tests/credential_leaks_real.rs` `a_value_whose_field_iris_never_read_reaches_no_flow_and_the_save_names_it`, `a_check_of_a_field_iris_never_read_keeps_no_expectation`.

- **a-prompt-answer-is-never-saved** (decision: the owner, 2026-12-22: a dialog's prompt text is never saved).
  - *The frozen Python:* the `dialog` verb's `text` is logged on the session's step and `flow.save` copies it into the flow. `flow.run` refuses a `{{user}}` or `{{pass}}` in a `value`, an `expected`, a `url` or a wait's `text`, and types one found in a dialog step's `text` into the prompt.
  - *The Rust:* the step log holds no dialog text. An accepted prompt's step is not saved (`skipped`, `refused:credential-step`); a dismissal or a confirm that was given text is saved without it and the save's `reason` says so. A dialog step whose `text` holds a placeholder is `refused:unsubstituted` with nothing dispatched. A hand-written flow or screenplay that holds `text` runs as before.
  - *The tests:* `iris/tests/credential_leaks_real.rs` `a_prompt_answer_is_never_saved_and_the_save_says_so`; `batch_differential.rs` and `flow_differential.rs` compare the frozen Python's answers with exactly this change applied (`intended`).

- **a-screenplays-typing-into-a-credential-field-is-shielded** (decision: a security fix, I-5, a credential never reaches a pixel; found on the shipped build 2026-12-22).
  - *The frozen Python:* `iris record` shields a profile's sign-in only. A screenplay's literal `type` into a password field is filmed, and a page that paints the value shows it in the film.
  - *The Rust:* a take runs the live take's sticky shield (`iris_ritual::take_shield`, over `live_shield::Core`) on the gate's reading: a target iris reads as a credential field raises it before the first key, and it stays up until the tab loads a fresh document in a later step. Typing into a field iris read as ordinary is filmed. No recorded case types a literal into a credential field, so no golden moved.
  - *The tests:* `iris/tests/credential_leaks_real.rs` `a_screenplay_typing_into_a_password_field_films_behind_the_shield_until_a_new_document` and the conformance case `st-cli-record-shield-literal-password-reveal-never-filmed`.

- **a-url-password-is-never-printed** (decision: a security fix, I-5; found on the shipped build 2026-12-22).
  - *The frozen Python:* a URL with userinfo is echoed as given in `url`, in reasons, in network and console rows, in the session registry, in a film's sidecar and in MCP answers.
  - *The Rust:* the browser is handed the URL as it is; where iris prints or stores that URL the userinfo is `***@`, taken apart as the browser takes a URL apart (`iris_verdict::userinfo`), before any cut: URL fields, iris's own sentences, console and network records, the registry record, the sidecar. An address the browser reported is masked only inside its authority. A URL the caller wrote is masked to the last `@` where what is left cannot be a host and port, and withheld with a sentence that says so where the port is empty or there is a userinfo and no scheme (`iris-ritual/tests/differential.rs` `PREFLIGHT_MASKED` lists the recorded preflight rows that change); what the browser reads as valid with no userinfo is shown. A scheme other than http, https, ws, wss and ftp has its userinfo looked for only before the first `/`. Nothing is remembered and no word is scrubbed: names, locators, typed values, expectations, paths, verdicts and saved flows are as they were. A string with no userinfo is byte for byte the same. Two recorded cases echoed a userinfo URL, `st-p848c-odd-learn-url-userinfo-bracket-no-browser` (`learn`'s `start`, `https://a]b@h/`) and `tls-unparsable-https-target-is-the-pythons-raise` (`shoot`'s `url`): their goldens are replaced by reviewed Rust recordings in which that one field holds `***@`, every other field unchanged. A username alone is masked too, since a token is often passed that way.
  - *The tests:* `iris-verdict/src/userinfo.rs` `tests`, `iris/tests/credential_leaks_real.rs` (`a_password_in_a_url_reaches_no_answer_and_no_file_and_the_browser_still_gets_the_url`, `a_url_password_written_with_raw_characters_is_masked_in_full`, `a_url_password_changes_no_word_path_name_or_evidence`, `a_session_on_a_url_with_a_password_saves_and_replays_what_was_typed_verbatim`), and the conformance case `st-cli-shoot-url-password-never-printed`.

- **a-flow-keeps-no-step-holding-a-typed-password** (decision: a security fix, I-5; 2026-12-22).
  - *The frozen Python:* `flow.save` leaves out a step that typed into a credential field and no other, so the same password in another step's value, expectation, locator name or url is written to the file, one typed into the wrong field first among them.
  - *The Rust:* at save, a step that would be written and whose copied text (a value, an expectation, a url, a locator name, a drag destination) holds a value the session typed into a credential field, in any spelling the redaction knows, is left out and named in `skipped` with `refused:credential-step` (`iris_ritual::flow::mark_known`). A value of eight characters or more is matched anywhere, a shorter one as a whole word, one under four only as the whole value. No recorded case saves after such a step, so no golden moved.
  - *The tests:* `iris/tests/credential_leaks_real.rs` `a_step_holding_a_password_the_session_typed_is_left_out_of_the_flow_and_named`.

- **a-film-shows-the-page-after-the-shield** (decision: the film shows what the page shows; found 2026-12-22).
  - *The frozen Python:* the card comes down over whatever frame the compositor last had. A screencast is change-driven, so a page that loaded behind the shield and then stands still is never filmed, and a live take whose every frame fell inside a shield has no film at all.
  - *The Rust:* when the shield comes down after a step or a call, the screencast is stopped and started again, frames of the old one are dropped, and the card stays until the first frame of the new one is drawn (`iris_ritual::relay::Relay::shield`); a take stopped within a second of that holds it for the rest of the second. The end of a sign-in and a live take's release of a plain field ask for no frame. When the shield rises and lowers is unchanged, and no recorded field of a case states the difference.
  - *The tests:* `iris/tests/credential_leaks_real.rs` `a_recorded_login_ends_on_the_static_page_that_loaded_behind_the_shield`, `a_live_take_of_a_login_shows_the_static_page_that_loaded_behind_the_shield`.

- **help-says-what-is-withheld** (decision: it follows the two security fixes above; 2026-12-22).
  - *The frozen Python:* `record --repo`'s help speaks of the sign-in shield only, and `act --text`'s of the prompt it answers.
  - *The Rust:* each says what now holds too: a screenplay that types into a password field is filmed behind the shield, and a prompt's text is never saved in a flow. `conformance/contract/cli.json` carries the two new sentences.
  - *The tests:* `iris/tests/differential.rs` (`HELP_CHANGES`, the recorded corpus with exactly these two changes) and the cases `fr-help-record` and `fr-help-act`, whose goldens were replaced by reviewed Rust recordings.

- **cut-mp4-pass-is-network-blackholed** (decision: D-19, the owner 2026-12-11 by `AskUserQuestion`, P8-47 plan Q4; row P8-47).
  - *The frozen Python:* `_chrome_pass` (`iris/cut.py:4131-4139`) launches the mp4 pass's scratch browser with no resolver rule (`browser.Browser(shell, ud, dpr=1)`); only `_gif_pass` (`:4594-4597`) blackholes its browser with `preflight.resolver_args(page_uri)`. The scratch page is a `file:` page iris wrote, which loads the take as a Blob and records a canvas, so it makes no request of its own; nothing stops a page from asking.
  - *The Rust:* `iris_media::cut::chrome::ScratchBrowser::open` launches EVERY pass (the mp4 pass now, the GIF pass at stage 4) with `--host-resolver-rules=MAP * ~NOTFOUND` (`BLACKHOLE_RULE`), so a request the scratch page makes to any host, an IP literal included, is never connected. No answer key shows it (the mp4 sidecar's `browser` block has no `network`, and none is added), so no case can compare it.
  - *The tests:* `iris-media/tests/cut_pass_real.rs` `the_scratch_browser_of_the_mp4_pass_carries_the_blackhole_rule_while_the_pass_runs` (the rule read back from the RUNNING browser's own command line, exactly one and exactly the blackhole) and `a_request_the_scratch_page_makes_to_a_loopback_listener_is_never_connected_but_is_from_an_open_browser` (a loopback listener takes no connection from the page's `fetch` nor from the browser itself, while the same listener does take one from a browser launched without the rule, so the zero is the rule's doing).

- **remux-film-is-written-with-a-no-replace-claim** (decision: D-20 part 2, the owner 2026-12-12 by `AskUserQuestion`, P8-48 plan Q1; row P8-48; part 1, the blackholed scratch browser of `doctor --media`, is `doctor-media-scratch-browser-is-network-blackholed` below).
  - *The frozen Python:* `ffmpeg._pipeline` (`iris/ffmpeg.py`) checks that `<out>` and `<out>.json` do not exist and, many seconds later (a remux is a child process), writes the film with `paths.write_out(atomic=True)`, which RENAMES over whatever stands at the name (its own docstring: "the check and the rename are not atomic with each other, which is stated and not closed"). A file made in between, by another process or another `iris media remux`, is replaced with a derived one.
  - *The Rust:* `iris_media::ffmpeg::pipeline` claims the film's name with `Door::write_out_atomic(.., no_replace = true)` (`link(2)`, as `iris cut` claims its names): whatever exists at the name when it is taken, a file, a link or a directory, is kept and the answer is the check's own `refused:out-exists`, state and sentence. The sidecar is NOT claimed that way (it is written as the Python writes it, an atomic replace: a no-replace claim would change the wording `st-cli-remux-sidecar-unwritable` holds, and its name was checked free moments before). No answer key shows the difference, so no case can compare it, and no key or state is added.
  - *The tests:* `iris-media/tests/ffmpeg_pipeline.rs` `a_file_created_after_the_check_is_never_overwritten_and_the_answer_is_the_checks_own` and `iris/tests/media_native.rs` `a_film_created_after_the_check_is_never_overwritten` (a stand-in that wins the race by making the film's name while the run is in flight: the front keeps its bytes and answers `refused:out-exists` with no sidecar, and the same stand-in through the frozen `bin/iris` REPLACES the file, so the stand-in is a real race and the control is live).

- **doctor-media-scratch-browser-is-network-blackholed** (decision: D-20 part 1, the owner 2026-12-12 by `AskUserQuestion`, P8-48 plan Q1; row P8-48, stage 3; part 2 is `remux-film-is-written-with-a-no-replace-claim` above).
  - *The frozen Python:* `doctor_media.browser_check` (`iris/doctor_media.py:97`) launches the check's scratch browser with no resolver rule (`browser.Browser(shell, ud, dpr=1)`). The page is a static `file:` page iris wrote into its own `iris-media-*` profile directory and makes no request of its own; nothing stops a page from asking.
  - *The Rust:* `iris_media::cut::chrome::ScratchBrowser::open_with` (the cut's own scratch browser, shared with `doctor --media` since stage 3) launches the check's browser with `--host-resolver-rules=MAP * ~NOTFOUND` (`BLACKHOLE_RULE`), so a request the scratch page makes to any host, an IP literal included, is never connected. No answer key shows it (the report has no `network`, and none is added), so no case can compare it.
  - *The tests:* `iris-media/tests/doctor_media_real.rs` `the_check_browser_carries_the_blackhole_rule_while_it_runs_and_a_request_to_a_loopback_listener_is_never_connected` (the rule read back from the RUNNING browser's own command line, exactly one and exactly the blackhole, as the cut's read-back reads it; a loopback listener takes no connection from the page's `fetch`, while the same listener takes one from a browser launched without the rule, so the zero is the rule's doing).

- **ffmpeg-path-search-judges-the-whole-chain** (decision: D-20a part 1, the owner 2026-12-12 by `AskUserQuestion`, after the P8-48 security audit, finding 1; row P8-48).
  - *The frozen Python:* `ffmpeg.locate` (`iris/ffmpeg.py:177`) skips a PATH entry that is a world-writable directory or that holds a world-writable `ffmpeg`, and judges nothing else. MEASURED by the audit: a `0755` entry whose `ffmpeg` is a link into a `0777` directory, and a `0755` entry whose parent is `0777`, each ran planted code as the user.
  - *The Rust:* `iris_media::ffmpeg::detect` does not leave the resolving to the kernel: `walk_links` walks the candidate from the PATH entry as spelled to the final regular file, component by component and link by link (a relative link target is joined to the directory the link is read in, an absolute one restarts at `/`, `..` leaves the directory it is read in), and judges, for the world-write bit with the sticky bit NOT excusing it (so `/tmp` fails), EVERY directory the walk passes through, each with all its ancestors up to `/`: the entry's own components, the directory each link is read in, the components of each link's target and the directories a `..` leaves, and the real file's directory. At most 40 links are followed (the kernel's `MAXSYMLINKS`: the 40th is taken, the 41st is `ELOOP`); a loop, a longer chain or a component that cannot be read is a skip with its reason (`skipped a PATH entry whose ffmpeg could not be followed to a file: <entry> (<why>)`), where a missing file or a dangling link stays the ordinary silent pass-over. A candidate that fails the world-write rule is skipped and named (`skipped a PATH entry whose ffmpeg is in, under or linked into a directory that anyone can write: <entry> (under <directory>)`), and the search goes on. What was judged is what is run (the final resolved path). `IRIS_FFMPEG` is the operator's explicit choice and is not judged this way. A group-writable directory and one another non-root user owns are not judged (D-20a names the world-write bit). No answer key of a case shows it (a box where the search finds an ffmpeg under a world-writable parent is not one a case can build), so no case compares it.
  - *The tests:* `iris-media/tests/ffmpeg_detect.rs` `a_link_into_a_world_writable_directory_is_skipped_named_and_never_run`, `an_entry_under_a_world_writable_parent_is_skipped_named_and_never_run` (0777 and 1777), `a_path_entry_that_is_a_link_is_judged_where_it_leads_and_where_its_file_really_is`, and, since review round 2 MED-1 (each was red against the version that judged the entry, the resolved entry and the file's directory only, and ran planted code): `a_link_in_an_open_directory_that_leads_elsewhere_is_skipped_named_and_never_run`, `a_path_entry_that_is_a_link_through_an_open_directory_is_skipped_named_and_never_run`, `a_relative_link_is_read_in_its_own_directory_and_a_dotdot_that_leaves_an_open_directory_is_judged`, `a_loop_a_chain_longer_than_forty_links_and_a_directory_that_cannot_be_read_are_skipped_with_their_reason` (the 40 and 41 bounds are checked against the kernel's own answer in the same test) and `a_clean_chain_of_links_across_clean_directories_is_taken_and_the_final_file_is_what_runs`; also `the_override_is_not_judged_by_the_chain` and `the_real_walk_reaches_the_root_so_a_sticky_tmp_fails_it`. Each shape ran planted code through the frozen rule (the traps are live: a control runs each).
  - *A consequence for tests:* the tests' safe trees sit under `CARGO_TARGET_TMPDIR`, not `/tmp`. On the box this was written on, that path runs through a parent directory that is `0777` there, so the literal rule rejects it too; the cases that need a safe tree go through `locate_in_below` (the chain judged below the target tmp directory and not above it), a test door nothing in the product calls.

- **ffmpeg-child-has-a-memory-limit** (decision: D-20a part 2, the owner 2026-12-12 by `AskUserQuestion`, after the P8-48 security audit, finding 2; row P8-48).
  - *The frozen Python:* `ffmpeg._limits` sets `RLIMIT_FSIZE` and `RLIMIT_CORE` and no memory limit (`RLIMIT_AS` would be a guess on a static build). MEASURED by the audit and again here: a 955-byte mp4 that declares 20 million one-byte samples in two tracks drives ffmpeg 7.0.2 to 962 MiB of private writable memory in 1.8 s (`remux`; 10 million samples in one track, 273 MiB), and the count has no ceiling.
  - *The Rust:* the child gets `RLIMIT_DATA` of 1.5 GiB, 1536 MiB (`Bounds::data_bytes`; 768 MiB until the ruling of 2026-12-13, below), set in the child with the other two limits as the smaller of the value and the hard limit it inherited. `RLIMIT_DATA` counts private writable memory (heap, anonymous mappings, thread stacks), not file-backed pages and not reserved address space. What a child does when it cannot get memory depends on the use. `loudnorm` and `aac` end by their own error, which is the existing `unverified:ffmpeg-failed` with nothing written: MEASURED with the real ffmpeg 7.0.2 under `prlimit --data` (5 inputs of 40 s, an 8-channel wav, flac and Vorbis, a 6-channel m4a and a stereo mp3, each under both uses at 30 limits from 24 to 768 MiB, the range of that measurement and not the limit: 300 runs), every limit that was too small ended exit 244 (`Cannot allocate memory`), 245, an abort (`Assertion best_input >= 0 failed`) or SIGSEGV, and in no run did a child exit 0 with an output shorter than its input (every exit 0 held the full 40.0 s); two longer inputs (8 channels for 60 s, stereo for 200 s) agree. **`remux` does NOT end that way:** ffmpeg's mov demuxer drops the samples of a track whose index it cannot build, goes on and exits 0 with an empty stderr (review round 2, MED-2, measured: a 28,803-byte film declaring 34 million audio samples came out `remuxed` with 50 video packets and 0 audio). A remux is therefore also held to the stream-copy rule, the next entry. The value is measured, with the real static ffmpeg 7.0.2 (the only real build on the box that reads mp4; the ms-playwright build answers the probes in 2 MiB and cannot read mp4), against: every probe 27 MiB; `remux` of a 250 MB film 47 MiB; `aac` of 1398 s of stereo 48 kHz 78 MiB; `loudnorm` of 1398 s of stereo 48 kHz (the longest the 256 MiB decoded cap allows) 253 to 259 MiB; and, for the record, `loudnorm` of EIGHT channels (which the audio caps admit) 652 to 702 MiB, whatever the sample rate. **THE VALUE IS 1.5 GiB, the owner's ruling of 2026-12-13, over the first value of 768 MiB** (which was 2.96 times the worst stereo `loudnorm`, 1.09 times the eight-channel one and below the 929 to 962 MiB of the crafted file). Why: 768 MiB refused a legitimate 8-channel 48 kHz Vorbis file of 40 s under `loudnorm` (MEASURED: it aborted at 768 to 900 MiB and passed at 1000; the 8-channel wav of the same length passed at 725), and no value lets that file through and also stops the crafted 1 KB film (962 MiB). 1.5 GiB is 5.9 times the worst stereo `loudnorm`, 2.2 times the eight-channel wav and 1.5 times the top of the Vorbis range; the 8-channel Vorbis file now passes (`normalised` under the default bounds, a real-ffmpeg test), and the crafted film of 20 million samples now runs whole. The limit still bounds the crafted film because its use grows with the sample count it declares (24 bytes of index a sample, no ceiling on the count): a film declaring 100 million samples cannot get its memory and a remux of it is refused. Audio or video lost to the limit is caught by the lost-samples check, the next entry.
  - *The tests:* `iris-proc/tests/limits.rs` (`the_data_limit_is_set_before_the_program_runs_only_when_asked_and_a_browser_has_none`, `the_smaller_of_the_inherited_hard_data_limit_and_the_cap_is_what_the_child_gets`), `iris-media/tests/ffmpeg_child.rs` `the_child_has_a_memory_limit_and_a_program_that_wants_more_does_not_get_it` `iris-media/tests/ffmpeg_pipeline.rs` `a_child_that_cannot_get_the_memory_it_asks_for_is_the_failed_ffmpeg_state_and_leaves_nothing` (the control runs the same stand-in under the default and it succeeds) and, for the ruling of 2026-12-13, `iris-media/tests/ffmpeg_pipeline_real.rs` `an_eight_channel_48khz_vorbis_file_passes_loudnorm_under_the_default_memory_limit` (the real ffmpeg: the 8-channel Vorbis file is `normalised` under the default and, as the control, `unverified:ffmpeg-failed` under 768 MiB for the static 7.0.2). `ffmpeg_child.rs` also asserts that the default refuses 1700 MiB and gives 1400 MiB. The real numbers are in `docs/gotchas/sessions-processes-state.md`.

- **ffmpeg-remux-that-lost-samples-is-not-a-success** (decision: D-20a part 3, added by the coordinator on review round 2 MED-2, 2026-12-13; row P8-48; the owner has not ruled on it itself).
  - *The frozen Python:* `ffmpeg._check_output` asks only for a readable mp4 with a duration, so a film that came out of ffmpeg with a track gone, or with fewer samples than the input declares, is `remuxed` (exit 0) as long as one track is good. It has no memory limit, so the limit cannot cause this there; a damaged input can. MEASURED (review, the film of the test below): the Python answers `remuxed` with 50 video and 28,755 audio packets of the 34,000,000 the input declares.
  - *The Rust:* after the child exits 0 and the output is a readable film with a duration, `pipeline::lost_samples` compares, per kind in order (video, then audio: the template maps `0:v?` then `0:a?`), the samples each track of the INPUT declares (`iris_ritual::mp4::Film::declared_tracks`: the sample table's `stsz` or `stz2` count plus every `trun` sample of a fragment that names the track, read from the bytes that were staged and hashed, never from the media data) with the output's. A track the input declares empty is not expected; a track of another kind is not copied by the template. A track fewer, or a count that differs at all, is `unverified:ffmpeg-output`: `ffmpeg exited 0 but it lost samples: <the shortfall>, so a copy that drops what it cannot index (the child's memory limit, or a damaged input, does this) was not a remux; nothing was written`. It says so whichever caused it. Only `remux` is held to it: `aac` and `loudnorm` re-encode, and the 300 runs of the previous entry found no exit 0 with audio cut short.
  - *MEASURED that it refuses no legitimate film:* 35 films, in-count equal to out-count for every track of every one (0 differences; 1 refused for a reason that is not this rule: `sample-init-chunk.mp4` is an init segment with no samples, "carries no duration", as before): the 13 mp4 files tracked in the repo (`conformance/fixtures/takes`, the container and phase 7 probe research, plain and killed-prefix takes), 8 fresh films made through the frozen `bin/iris` in this work (`iris record` plain and `--chunked`, a take with a click, and `iris cut` plain, with `--audio` for a chunked and a plain take, and with `--audio --audio-normalize`: fragmented and not, with and without sound; audio 101 samples in and out), 3 cuts and 11 longer real takes (up to 7,771 samples).
  - *Where the answers differ:* any input whose copy comes out short of what it declares, whatever the cause: the films of the tests (a 100-million-sample audio track, which the Rust child cannot index under 1.5 GiB, and a 34-million-sample one, which fits the limit and which ffmpeg, with or without it, cannot copy whole out of a 28 KB file), and a damaged input whose declared samples are not all in the file. The Python says `remuxed` with the lesser film, the Rust says `unverified:ffmpeg-output` and writes nothing.
  - *The tests:* `iris-media/tests/ffmpeg_pipeline.rs` `a_remux_whose_output_lost_samples_or_a_track_is_never_a_success_and_writes_nothing` (four shortfalls), `a_remux_that_kept_every_sample_is_a_success_whatever_order_the_tracks_come_in` (the control, and the empty and other-kind tracks), `a_track_declared_in_a_compact_size_box_is_counted_too` and `the_other_two_uses_are_not_held_to_the_copy_rule`; `iris-media/tests/ffmpeg_pipeline_real.rs` `a_film_whose_audio_index_does_not_fit_the_memory_limit_is_refused_and_the_same_film_with_a_small_index_is_remuxed` (the real ffmpeg: the 94-sample control remuxes with 50 and 94 packets; the 100-million film is refused under the default 1.5 GiB with no audio packet kept; the 34-million film, whose index fits, is refused under the default and under 8 GiB for the 28,755 samples it kept of 34 million). Each was red against the version without the rule (`remuxed`).

- **ffmpeg-adapter-smaller-differences-of-the-p8-48-review** (decisions: D-20 and D-20a; the user's ruling of 2026-12-12 for row P8-48c, "refuse by name"; row P8-48, review round 1 LOW-1 and MED-2). Four small ways the Rust and the Python answer differently that no result key can show, each named so none is silent:
  - *A hard `RLIMIT_FSIZE` below the 320 MiB cap* (the box's own hard limit, 64 MiB measured): the Python sets `(cap, cap)`, `setrlimit` fails with `EPERM` and the run is `unverified:ffmpeg-failed`; the Rust sets the smaller of the two (`iris-os/src/linux/sys.rs` `limit_at_most`) and the remux succeeds with a whole film. The stricter bound (the smaller limit) stays; the answer differs in state and exit code, and only on a box whose hard limit is below the cap. Tested by `iris-proc/tests/limits.rs` `the_smaller_of_the_inherited_hard_limit_and_the_cap_is_what_the_child_gets`.
  - *A non-UTF-8 `IRIS_FFMPEG`, a symlink target of it or a PATH entry the search would choose:* the Python (`os.environ` with `surrogateescape`) runs it; the Rust refuses by name (`... is not valid UTF-8, so iris did not use it`), because every later stage carries a path as text and a guessed spelling must never be what runs. This is the third place P8-48 is stricter, beside D-20's two; it is the user's "refuse by name" ruling of 2026-12-12, and P8-48c names it among the non-UTF-8 inputs. Tested by `iris-media/tests/ffmpeg_detect.rs` `an_empty_override_is_unset_and_a_path_that_is_not_utf8_is_refused_by_name_never_read_as_unset` and `a_path_entry_that_is_not_utf8_is_refused_by_name_only_when_it_is_the_one_that_would_run`.
  - *The words of a browser failure in `doctor --media`:* `the browser could not be driven (BrowserError: browser closed the pipe)` is the Python's, class and message, for a pipe that closed, a binary that is gone and a call Chrome answered with an error (`doctor_media_native.rs` compares the two `error` strings, the note and the human lines). Three residuals: a CDP timeout carries the Python's words with this port's call id (`waiting for id=N`: each side counts the calls it made); a browser that could not be spawned carries the OS's words after `failed to start <exe>:`, not the Python's exception text; and a temporary directory that cannot be made is worded as `could not be driven (FileNotFoundError: ...)` where the Python lets the exception reach `media_report`'s catch-all (`FileNotFoundError: ...`, without that frame).
  - *A non-UTF-8 `TMPDIR`, `TEMP` or `TMP` under `doctor --media`:* refused by name since P8-48c stage 4 (D-21b), one line on stderr and exit 1: see `non-utf8-path-is-refused-by-name`.

- **non-utf8-argument-is-refused-by-name** (decision: D-21b, the owner 2026-12-12 by `AskUserQuestion`, P8-48c plan Q2; row P8-48c, stage 2; the state word `refused:argument-not-utf8` is an addition under C-13).
  - *The frozen Python:* the interpreter decodes `sys.argv` with `surrogateescape` (a byte 0xff is the lone surrogate U+DCFF), `cli.main(argv)` hands it to `build_parser().parse_args` and a clean parse goes on to the verb's own work with the bytes carried through. MEASURED 2026-12-13 against the frozen tree: `bin/iris profiles --repo $'\xff' --json` answers `unknown-repo` naming `\udcff`, `bin/iris shoot $'http://localhost:1/\xff' --json` carries the url `http://localhost:1/\udcff` through the preflight and the result (and an `--out` or flow path would name the file with those bytes), exit by the verb.
  - *The Rust:* an argument that is not UTF-8 is decoded as the Python decodes it (`os.fsdecode`, `iris_session::pyprint::fsdecode`) for what the Python ANSWERS without the bytes reaching a verb: a usage error and `-h`, exactly (`invalid choice: 'f\udcff'`, `unrecognized arguments: x\udcfe\udcff`), and an argument that gets past the parse into a verb's work is refused: `iris: refused:argument-not-utf8: argument N is not valid UTF-8, and iris reads its arguments as text` on stderr, stdout empty, exit 1, before the reaper, the registry, the profiles directory or a browser is touched (`route::decide_in`, `route::refuse_non_utf8`). The position is 1-based and names the first such argument; the bytes are never echoed. Carrying the bytes would mean changing every path and url of the front from text to bytes (D-21b rejected it); a file with a name that is not UTF-8 stops being nameable on the command line, as it already is for `iris_open`, the out-path door and a config location.
  - *The tests:* `iris/src/route.rs` `an_argument_that_is_not_utf8_and_reaches_a_verbs_work_is_refused_by_name_and_opens_nothing` (the answer, the position of the first of two, nothing reaped) and `an_argument_that_is_not_utf8_is_read_as_the_python_reads_it_and_a_usage_error_names_it_exactly`, and `iris/tests/front_binary.rs` `help_and_the_root_are_answered_by_the_shipped_binary_with_no_python_above_it` (the real binary: the usage errors, the refusal and no Python looked for). The usage-error half IS a case: `fr-surrogate-escape-verb`, `fr-surrogate-escape-bad-int` and `fr-surrogate-escape-unrecognized-argument` (owner P8-48c, tag `argv-text`) are recorded from the frozen Python and equal. The refusal half has no case, because the Python's answer is the verb's own and the Rust's is not, so no golden could be equal and none is recorded.

- **non-utf8-path-is-refused-by-name** (decision: D-21b, the owner 2026-12-12 by `AskUserQuestion`, P8-48c plan Q2; row P8-48c, stage 4; no new state word: each answer uses the state the verb already has for that step).
  - *The frozen Python:* it carries the bytes of a path through as surrogate escapes (`os.fsdecode`), so each of these runs to its normal answer. MEASURED 2026-12-13 against the frozen tree in a private root: `XDG_CONFIG_HOME` set to bytes that are not UTF-8 and `observe --repo nosuch --json` answers `unknown-repo` naming `nosuch`; an `IRIS_ARTIFACT_ROOT` of such bytes beside `cut take.mp4 ... --out o.mp4` goes on to judge the take (`refused:take`, the take could not be read); a working directory, a `TMPDIR`, `TEMP` or `TMP` of such bytes is used as the path it is.
  - *The Rust:* a name this build cannot read as text is refused, never guessed at, never handed to the Python, and never the empty string (which made the profiles directory `/profiles`). **A configuration location** (`XDG_CONFIG_HOME`, or `HOME` when it is unset) that is not UTF-8: `iris: no configuration location (NotUnicode("XDG_CONFIG_HOME"))` on stderr, stdout empty, exit 1, before the reaper, for the eleven verbs that read it (`prove`, `sweep`, `learn`, `record`, `baseline`, `observe`, `measure`, `look`, `session open`, `shoot` and `down REPO`: `route::config_guard`), the words `verify`, `profiles`, `sessions`, `serve` and `doctor` already gave; over MCP the same words as an `OSError` tool error (`route::without_config_location`). **A temporary directory** (`TMPDIR`, `TEMP` or `TMP`): `unverified:ffmpeg-failed`, `iris could not make a private directory to work in (the environment variable TMPDIR is not UTF-8, so no temporary directory was chosen)`, for `media remux` and for `cut --audio-normalize`, and for `doctor --media` one line on stderr (`iris: doctor --media: the environment variable TMPDIR is not UTF-8 ...`), exit 1, before anything is launched. **A working directory** that is not UTF-8, beside a relative path: `refused:input` for `media remux`, `refused:take` (or `refused:out` for the sidecar) for `cut`, each naming `a working directory that is not UTF-8`. **An artifact root or home the out-path door cannot name**, beside a relative output: `refused:out` with the door's own sentence (`IRIS_ARTIFACT_ROOT is set to bytes that are not UTF-8, so iris cannot say where its artifacts live (fix or unset it)`).
  - *The tests (no golden can hold these, because the Python's answer is the verb's own and the Rust's is not):* `iris/src/route.rs` `a_config_location_that_cannot_be_named_is_refused_by_name_for_every_guarded_verb_before_anything_is_reaped_or_opened`, `iris/tests/config_guard_door.rs` (the real binary for eleven verbs, and the MCP server for `iris_shoot` and `iris_open`), `iris/tests/media_native.rs` `an_environment_this_build_cannot_name_as_text_is_a_named_refusal_and_writes_nothing`, `iris/tests/cut_native.rs` `an_environment_this_build_cannot_name_as_text_is_a_named_refusal_in_the_cuts_shape`, `iris/tests/doctor_media_native.rs` `a_temporary_directory_that_is_not_utf8_is_refused_by_name_and_starts_nothing`, and the inventory rows of `iris/tests/no_python.rs`.

- **a-traceback-is-a-named-refusal** (decisions: D-4, and P8-48c plan stage 4: "where the Python ends in a traceback, answer a named refusal in the verb's own shape, exit 1"; row P8-48c, stage 4).
  - *The frozen Python:* three inputs end in an uncaught exception and a traceback on stderr (a golden cannot hold a traceback): `iris look --repo REPO` where REPO resolves and no `--route` is given (`cmd_look` calls `profiles.url_for(profile, None)`, `iris/profiles.py:1812`, which raises `AttributeError: 'NoneType' object has no attribute 'startswith'`; `look`'s `--route` defaults to `None`, where `observe`, `measure` and `baseline` default it to `/`); `iris learn URL --write` where `urlsplit(URL)` raises (`_learn_write_gate` -> `_learn_skeleton`, `iris/cli.py:4643`: `ValueError: Invalid IPv6 URL`, for `http://[::1`); and `iris learn URL` of the same url with a browser present (`preflight.check(args.url)`, `iris/preflight.py:22`, the same `ValueError`). Without a browser the Python answers `unverified: chrome-headless-shell not installed` BEFORE the preflight, and that answer IS a case (`st-p848c-odd-learn-url-urlsplit-raises-no-browser` and `-userinfo-bracket-no-browser`). **Over MCP only the first of the three has a face, and there the Python does not crash: it answers a TOOL ERROR.** `_call` lists `AttributeError` among the exceptions a tool is expected to raise (`iris/mcp_server.py`, `_call`), so `iris_look {"repo": "REPO"}` answers `isError: true` and the text `iris_look failed: AttributeError: 'NoneType' object has no attribute 'startswith'` (MEASURED 2026-12-13 against the frozen server, in a private root). `learn` has no MCP tool on either server (the frozen `mcp_server.py` never names it), so the two `learn` inputs have no MCP face.
  - *The Rust:* a named refusal in the verb's own shape, exit 1, stdout holding the JSON the verb prints: `look` says `unverified:no-target` (`--repo names a profile and no page of it: pass --route ROUTE (or --url URL) to say which page to look at`), and only for a repo that RESOLVES (an unknown one is `unknown-repo`, as in the Python); `learn --write --name N` says the gate's refusal naming the parse (`Invalid IPv6 URL`, `refused:profile-invalid`, the gate's own state), and `learn` of the url with a browser present says `unreachable` naming it (`nothing answered at http://[::1 (Invalid IPv6 URL)`, no browser started). `learn --write` with no `--name` is the `--write needs --name` refusal, which the Rust says where the Python's traceback came first (the order of two refusals of one run; both are non-passes). **Over MCP the same `look` input is a tool error too, never a normal result (review F1, P8-48c):** `iris_look` with a `repo` that resolves, no `route`, no `url` and no `session` answers `isError: true` and the text `iris_look failed: unverified:no-target: repo names a profile and no page of it: pass route (or url) to say which page to look at`. It differs from the Python's answer in the words after `iris_look failed: ` only (the Python's are its exception's type and message, `AttributeError: 'NoneType' ...`; the Rust's are the state and the true sentence, in the tool's own argument names), and a client that branches on `isError` takes the same branch on both. An unknown `repo` is a RESULT (`unknown-repo`) in both, as is a `repo` with a `route`.
  - *The tests:* the inventory rows `look --repo REPO with no route`, `learn http://[::1 --write --name` and `learn http://[::1 with a browser present` of `iris/tests/no_python.rs` (the real shipped binary, the Python never run, stamped `rust`). The MCP face: `over_mcp_a_look_of_a_repo_that_resolves_with_no_route_is_a_tool_error_and_never_a_result` (the shipped server, `isError`, the words, the unknown-repo and with-route controls, every stamp `rust`) and `learn_has_no_mcp_tool_on_either_server_so_its_traceback_has_no_mcp_face` (the frozen server names no `learn`, the Rust tool list has none, `iris_learn` is the same unknown-tool error), both in `iris/tests/no_python.rs`.

- **a-shipped-build-needs-no-install-tree** (decision: the owner 2026-12-14 and 2026-12-15, the cutover that retires the frozen Python tree; it replaces the P8-48c stage 4 entry `no-install-tree-is-a-named-refusal`, D-21b, whose refusals no longer exist; branch `cutover-assets`).
  - *The frozen Python:* run from a checkout it reads the flows, the planted pages, the graduation ledger and the vendored encoder beside itself: `iris record NAME` and a sign-in find `flows/NAME.json` after the configuration location's `flows/`, `iris checks` and a page-check `fail:` read `iris/planted/`, `iris graduation` reads `iris/graduation.json`, and `iris cut ... --gif` loads `iris/vendor/gifenc/gifenc.js` and re-hashes it.
  - *The Rust:* a SHIPPED build reads nothing from a checkout (`doctor::checkout()` is `None`, so a binary copied anywhere answers as the checkout's does). The planted pages and the ledger are compiled in (`iris-ritual/src/assets.rs`), the encoder and its manifest are compiled in and re-hashed against the literal pin before every `--gif` run (`iris-media/src/cut/vendor.rs`, `load_embedded`), and a flow is read from the configuration location's `flows/` only: iris ships no flow (2026-12-18, the owner's ruling that flows are runtime files; the built-in flows this entry once described are gone), so a name nowhere is the configuration path (`unreadable`, as before). `refused:screenplay` ("this iris found no checkout above itself") and `refused:vendor-mismatch` for want of an install tree no longer exist; `PathError::NoCheckout` is gone. The conformance build keeps the checkout door (`IRIS_FRONT_PYTHON`, `IRIS_PLANTED_DIR`, `IRIS_GRADUATION_LEDGER`, `IRIS_CHECKOUT`) so every case recorded against the Python's tree replays as before.
  - *The tests:* `iris-ritual/src/assets.rs` `tests`, `iris-media/tests/vendor_pin.rs` (the embedded encoder and a build whose bytes or manifest left the pin), the two bare-binary rows of `iris/tests/no_python.rs` and `iris/tests/front_binary.rs` `a_release_build_ignores_the_python_override_variable` (the release build reads no tree: an override tree holding a tampered encoder changes nothing, the conformance build refuses it).

- **doctor-flows-keys-in-a-shipped-build** (decision: the owner, 2026-12-18, iris ships no flow; it replaces the 2026-12-15 entry that named the built-in flows).
  - *The frozen Python:* `doctor` reports `flows_fallback_dir` (the checkout's `flows/`), `flows_in_checkout` (the recordings in it that git does not track) and `flows_in_checkout_note`.
  - *The Rust:* with a checkout (a conformance build that finds one) the three keys are the Python's. A shipped build has none and ships no flow, so `flows_fallback_dir` is `null`, `flows_in_checkout` is `0`, and `flows_in_checkout_note` says `this iris reads no checkout and ships no flows of its own; every flow is read from flows_dir`. The key set and order are the Python's. The 39 `doctor` goldens were re-recorded from the Rust front (their `reviewed_by` says so), so both keys are Exact and no normaliser touches them.
  - *The test:* `iris/tests/doctor_native.rs` and `conformance/tests/test_cutover.py` `TestTheDoctorFlowsKeysAreExact`.

- **graduation-record-needs-a-named-ledger** (decision: the owner 2026-12-15, "repo file, embedded at build"; branch `cutover-assets`). ONE entry for the refusal, the flag, its usage text and the provenance of a row.
  - *The frozen Python:* `python3 -m iris.graduation record` runs the proof and appends the row to `iris/graduation.json` in its own checkout (`LEDGER_PATH`); it has no ledger flag, and its usage text has none. The row's `iris` field is `<version>+<short sha>[-dirty]` read from `git` in that checkout, which is also the code that ran.
  - *The Rust:* a release carries the ledger inside itself, read only, so `iris graduation record` WITHOUT `--dry-run` and without `--ledger PATH` is `refused:` (exit 1, before any browser runs) with a message that says to pass `--ledger PATH` (in a checkout: `iris/graduation.json`, reviewed in a PR; the next build embeds the result). `--ledger PATH` exists only in the Rust: it names the file `load`, the validation and `append` work on, and the repo it sits in is the root its `fixture:` pages are judged against; every other check of the Python's `record` still runs (a page already recorded by id or by content, a planted fixture, the browser proof, the derived row, the order of rows). `--dry-run` is as in the Python. The Rust usage text is the Python's with exactly two Rust-only pieces, ` [--ledger PATH]` and one sentence about it. The row's `iris` field names the BUILD that ran the proof: `<version>+<IRIS_BUILD_ID>` when the builder set that variable for `cargo build`, else `<version>+unknown-build`; it never reads the ledger's checkout, which with `--ledger` may not be the code that ran. A conformance build with `IRIS_GRADUATION_LEDGER` set still appends there without `--ledger`, as the harness's pair tests need.
  - *The tests:* `iris-ritual/src/assets.rs` `tests` (`record_with_no_ledger_named_is_refused_before_any_run_and_says_to_pass_one`, `record_with_a_named_ledger_runs_the_proof_and_appends_there_and_only_there`, `a_named_ledger_still_refuses_a_planted_page_and_a_row_that_is_not_the_runs`, `a_row_names_the_build_that_ran_the_proof_never_the_git_state_of_the_ledgers_checkout`), `iris-ritual/tests/checks_contract.rs` `the_constants_and_the_grandfather_list_are_the_pythons` (the usage text, with the two Rust-only pieces named and each required exactly once), and `iris/tests/side_pair.rs` (the Rust and the Python read each other's rows through the conformance build's ledger variable).

- **cut-audio-resync-is-gated-and-reports-an-upper-bound** (decisions: D-12, D-12a and D-12b, the owner 2026-12-11 by `AskUserQuestion`, P8-47 plan Q1 and Q2; row P8-47). ONE entry for all three parts of the ruling; the two comparator entries below (`one-of-cut-ramp-audio-note`, `range-cut-ramp-resync-error`) are the only places a result key shows it.
  - *The frozen Python:* `cut._RUN_JS` (`iris/cut.py:3728-3797`) moves the supplied audio after a speed ramp from the MEANS of the frames' timing (`lagFromWindow`, `rzApply`) with no check that those frames held still, and reports `ramp_resync_error_s` (`:5466-5469`) as the larger of the window's jitter and the residual measured after the move, against a lag target whose own spread it never read. Under CPU starvation the audio sat 94 to 227 ms out of step (D-12; measured again here at 0.5 to 1.2 s moved) while the field read 0.0275 s or less.
  - *The Rust:* a cut that supplies audio runs `cut/RUN_JS.d12.js` (D-12a, the one asset that is not a literal of the Python, exempt from C-12 by name; its diff from `_RUN_JS` is `lagFromWindow`, `rzOpen`, `rzApply`, `rzFrame` and `rzClose` and the row `rzOpen` writes; the last two by the owner's widening of 2026-12-12 after review round 1). (1) The audio is moved only when the frames after the ramp and the frames the lag target was read from each spread no wider than 25 ms (frame timing and the audio clock read against the wall) and the lag the target says agrees with the delay the source was started with to within 25 ms; otherwise the row is `applied: false` with its reason in the existing `why` and the audio stays where it restarted. The SECOND move (made when the held second sat more than 8 ms from the line) is gated the same way on that held second's frames and audio clock; where it did not hold steady the second move is not made, the first stands (`applied: true`, because the audio WAS moved) and `why` says so (a non-null `why` on an applied row: the key and its type, a string or null, are the frozen row's, so C-13 holds). (2) `ramp_resync_error_s` is an UPPER BOUND (D-12b): the worst applied row's sum of every term it has: the held residual (the frozen figure), the spread of the window its target came from, the spread of the audio clock in the window the move was read from, the largest distance the audio clock sat from that reading over the held second after the last move (its slip), and the two spreads a second move was gated on (made, or declined for an unsteady second); the held residual is the largest of the window's jitter, the held second's mean error and the WORST single frame of that second (a mean of 6.7 ms hid four frames 50 ms late: review P8-47 round 2). `null` when none applied or when an applied row lacks any of them (its target was the calibrated delay, whose spread is not measured; the film ended before one held frame was read). The page's row carries the extra figures (`audio_spread_s`, `audio_slip_s`, `held_worst_s`, `gate_frames_spread_s`, `gate_audio_spread_s`) and the host reads them and does not write them: the sidecar's row has its twelve frozen keys. (3) `muted_over_ramps_note` is reworded to say so. No key is added (C-13), and a cut with no ramp, or with no audio, differs from the Python in nothing.
  - *The tests:* `iris/tests/cut_audio_ramp_real.rs` (one test since 2026-12-17, which records one take and cuts it three times, each cut with the assertions its own test had; a real browser, ffmpeg a test-only decoder: on a quiet box both ramps are applied and the shift of the audio against the picture, measured from tone onsets in the decoded film, is within the reported error; beside 16 busy processes started inside the test each ramp is within the reported error or `applied: false` with a reason; with the 16 processes started about 1.5 s after the FIRST ramp ends (read live from the cut's own progress lines, so the load arrives in the second the pass holds the audio after its first move) each ramp is within the reported error, or the error is null, or the ramp is not applied with a reason; a sidecar that reports less than the measured shift is refused), `iris-media/tests/cut_d12_scope.rs` and `tests/test_js_assets.py` `TestTheOneRustOnlyAsset` (the diff scope, which is exactly the five functions, the manifest pin and the decision named on the entry), and the unit tests of `iris-media/src/cut/audio.rs` (the bound, the gates' reasons, `push_audio`'s every branch). The thresholds are measured, in `docs/gotchas/recorder-film.md` (D-12).

- **motion-leaves-no-frame-in-the-event-buffer** (decision: D-12's precedent, an intended difference found by the flaky-tail work of 2026-11-14, and C-35; row P8-31).
  - *The frozen Python:* `motion._film` keeps frames out of the shared event buffer only inside its own `pump` (`buffer=lambda m: m.get("method") != "Page.screencastFrame"`). A frame chrome had already sent is read by the `call("Page.stopScreencast")` that follows, which has no such filter, and is buffered: 0 trailed on a prompt stop, exactly 3 (chrome's unacked window) on a stop sent 50 ms late. The buffer is the one the console and network arms read, capped at 4000 events.
  - *The Rust:* a `Page.screencastFrame` is never pushed into the evidence buffer (`iris-cdp::actor`), on any path: during the capture, at the stop and after it. The capture owns the frames it keeps (`iris-cdp::screencast`, bounded by the caller's own count and byte budget) and nothing else holds one.
  - *The test:* `iris-ritual/tests/film_real.rs` `no_frame_is_left_in_the_shared_event_buffer_when_a_capture_stops` (a real browser: frames received, `evidence()` holds none, after a 500 ms wait for chrome's trailing ones).

Nothing in a result differs, so every case of the row compares exactly; the difference is held by the test alone.

- **mcp-calls-run-in-parallel-and-ping-is-answered** (decision: C-20, the serial Python server; row P8-40).
  - *The frozen Python:* `mcp_server._serve_fd` answers one queued line at a time in one thread. A `ping` (and a call on ANOTHER session) sent while a call runs is answered after it: the recorded `st-mcp-ping-while-another-session-runs-a-long-call` ping waited 1.519 s behind a 1.5 s `iris_pause`.
  - *The Rust:* a ping is answered by the reader thread at once, calls on different sessions run in parallel, calls on one session run one at a time in arrival order (`iris-mcp::gate`). Every ANSWER is the same; only when it arrives differs, and the harness reads answers by id, so the one field that carries it is the ping's `elapsed_s`, covered by the existing entry `mcp-ping-wait` (the case declares a range of 0 to 30 s, a bound that holds for both).
  - *The tests:* `rust/crates/iris/tests/mcp_seams.rs` `a_ping_is_answered_inside_100_ms_while_another_session_runs_a_long_call` (the real server, a real browser: five pings under 100 ms, a call on the second session answered before the 4 s pause on the first ends) and `iris-mcp/tests/server.rs` `a_ping_answers_inside_100_ms_while_another_session_runs_a_long_call` (a fake backend).
- **mcp-cancel-of-a-running-call** (decision: C-20, the serial Python server; row P8-40).
  - *The frozen Python:* a `notifications/cancelled` whose target is still QUEUED removes it unanswered, one whose target is running or finished is ignored, "because a single thread cannot interrupt a call" (`_serve_fd`): the running call is answered at its own end and the next call waits for it.
  - *The Rust:* a cancel of a RUNNING call collapses its deadline (`iris_cdp::cancel`), the call returns, no answer is written for it (the MCP rule: the receiver SHOULD NOT answer a cancelled request) and its session is usable at once. A cancel of a QUEUED call is the Python's: dropped unanswered.
  - *Why no case holds the running form:* the Python answers the cancelled call, so its recording holds a row the Rust never writes, and the comparator has no rule that lets a whole row be absent. The queued form is a case (`st-mcp-cancel-of-a-queued-call-leaves-the-session-usable`, equal); the running form is held by the tests.
  - *The tests:* `mcp_seams.rs` `a_cancelled_running_call_returns_and_its_session_is_still_usable` (a 60 s pause cancelled after 0.4 s, the next call on the session answered inside 10 s and a real read of the page, the cancelled one never answered) and `iris-mcp/tests/server.rs` `a_cancelled_call_returns_unanswered_and_its_session_is_still_usable`.

- **remote-host-and-help-wording** (decision: wording; no state word, verdict, exit code or key differs).
  - *The frozen Python:* the sandbox refusals (`refused:sandbox`), three help texts (`session open`, `shoot`, `verify`) and the `--offtree` example are worded differently.
  - *The Rust:* the refusals say "remote host"; the help text is the wording the parser contract and the parser corpus now hold.
  - *Why it is listed here:* the difference is in prose a result does carry, so the goldens of the cases that print it are Records of the Rust front (read by hand), not parity, and no comparator entry widens anything.
  - *The tests:* the goldens of `st-c32-shoot-dev-host-*`, `st-sur-look-session-beside-the-dev-host` and `fr-help-*`, and `iris-ritual/src/sandbox.rs`'s refusal tests.

```json allowed-differences
{
  "format": 1,
  "entries": [
    {
      "id": "json-formatting",
      "kind": "rule",
      "rule": "parsed-json",
      "fields": ["stdout"],
      "decision": "D-4",
      "row": "P8-07",
      "reason": "JSON byte formatting (key order, float repr, ASCII escaping) may differ; parsed JSON must be equal."
    },
    {
      "id": "bound-ids",
      "kind": "rule",
      "rule": "bind",
      "fields": ["**.session", "**.pid", "**.holder", "**.port", "**.artifact_dir", "**.state_file", "**.dir"],
      "decision": "D-4",
      "row": "P8-07",
      "reason": "Bound, then exact: the first value seen binds and must recur identically (R6 section 3)."
    },
    {
      "id": "range-timings",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.duration_s", "**.age", "**.expires_in", "**.deadline", "**.stable_for", "**.watched",
                 "**.achieved_fps", "**.fps", "**.frames", "**.png_bytes"],
      "decision": "D-4",
      "row": "P8-07",
      "reason": "Range: the case declares the documented cap or floor, never one recording (R6 section 4)."
    },
    {
      "id": "range-run-clock",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.waited", "**.waited_s", "**.opened_at", "**.elapsed", "**.recorded_at"],
      "decision": "D-4",
      "row": "P8-09",
      "reason": "D-4 puts timings in the range class (a floor or cap the case declares). `waited` (seconds an act waited for its target, 0.00 to 0.02 between two runs of one case), `opened_at` (the epoch second a session opened) and `elapsed` (seconds a batch took) are readings of the run's own clock, as `age` and `deadline` are; no new class, two more names in an existing one."
    },
    {
      "id": "range-dialog-clock",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.dialogs[*].at"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The epoch second at which a JavaScript dialog opened, kept in an act or a one-shot's `dialogs` rows (1794790585.295 and 1794790586.694 on two runs of one case): a reading of the run's own clock, as `opened_at` is. A floor the case declares; the dialog's `type` and `message` beside it stay exact."
    },
    {
      "id": "range-flow-step-clock",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.steps[*].at", "**.skipped[*].at"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The epoch second at which a step was taken, kept in each step of a saved flow FILE (1794792542.667 and 1794792545.822 on two runs of one case): a reading of the run's own clock, as `recorded_at` beside it is. A floor the case declares; the step's `kind`, `verb`, `locator` and `value` stay exact."
    },
    {
      "id": "range-settle-looks",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.settle.looks"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The number of screenshots the settle watch of a per-call viewport took (9 and 8, 8 and 10, 11 and 12 on two runs of one case): `emulation.settle_at_size` keeps looking until VIEWPORT_MIN_LOOKS (8) agree across the window, with a random gap of 0 to 150 ms between looks, so the count is this run's. A floor of that constant and a cap the case declares; `changes`, `window`, `budget` and `settled` beside it stay exact."
    },
    {
      "id": "range-hold-measures",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.detail.repeats", "**.detail.held_for"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "How many repeats a held key sent (`detail.repeats`: 5 and 6 of a 0.9 s hold on two runs) and how long the hold lasted when a dialog cut it short (`detail.held_for`): readings of the run clock against the documented REPEAT_DELAY (0.5 s) and REPEAT_PERIOD (1/30 s). A floor of 0 and a cap the case declares (at most (hold - delay) / period + 1); `hold`, `released`, `stuck_key` and `stuck_button` beside them stay exact."
    },
    {
      "id": "range-glide-clock",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.glide_seconds"],
      "decision": "D-4",
      "row": "P8-44",
      "reason": "The seconds a humanised act's hand actually took (`glide_seconds`): MEASURED by the act against the run's own clock, never the plan. A floor of 0 and a cap the case declares (the glide's own bound is three seconds); a first act of a session has no origin and reads null, which a range never covers, so a case ranges only the messages that carry a number. `humanize`, `glide_adjusted` and `state` beside it stay exact."
    },
    {
      "id": "range-take-timeline-clock",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.timeline.steps[*].t_acted", "**.timeline.steps[*].t_action", "**.timeline.steps[*].target.t", "**.timeline.steps[*].regions[*].t", "**.timeline.steps[*].still.t", "**.timeline.chapters[*].t", "**.timeline.marks[*].t_installed", "**.timeline.marks[*].t_stamped", "**.timeline.marks[*].t_last_absent", "**.timeline.marks[*].t_first_visible", "**.timeline.marks[*].t_watched_until", "**.timeline.marks[*].track.samples[*][0]", "**.timeline.clock.span_check.container_s", "**.timeline.clock.span_check.diff_s", "**.timeline.cursor.clicks[*].t", "**.timeline.cursor.clicks[*].window[*]", "**.timeline.cursor.samples[*][0]"],
      "decision": "D-4",
      "row": "P8-44",
      "reason": "The clock readings a RECORDED take (`iris record` with a film) prints in its timeline and container, each this run's: the instants a step acted and its pointer moved (`timeline.steps[*].t_acted`, `t_action`, `target.t`), the instant a `rect_of` region was read (`timeline.steps[*].regions[*].t`, P8-45: the stamp the compositor banked when the read began, the same class as `target.t`; the region's name, source, moment, rect, reason, zoom_crop and match count stay Exact), the instant a `still` was taken (`timeline.steps[*].still.t`, P8-45: the stamp the compositor banked at the capture, the same class as `target.t`) and a chapter's film time (`timeline.chapters[*].t`, P8-45: the step's own start stamp, the same class as `steps[*].start`; its `n`, `id` and `label` stay Exact); the picture's own path, size, scale, dpr, bytes and sha256 stay Exact), the film instants of a `mark` row (`timeline.marks[*].t_installed`, `t_stamped`, `t_last_absent`, `t_first_visible`, `t_watched_until`, and the time of each sample of its track, `track.samples[*][0]`, P8-45: each is the page's own `performance.now()` mapped onto the film's clock, or the stamp the compositor banked, the same class as `target.t`; a mark's name, source, `seen`, `visible_at_install`, `checks`, `matches`, rects, reason, the rest of a track's sample, `raw_count`, `capped`, `viewport_css`, `frame` and `dpr` stay Exact), the cursor's click time and the window about a click (`timeline.cursor.clicks[*].t` and `window`) and the TIME of each cursor sample (`timeline.cursor.samples[*][0]`; a sample row is `[t, x, y]`, and its x and y are positions of a seeded pointer, not a clock, so they stay Exact), the container's own seconds beside the recorder's (`clock.span_check.container_s`) and the signed difference of the two (`diff_s`: 0.011, -0.012 and 0.017 measured for one film). A floor and a cap the case declares from the take's own bound (`recorder.TAKE_CEILING_SECONDS`, 840 s): a reading that moves with the box and the length of a sign-in, which a case of a take with a camera cannot pin. `span_check.ok`, the step ledger, the verdict and every other field stay Exact, and so does a field that is merely named `t` or `window` anywhere else: the entry names each path in full (P8-44 review F3)."
    },
    {
      "id": "range-take-timeline-chars",
      "kind": "rule",
      "rule": "range",
      "fields": ["messages[*].payload.timeline.chars"],
      "decision": "D-4",
      "row": "P8-44",
      "reason": "The size, in characters, of the full timeline an `iris_record` answer replaces with a summary once it is past the 12000-character budget (`digest.carry_timeline`, `timeline.chars`): `json.dumps` of a timeline that holds this run's clock readings, so the count moves with their digits. A floor (the budget: it was cut because it is over it) and a cap the case declares. `truncated`, `steps`, `version`, `in_sidecar` and every other field of the answer stay Exact."
    },
    {
      "id": "range-cut-measures",
      "kind": "rule",
      "rule": "range",
      "fields": [
        "files.sidecar.json.browser.pid",
        "files.sidecar.json.dropped_source_fraction",
        "files.sidecar.json.dropped_source_frames",
        "files.sidecar.json.hide.drawn_frames",
        "files.sidecar.json.hide.skipped_removed_frames",
        "files.sidecar.json.output.bytes",
        "files.sidecar.json.output.seconds",
        "files.sidecar.json.output_clock.max_drift_s",
        "files.sidecar.json.output_clock.seconds_measured",
        "files.sidecar.json.output_clock.spans[*].drift_s",
        "files.sidecar.json.output_clock.spans[*].first_drawn_t",
        "files.sidecar.json.output_clock.spans[*].out_t0",
        "files.sidecar.json.output_clock.spans[*].out_t1",
        "files.sidecar.json.output_clock.spans[*].segments[*].clamped_s",
        "files.sidecar.json.output_clock.spans[*].segments[*].drift_s",
        "files.sidecar.json.output_clock.spans[*].segments[*].first_drawn_t",
        "files.sidecar.json.output_clock.spans[*].segments[*].out_t0",
        "files.sidecar.json.output_clock.spans[*].segments[*].out_t1",
        "files.sidecar.json.output_fps",
        "files.sidecar.json.output_frames",
        "files.sidecar.json.presented_source_frames",
        "files.sidecar.json.ramp.frames.presented_in_ramps",
        "files.sidecar.json.ramps[*].out_t0",
        "files.sidecar.json.ramps[*].out_t1",
        "files.sidecar.json.ramps[*].presented_frames",
        "files.sidecar.json.timing.wall_seconds",
        "files.sidecar.json.written_at_unix",
        "stdout.bytes",
        "stdout.dropped_source_frames",
        "stdout.output_fps",
        "stdout.output_frames",
        "stdout.wall_seconds"
      ],
      "decision": "D-4",
      "row": "P8-47",
      "reason": "D-4 puts durations, counts and byte sizes of Chrome's own output in the range class. `iris cut` plays the take once at 1x through a real-time MediaRecorder and writes what that pass measured. Each field below MOVED between three recordings of the same case on the frozen Python (the six cases of `conformance/tools/st32_p847_cut.py`, recorded three times each on 2026-12-11; the ramp case eight times): the output's frame count, rate, length and bytes (`output_frames` 54 to 102, `output_fps` 17.7 to 28.9, `output.seconds` 2.29 to 3.53, `output.bytes`, `output_clock.seconds_measured`), the source frames the `<video>` presented and drew and the loss that follows (`presented_source_frames`, `hide.drawn_frames`, `dropped_source_frames` 3 to 38, `dropped_source_fraction`), the wall time of the pass (`timing.wall_seconds`, `wall_seconds`), where on the OUTPUT's clock each kept span and speed segment began (`output_clock.spans[*].out_t0`, `out_t1`, `first_drawn_t` 0.059 to 0.146, `drift_s` -0.079 to 0.011, the same under `segments[*]` with `clamped_s`, `output_clock.max_drift_s`, `ramps[*].out_t0`, `out_t1`), the frames a ramped stretch presented (`ramps[*].presented_frames`, `ramp.frames.presented_in_ramps`), the sidecar's own write time (`written_at_unix`) and the browser's pid (`browser.pid`), because Chrome decides when it paints and the recorder when it cuts a frame. A case declares a floor and a cap from a documented bound, never one recording: at most about `cut.CAPTURE_FPS` (30) frames a second of film, a pass no longer than its own limit (twice the film plus 60 s), a span no later than the output's own length, a pid below the kernel's `pid_max`. `hide.skipped_removed_frames` (1 and 2 on two runs of the trim-idle case) is in the list as a count of the pass's own pacing. Fields that did NOT move on any recording stay Exact: `hide.seeks`, `ramp.rate_changes`, `source_frames`, `take_fps`, `output_size`, `removed`, `kept`, `source_decoded`, `hide.source_frames_in_kept`, every `out_t0_planned`, `ramps[*].source_frames`, the take's own hash and sizes and every sentence. The digests (`output.sha256`, `stdout.sha256`) are the existing `any-film-hash` rule, the version is the existing `iris-version` rule and the decoded frame count of the film (`files.film.frames`) is the existing `range-timings` rule."
    },
    {
      "id": "range-cut-gif-measures",
      "kind": "rule",
      "rule": "range",
      "fields": [
        "files.sidecar.json.cut_output_fps",
        "files.sidecar.json.cut_output_frames",
        "files.sidecar.json.derived_from.cut.bytes",
        "files.sidecar.json.gif.browser.pid",
        "files.sidecar.json.gif.bytes",
        "files.sidecar.json.gif.draw_ms_per_frame",
        "files.sidecar.json.gif.encode_ms_per_frame",
        "files.sidecar.json.gif.palette_colours[1]",
        "files.sidecar.json.gif.wall_seconds",
        "files.sidecar.json.gif_options.film_seconds",
        "files.sidecar.json.intermediate_cut.bytes",
        "files.sidecar.json.intermediate_cut.seconds",
        "stdout.cut_output_fps",
        "stdout.cut_output_frames",
        "stdout.gif.wall_seconds"
      ],
      "decision": "D-4",
      "row": "P8-47",
      "reason": "D-4 puts durations, counts and byte sizes of Chrome's own output in the range class. `iris cut --gif` makes the cut's film with a real-time MediaRecorder (the same pass every cut runs, `range-cut-measures`), hands it to a second blackholed browser and writes what THAT pass measured. Each field below MOVED between recordings of the same case on the frozen Python (`st-cli-cut-ok-gif` of `conformance/tools/st33_p847_cut_gif.py`, recorded nine times on 2026-12-11): the intermediate film's frame rate, frame count, bytes and length as the GIF stage reads them back (`cut_output_fps` 19.6 to 29.3, `cut_output_frames` 69 to 103, `intermediate_cut.bytes` and `derived_from.cut.bytes` 59976 to 82990, `intermediate_cut.seconds` 3.50 to 3.53), the length the GIF's frames were sampled over (`gif_options.film_seconds` 3.504 to 3.530, the longer of the film's sample sum and its container length), the GIF's bytes (`gif.bytes`, 8381 to 10308), the wall time of the GIF pass (`gif.wall_seconds`, 1.22 to 1.43 s), the page's own draw and encode times (`gif.draw_ms_per_frame` 8.9 to 9.6, `gif.encode_ms_per_frame` 1.3 to 1.9), the largest palette a frame needed (`gif.palette_colours[1]`, 32 to 35; `palette_colours[0]`, the smallest, was 1 on all nine and stays Exact) and the pid of the GIF pass's browser. A case declares a floor and a cap from a documented bound, never one recording: at most about `cut.CAPTURE_FPS` (30) frames a second of film, a GIF no bigger than `cut.MAX_OUTPUT_BYTES`, a palette of at most `cut.GIF_COLOURS` (256) colours, a pass no longer than its own limit (`cut.GIF_TIMEOUT_BASE_S` plus 0.75 s a frame at `cut.GIF_FRAMES_MAX` frames) and a page's per-frame time no longer than that, a pid below the kernel's `pid_max`. Fields that did NOT move on any of nine recordings stay Exact: the GIF's frame count (17), width, height, delay, effective rate and format, every `gif_options.*` but `film_seconds`, `gif.palette_colours[0]`, `gif.seek_stalls`, the whole `gif.network` block (`requests_seen`, `local_requests`, `left_the_page`, `events_dropped`, `rule_in_argv`, `resolver_args`), `gif.browser.exe_verified` and `reaped`, `gif_encoder` (the pin as it was re-hashed now), `limits` and every sentence. The digests are the existing `any-film-hash` rule, and `intermediate_cut.fps` and `.frames` are the existing `range-timings` rule."
    },
    {
      "id": "any-cut-gif-source-hash",
      "kind": "rule",
      "rule": "any-string",
      "fields": [
        "stdout.gif.cut_sha256"
      ],
      "decision": "D-4",
      "row": "P8-47",
      "reason": "The SHA-256 of the intermediate film a `--gif` cut handed to its GIF pass, as the answer prints it (`gif.cut_sha256`): Chrome's bytes of a real-time recording, which differ between two runs of one take, the same class as `any-film-hash` (`**.sha256`, which does not match a key spelled `cut_sha256`). The field must still be a non-empty string; the encoder's own hash (`gif.encoder_sha256`) is the pin and stays Exact."
    },
    {
      "id": "one-of-cut-gif-film-seconds-source",
      "kind": "rule",
      "rule": "one-of",
      "values": [
        "movie",
        "samples"
      ],
      "fields": [
        "files.sidecar.json.gif_options.film_seconds_source"
      ],
      "cases": [
        "st-cli-cut-ok-gif"
      ],
      "decision": "D-4",
      "row": "P8-47",
      "reason": "`gif_options.film_seconds_source` says which of the intermediate film's two lengths the GIF's frames were sampled over: `movie` (the container's own length) or `samples` (the sum of its sample durations), whichever is the longer, `samples` on a tie (`cut.gif_film_seconds`). Which one wins is a fact about the film Chrome's real-time recorder made in THIS run: 13 of 40 recordings of `st-cli-cut-ok-gif` on the frozen Python read `samples` (every one of them a run in which the `<video>` presented 102 to 105 of the take's 105 frames, so the sample sum caught up with the container's length) and 27 read `movie`, with the GIF's own frame count 17 on all 40 and `gif_options.film_seconds` (the longer of the two, a range) inside 3.48 to 3.55 either way. It is a two-word status and not a number, so it cannot be a range, and `any-string` would let a typo through; the owner ruled on 2026-12-11 for the strict `one-of`: on both answers the field must be exactly the string `movie` or exactly the string `samples`, type-exact, so a typo, an empty string, a third word, a number, a bool, `null` or a missing key reads DIFFERENT. D-4's class is a measurement that follows the box's timing, and this is one; the Rust shows the same split. The entry is scoped to this one case and this one leaf (D-17a's mechanism): every other `cut` field stays Exact, and the case's other `gif_options` keys, their order and the film's length stay compared. The two words the code can say are held by `rust/crates/iris-media/src/cut/args.rs` (`gif_film_seconds`) and its differential."
    },
    {
      "id": "range-cut-audio-measures",
      "kind": "rule",
      "rule": "range",
      "fields": [
        "files.sidecar.json.audio.calibration.events[*].audio_s",
        "files.sidecar.json.audio.calibration.events[*].lead_s",
        "files.sidecar.json.audio.decoded.peak_rss_mib",
        "files.sidecar.json.audio.ramp_resyncs[*].correction_s",
        "files.sidecar.json.audio.ramp_resyncs[*].frames",
        "files.sidecar.json.audio.ramp_resyncs[*].held_error_s",
        "files.sidecar.json.audio.ramp_resyncs[*].held_frames",
        "files.sidecar.json.audio.ramp_resyncs[*].take_s",
        "files.sidecar.json.audio.ramp_resyncs[*].target_lag_s",
        "files.sidecar.json.audio.ramp_resyncs[*].window_jitter_s",
        "files.sidecar.json.audio.starts[*].take_s",
        "files.sidecar.json.audio.track_seconds",
        "files.sidecar.json.container.tracks[*].duration_s",
        "files.sidecar.json.container.tracks[*].first_decode_s",
        "files.sidecar.json.container.tracks[*].samples",
        "files.sidecar.json.container.video.duration_s",
        "files.sidecar.json.container.video.first_decode_s",
        "files.sidecar.json.container.video.samples"
      ],
      "decision": "D-4",
      "row": "P8-47",
      "reason": "D-4 puts durations, counts and byte sizes of Chrome's own output in the range class. `iris cut --audio` hands the caller's file to Chrome (a decode in the scratch page, a calibration probe, a `MediaStreamAudioDestinationNode` track the recorder muxes beside the canvas) and writes what the container says about it. Each field below MOVED between four recordings of each case on the frozen Python (`conformance/tools/st34_p847_cut_audio.py`, `audio-plain` over the 3.5 s take and `audio-ramp` over the 13.4 s ramp take, recorded four times each on 2026-12-11): the browser tree's peak resident memory while the audio decoded (`audio.decoded.peak_rss_mib` 552 to 575 MiB), the audio track's length and sample count and the video track's own (`audio.track_seconds` 3.42 to 3.46 and 11.71 to 11.78, `container.tracks[*].duration_s` and `.samples`, `container.video.*`), and across a ramp each re-alignment's measured frames, held frames, correction, target lag, window jitter and held error (`audio.ramp_resyncs[*].frames` 21 to 24, `held_frames` 27 to 30, `correction_s` 0.020 to 0.078, `target_lag_s` 0.080 to 0.142, `window_jitter_s` 0.015 to 0.020, `held_error_s` -0.0003 to 0.0033), and where in the take the audio restarted after the ramp (`audio.starts[*].take_s`, 7.508 to 7.542 on six ramp recordings). A case declares a floor and a cap from a documented bound, never one recording: a track no longer than twice the film, a frame count at most about `cut.CAPTURE_FPS` (30) a second of film, a re-alignment's lag and residual inside half a second, a peak under 4 GiB. Fields that did NOT move on any recording stay Exact, and are NOT in this entry's field list (review P8-47 round 1: the first list ranged the applied delay, the measured delay and three more of them, and a replay that printed `measured_offset_s: 0.25` would have read equal): the delay the cut applied and measured (`audio.applied_offset_s`, `measured_offset_s`, stdout's too, `source`, `calibration.*` but the declared event times; 0.0735 s, `calibrated`, on every recording, and 0.88 s for the probe's `calibration.decoded_seconds`), what the plan and the decoded length alone give (`audio.audible_seconds`, `audible_until_output_s`, `silence_after_s`: 3.5, 3.5 and 0.0 on every recording of `audio-plain`, 9.458, 10.945 and 1.0 of `audio-ramp`; three fresh frozen-Python recordings of each case on 2026-12-12), the input's own facts, what Chrome decoded (`decoded.duration_s`, `sample_rate`, `channels`), `audio.passes` and `target` of a re-alignment, the ramp's muted spans, the container's track count, kinds, sample entries and timescales, and every sentence but the one D-12 reworded. The output's hash is the existing `any-film-hash` rule."
    },
    {
      "id": "one-of-cut-ramp-audio-note",
      "kind": "rule",
      "rule": "one-of",
      "fields": [
        "files.sidecar.json.audio.muted_over_ramps_note"
      ],
      "values": [
        "the supplied audio is MUTED across every ramp, not sped up: playing it at the ramp's rate would shift its pitch (a voice at 2x is a different voice), so it is stopped where a ramp begins and restarted at the take time of the first frame after it, then re-aligned about 1.4 s later (and once more if the picture's pacing stepped again) to where the frames settled (setting the rate re-bases the video's clock, and the first frame after it is not a fair reference: measured, the audio otherwise sounded 17 to 48 ms early against the picture, mean 32 ms, for the rest of the cut; for the first 1.4 s after a ramp it still does). `ramp_resyncs` lists each re-alignment with the correction it made and what the pass measured afterwards, `ramp_resync_error_s` is the worst of those residuals (the display's own frame-to-frame jitter, which an audio start cannot follow) and null when none was measured. What is heard is the stretches at the take's own speed",
        "the supplied audio is MUTED across every ramp, not sped up: playing it at the ramp's rate would shift its pitch (a voice at 2x is a different voice), so it is stopped where a ramp begins and restarted at the take time of the first frame after it, then re-aligned about 1.4 s later (and once more if the picture's pacing stepped again) to where the frames settled (setting the rate re-bases the video's clock, and the first frame after it is not a fair reference: measured, the audio otherwise sounded 17 to 48 ms early against the picture, mean 32 ms, for the rest of the cut; for the first 1.4 s after a ramp it still does). `ramp_resyncs` lists each re-alignment with the correction it made and what the pass measured afterwards. A re-alignment is made only when the frames it is read from held steady: where the frames after the ramp, or the frames before it that the lag target was read from, spread wider than 25 ms (their timing, or the audio clock read against the wall at each), or the lag measured before the ramp is more than 25 ms from the delay the audio was started with, the audio is left where it restarted (`applied` is false and `why` says which reading). The second move is gated the same way on the second the pass read after the first: where those frames, or the audio clock read against the wall at each, spread wider than 25 ms it is not made, the first stands (`applied` stays true) and `why` says so. `ramp_resync_error_s` is an UPPER BOUND on how far the audio sits from the place it was aligned to, as read over the second after its last move: for the worst applied re-alignment, the largest of its window's jitter, the mean error the pass measured afterwards and the worst single frame of that second (its distance from the place the audio was moved to), PLUS the spread of the pre-ramp frames its lag target was read from, PLUS the spread of the audio clock against the wall in the window it was read from, PLUS the largest distance the audio clock sat from that reading over the second after the move (the audio clock slipping against the wall), and, where a second move was made or was declined for an unsteady second, PLUS the two spreads it was gated on. It is null when none was applied, and when an applied one lacks any of these: it used the calibrated delay as its target (whose spread this pass does not measure), or the film ended, a removed span began or another ramp began before a frame was read after its move. What is heard is the stretches at the take's own speed"
      ],
      "cases": [
        "st-cli-cut-ok-audio-ramp"
      ],
      "decision": "D-12",
      "row": "P8-47",
      "reason": "D-12 (with D-12a and D-12b, the owner 2026-12-11, one entry: `Intended differences`, `cut-audio-resync-is-gated-and-reports-an-upper-bound`). The note that says what a ramp does to the supplied audio is reworded because `ramp_resync_error_s` no longer means what the frozen sentence says (the worst residual measured around the move): in the Rust it is an UPPER BOUND that adds the spread of the window the lag target was read from, and a re-alignment is made only when the frames it is read from held steady. Static prose is Exact (D-4); this is the one place two builds say different sentences, so the entry is `one-of` with exactly the two texts (the frozen Python's and the Rust's, each held by its own source: `iris/cut.py` `RAMP_AUDIO_NOTE` and `iris-media/src/cut/notes.rs` `RAMP_AUDIO_NOTE`), on both answers, and scoped to this one case and this one leaf. A third text, an empty string, a number or a missing key reads DIFFERENT, and `iris-media/tests/cut_d12_scope.rs` holds the numbers the Rust sentence names to the numbers its page script gates on."
    },
    {
      "id": "range-cut-ramp-resync-error",
      "kind": "rule",
      "rule": "range",
      "fields": [
        "files.sidecar.json.audio.ramp_resync_error_s"
      ],
      "cases": [
        "st-cli-cut-ok-audio-ramp"
      ],
      "decision": "D-12",
      "row": "P8-47",
      "reason": "D-12b (see `one-of-cut-ramp-audio-note`). `audio.ramp_resync_error_s` is a measured number that follows the box (0.0146 to 0.0202 on four frozen-Python recordings: the larger of the window's jitter and the held error) and, in the Rust, an UPPER BOUND on the audio's place against the picture: the held residual (the larger of the window's jitter, the held second's mean error and its WORST single frame's distance from the line the audio was moved to) PLUS the spread of the window the lag target was read from PLUS the audio clock's spread and slip (and the two spreads a second move was gated on, whether it was made or declined), 0.018 to 0.025 on eight quiet cuts of the clock case before the audio clock's terms were added and 0.0336 and 0.0659 (a second move) on two quiet ones after (2026-12-12). Both are in the range [0, 0.5] s the case declares: a bound that a half second does not hold is not a bound and is DIFFERENT. Scoped to this case and this leaf. `audio.ramp_resyncs[*].applied` and `why` are not relaxed by this entry, but since 2026-12-12 the case is QUARANTINED at six fields (`conformance/QUARANTINE.md`, `st-cli-cut-ok-audio-ramp`: this leaf, `applied`, `correction_s`, `held_error_s`, `passes` and `why`), so a Rust run that declined a re-alignment the Python made (an unsteady box, which is D-12's point) is counted as quarantined and never as equal: a green replay of this case proves nothing about the resync, and the quiet-box claim (applied, and covered by the reported error) is held by `iris/tests/cut_audio_ramp_real.rs` alone."
    },
    {
      "id": "settle-seconds-in-listing",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=; unchanged for )[0-9]+(?:\\.[0-9]+)?(?=s after watching )|(?<=s after watching )[0-9]+(?:\\.[0-9]+)?(?=s$)",
      "replace": "<seconds>",
      "fields": ["messages[*].payload.listing"],
      "when": {"path": "messages[*].payload.settled", "equals": true},
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the listing of a settled observe ends with the seconds the page had been unchanged and the seconds iris watched (`unchanged for 0.3s after watching 0.6s`, then `0.4s` and `0.7s` on a second run of one case). Only those two numbers are masked, and only when the answer's `settled` is JSON `true`: the template and every row of the listing stay Exact, and `stable_for` and `watched` in the same answer are ranges. Ruling of the owner, 2026-12-04: the mask applies whenever the answer's `settled` is JSON `true`, whatever the state word, because the sentence is printed whenever `settled` is true and an `observed-partial` answer (a settled page that held nothing to act on) carries it too. The case that exposed it is `bt-dlg-observe-alert-on-load` (golden 2.0s and 2.0s; 2.1 to 3.0 under load), which varies the same way in the frozen Python (Rust 10 of 40, Python 5 of 40 runs under load)."
    },
    {
      "id": "range-process-starttime",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.starttime"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts a value of the run's own clock in a range: the kernel start time (clock ticks since boot) of the browser and of the server that holds a session, as a registry file records them, is new on every run. The case declares a floor of 1; the pid, the holder's kind and owner and every other key stay Exact."
    },
    {
      "id": "bound-process-group",
      "kind": "rule",
      "rule": "bind",
      "fields": ["**.pgid"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "Bound, then exact: a browser is the leader of its own process group, so a registry record's `pgid` is that run's pid, bound like `pid` beside it (R6 section 3)."
    },
    {
      "id": "range-derived-pacing",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.pacing[*].dwell", "**.pacing[*].interval"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts the real gaps of a run in a range: a screenplay's pacing derives each step's dwell and interval from the gaps between recorded steps, which are this run's (0.3112 and 0.3118 on two runs of one recording). The case declares a floor of 0 and a cap (the dwell is clamped by `screenplay.DERIVED_DWELL_MAX`, 4 s; the interval by the longest session lifetime, 3600 s); the sources and every step key stay Exact."
    },
    {
      "id": "cli-seconds-in-step-reasons",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<= in )[0-9]+(?:\\.[0-9]+)?(?=s$)|(?<=after )[0-9]+(?:\\.[0-9]+)?(?=s \\()",
      "replace": "<seconds>",
      "fields": ["stdout.steps[*].reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the seconds a rehearsed `navigate` or met `wait` took (`navigated to http://h/p in 0.011s`, `is visible after 0.006s (1 poll)`) are this run's. The CLI twin of `navigate-seconds` and `wait-seconds-in-steps`: only those numbers are masked, only in the reason of a CLI answer's steps; the template, the url and the poll count stay Exact."
    },
    {
      "id": "settle-seconds-in-cli-listing",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=; unchanged for )[0-9]+(?:\\.[0-9]+)?(?=s after watching )|(?<=s after watching )[0-9]+(?:\\.[0-9]+)?(?=s$)",
      "replace": "<seconds>",
      "fields": ["stdout.listing"],
      "when": {"path": "stdout.settled", "equals": true},
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the two numbers at the end of a settled `observe --url` listing (`; unchanged for 0.3s after watching 0.6s`) are this run's. The CLI twin of `settle-seconds-in-listing`: only those two numbers are masked, only while `stdout.settled` is JSON `true`; the template and every other part of the listing stay Exact. Ruling of the owner, 2026-12-04: the mask applies whenever the answer's `settled` is JSON `true`, whatever the state word, because the sentence is printed whenever `settled` is true and an `observed-partial` answer (a settled page that held nothing to act on) carries it too. The case that exposed it is `bt-dlg-observe-alert-on-load` (golden 2.0s and 2.0s; 2.1 to 3.0 under load), which varies the same way in the frozen Python (Rust 10 of 40, Python 5 of 40 runs under load)."
    },
    {
      "id": "session-cap-ages-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=, age )[0-9]+(?=s\\))",
      "replace": "<seconds>",
      "fields": ["messages[*].payload.reason"],
      "when": {"path": "messages[*].payload.state", "equals": "refused:session-cap"},
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the whole seconds a held session had lived, quoted in the cap refusal's reason (`age 0s` on a quiet box, `age 1s` under load: a session opened a moment before the refused call). Only those digits are masked, only in a `refused:session-cap` answer; the owners, the ids, the cap and the rest of the sentence stay Exact."
    },
    {
      "id": "mask-redirect-state",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=\\?state=)[0-9a-f]{12}",
      "replace": "<state>",
      "fields": ["stdout.baseline.final_url", "stdout.baseline.moved.ended", "stdout.baseline.reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts random values in a bind or a mask: the redirect fixture's `/state-login` sends the browser to `/login.html?state=<12 random hex digits>` on every request (an OAuth state), so the final url a run ends on and the reason that quotes it carry this run's digits. Only the digits after `?state=` are masked; the path, the origin and the rest of the reason stay Exact."
    },
    {
      "id": "navigate-seconds",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<= in )[0-9]+(?:\\.[0-9]+)?(?=s$)",
      "replace": "<seconds>",
      "fields": ["messages[*].payload.steps[*].reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the seconds a replayed `navigate` step took are this run's (`0.011s` and `0.012s` on two runs of one case). Only the number after ` in ` at the end of a step's reason is masked; the template, the url and the step's state stay Exact."
    },
    {
      "id": "wait-seconds-in-steps",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=after )[0-9]+(?:\\.[0-9]+)?(?=s \\()",
      "replace": "<seconds>",
      "fields": ["messages[*].payload.steps[*].reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: a met wait run as a step of a flow replay carries its seconds in the step's reason exactly as a one-step wait does (`0.009s` and `0.025s` on two runs of one case). Only that number is masked; the template, the poll count and the clamp note stay Exact."
    },
    {
      "id": "wait-timeout-measures-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=\\(waited )[0-9]+(?:\\.[0-9]+)?s, [0-9]+(?= polls?\\))",
      "replace": "<seconds>s, <polls>",
      "fields": ["messages[*].payload.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: a wait that timed out says how long it waited and how many readings it took (`did not hold within 0.3s (waited 0.302s, 5 polls)`), both this run's: the poll count moves with the CPU the poller gets (the first poll is `waits.FIRST_POLL` 0.05 s and the step grows to `MAX_POLL` 0.25 s). Only the two numbers inside `(waited ..., ... polls)` are masked; the asked condition, the timeout, the last reading and the closing sentence stay Exact, and the `polls` field itself is `range-wait-polls`."
    },
    {
      "id": "range-wait-polls",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.polls"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts counts that move with load in the range class: how many readings a wait took is at least one and at most one per `waits.FIRST_POLL` (0.05 s) of the timeout plus the first reading, since the step never falls below the first poll's length (7 for a 0.3 s timeout). A cap the case declares from that constant, never one recording."
    },
    {
      "id": "range-ready-polls",
      "kind": "rule",
      "rule": "range",
      "fields": ["stdout.ready.polls", "messages[*].payload.ready.polls"],
      "decision": "D-4",
      "row": "P8-14",
      "reason": "D-4 puts counts that move with load in the range class: how many readings a readiness wait took (`ready.polls`) is at least one and at most one per `presence.FIRST_POLL` (0.1 s) of the timeout plus the first reading, since the sleep between polls never falls below the first poll's length (51 for the 5 s default, 11 for 1 s, 6 for 0.5 s). A cap the case declares from that constant, never one recording. Measured on 2026-11-18 over 20 full replays at 6 workers: a 0.5 s wait read 5 polls where the recording read 4 in 19 of 20, a 5 s wait read 14 where the recording read 13 in 20 of 20. The state, the arm and `ready.met` stay Exact."
    },
    {
      "id": "ready-timeout-polls-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=\\()[0-9]+(?= poll\\(s\\), deadline )",
      "replace": "<polls>",
      "fields": ["stdout.reason", "messages[*].payload.reason"],
      "decision": "D-4",
      "row": "P8-14",
      "reason": "D-4 puts counts that move with load in the range class: a readiness wait that ran to its deadline says how many readings it took in its reason (`was not met within 0.5s (4 poll(s), deadline 0.5s): ...`), the same number `ready.polls` holds and `range-ready-polls` bounds. Only the digits before ` poll(s), deadline ` are masked; the asked condition, the timeout, the deadline, the last reading and the closing sentence stay Exact."
    },
    {
      "id": "range-film-attempts",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.film.attempts"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts counts that move with load in the range class: how many times a screencast that delivered nothing was restarted before one frame arrived (`film.attempts`) is at least one and at most `motion.RETRIES` (3) plus the first try, so 4. Measured under 24 CPU burners: 2 where the quiet run reads 1, on `shoot --film` with a byte budget no frame fits. A cap the case declares from that constant; the film's state, its reason and every other field stay Exact."
    },
    {
      "id": "range-record-take",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.film_seconds", "**.recorder_span_s", "**.forwarded", "**.dropped_frames", "**.frames_decoded", "**.frames_relayed", "**.stamp_jitter_s", "**.seconds_apart", "**.compares", "**.swept_max_lag", "**.held_seconds"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts timings and counts that move with the box in the range class. A scripted take's answer carries the seconds the recorder ran (`film_seconds`, `recorder_span_s`: 3.505 in the runs measured, a span that starts when the compositor does and so follows the box), how many frames the screencast forwarded and how many it dropped (`frames`, the relayed count, is `range-timings`; 2, 2 and 0 for a take of one pause; a page that holds still sends few, a loaded box drops more), the frames a step's motion decoded and relayed, the compositor's stamp jitter, the seconds between the two frames of a recurrence (`seconds_apart`: 0.479 and 0.481 for one page, a frame interval of the screencast), the comparisons a recurrence sweep made and the longest lag it swept (`compares` 14 and 12, `swept_max_lag` 10 and 9: both follow how many frames Chrome delivered), and how long a pause step held (`held_seconds`: 0.5 and 0.501 for a 0.5 s pause, never under the seconds asked and at most the take's own bound). The seconds are bounded by the take's documented ceiling, `recorder.TAKE_CEILING_SECONDS` (`MAX_TAKE_SECONDS` 600 s plus `MAX_DIRECTION_SECONDS` 120 s plus `MAX_WRITE_SECONDS` 120 s), and the counts by a loose upper bound that stops a negative, a non-number or a runaway count and does not pin a small change. A floor of 0 and a cap the case declares; the take's state, its reason template, its step ledger and every other field stay Exact."
    },
    {
      "id": "record-no-file-reason-measures",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "[0-9]+ frame\\(s\\) relayed over [0-9]+(?:\\.[0-9]+)?s",
      "replace": "<n> frame(s) relayed over <seconds>s",
      "fields": ["stdout.reason", "messages[*].payload.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations and counts in Range: the take whose `--out` was empty says how many frames the relay carried and over how many seconds (`2 frame(s) relayed over 0.04s`), and both are this run's. Only those two numbers are masked, only in `stdout.reason` (and, since P8-44 stage 7, in the `messages[*].payload.reason` of an `iris_record` answer: the same take over the MCP face, whose reason carries the same two numbers when the take was filmed); the sentence around them, the step count and the verdict stay Exact."
    },
    {
      "id": "held-seconds-in-step-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=^held for )[0-9]+(?:\\.[0-9]+)?(?=s)",
      "replace": "<seconds>",
      "fields": ["stdout.steps[*].reason", "messages[*].payload.steps[*].reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: a pause step's reason says how long it held (`held for 0.501s`), which is the run's own clock and reads 0.500 on one run and 0.501 on the next for a 0.5 s pause. Only that number is masked, only in a step's reason of a scripted take's answer (and, since P8-44 stage 7, of an `iris_record` answer: `messages[*].payload.steps[*].reason`), and only where the reason STARTS with `held for` (P8-44 review F4: every pause reason does, `recorder.py`, `flow.py`, `cli.py`; a release that failed after a caller's own `--hold` says `... was held for 0.9s and the release did NOT happen` mid-sentence, the caller's number and not a clock, and stays Exact on both faces); the template stays Exact, and the matching field `held_seconds` is a range."
    },
    {
      "id": "recurred-measures-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "[0-9]+(?:\\.[0-9]+)?(?=s apart\\))|(?<=, and )[0-9]+(?= such pair)|(?<=found across )[0-9]+(?= comparison)",
      "replace": "<n>",
      "fields": ["stdout.reason", "stdout.recurrence.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: the reason of a recurrence says how many seconds lay between the two identical frames (`0.48s apart`, a gap between two screencast frames: 0.479 and 0.481 measured for one page), how many identical pairs were found and across how many comparisons (3 and 14, then 12 comparisons under 24 CPU burners): the film holds as many frames as Chrome delivered, and that follows the box. Only those three numbers are masked, only in the two fields that carry the sentence; the two frame numbers, the lag, the tolerance and the rest of the sentence stay Exact."
    },
    {
      "id": "learn-budget-seconds-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<= for )[0-9]+(?:\\.[0-9]+)?(?=s at a )",
      "replace": "<seconds>",
      "fields": ["stdout.budget_check.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: the reason of a `learn` budget check says how long iris watched the page (`iris watched http://h/a.html for 0.61s at a 1.0s budget and it did not settle`, then `0.69s` under load). Only that number is masked, only in `stdout.budget_check.reason`; the url, the budget and the rest of the sentence stay Exact, and `watched` beside it is a range."
    },
    {
      "id": "recurrence-seconds-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=iris filmed for )[0-9]+(?:\\.[0-9]+)?(?=s and the page painted )",
      "replace": "<seconds>",
      "fields": ["stdout.recurrence.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: the reason of a recurrence finding says how long iris filmed (`iris filmed for 1.48s and the page painted 1 frame(s) in that time`, then `1.43s` under load). Only that number is masked, only in `stdout.recurrence.reason`; the frame count and the rest of the sentence stay Exact, and `film_seconds` beside it is a range."
    },
    {
      "id": "cut-progress-lines",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?:cut [0-9]+(?:\\.[0-9]+)? / [0-9]+(?:\\.[0-9]+)? s\\n)+",
      "replace": "<cut progress>\\n",
      "fields": ["stderr"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: `iris cut` writes a progress line (`cut 1.0 / 3.5 s`) each time the page's media clock moves to a new tenth of a second, so how many lines a pass writes and what each says depend on when Chrome painted (`cut 0.9` or `cut 1.0` for the same pass, and a GIF stage may add a `cut 0.3 / 0.3 s` line). Only a run of lines of that exact shape is masked, only in `stderr`; every other line a cut writes, and the answer on stdout, stay Exact."
    },
    {
      "id": "learn-mount-seconds-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=worst mount )[0-9]+(?:\\.[0-9]+)?(?=s,)",
      "replace": "<seconds>",
      "fields": ["stdout.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: the closing line of a `learn` run says the worst mount time it measured (`1 route(s) measured, worst mount 0.30s, settle 0.0 (none to declare)`, then `0.29s` on a second run of one case). Only that number is masked, only in `stdout.reason`; the route count and the settle clause stay Exact, and `worst_mount` and `mounts` beside it are ranges."
    },
    {
      "id": "range-learn-mounts",
      "kind": "rule",
      "rule": "range",
      "fields": ["stdout.evidence[*].mounts[*]", "stdout.evidence[*].worst_mount"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts durations in Range: how long a page took to mount, in seconds, as `learn` measured it (0.298 and 0.29 on two runs of a page that paints 300 ms after load). A floor of 0 and a cap the case declares (the sampling bound), never one recording; `notes`, the mount count and every other evidence field stay Exact."
    },
    {
      "id": "learn-stanza-port",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=\", )[0-9]+(?=,\\n)",
      "replace": "<port>",
      "fields": ["stdout.stanza"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4: the stanza `iris learn` prints for a profile (`\"zed\", 46133,` then the routes) names the fixture server's port, new on every run. Only the digits between the profile name's closing quote and the comma that ends the line are masked, only in `stdout.stanza`; the name, the routes and every other line of the stanza stay Exact."
    },
    {
      "id": "learn-seconds-in-notes-and-the-human-form",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=substantially )[0-9]+(?:\\.[0-9]+)?(?=s into a )|(?<=worst mount )[0-9]+(?:\\.[0-9]+)?(?=s,)|(?<=worst_mount=)[0-9]+(?:\\.[0-9]+)?s +(?=canvases=)|(?<= for )[0-9]+(?:\\.[0-9]+)?(?=s at a )",
      "replace": "<seconds>",
      "fields": ["stdout", "stdout.evidence[*].notes[*]"],
      "decision": "D-4",
      "row": "P8-43",
      "reason": "D-4 puts durations in Range: a note of a route that never stopped repainting says how far into the film it was still painting (`this route was still repainting substantially 2.96s into a 3.0s film`, then `2.97s` on a second run of one case), and the human form of a `learn` run prints the seconds its budget check watched (`for 2.48s at a 3.0s budget`, the same number `learn-budget-seconds-in-reason` masks in the JSON) and the worst mount twice (`worst mount 1.21s,` in the closing line, `worst_mount=1.21s    canvases=0` in the EVIDENCE table, whose `%-9s` padding follows the number's own width, so the padding is masked with it). A JSON run has `worst_mount` and `mounts` as ranges, but a text run has nothing to range, and a note has no number leaf. Only those seconds are masked, only in a text stdout and in `stdout.evidence[*].notes[*]`; the route, the sample count, the canvas count and every other word of both stay Exact (the column layout of a known number is held by the cargo unit test of the renderer)."
    },
    {
      "id": "text-preflight-port",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<='port': )[0-9]+",
      "replace": "<port>",
      "fields": ["stdout"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4: the human form of a shot prints the preflight as a dict (`{'ok': True, 'status': 200, 'host': '127.0.0.1', 'port': 44839}`), whose port is the fixture server's, new on every run; the `url` and `final_url` lines carry the same port but the harness already binds `127.0.0.1:PORT` to `$FIXTURE_PORT`. Only the digits after `'port': ` are masked, only in a text stdout; the rest of the line and every other line stay Exact."
    },
    {
      "id": "range-keyboard-budget",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.keyboard.budget_spent"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The seconds a `--keyboard` walk spent pressing Tab (`keyboard.budget_spent`, rounded to 0.01: 0.01 and 0.0 on two runs of one page). A floor of 0 and the documented cap `keyboard.MAX_BUDGET` (30 s, the largest budget a caller may ask); the counts, `finished` and every list beside it stay exact."
    },
    {
      "id": "bind-ffmpeg-identity",
      "kind": "rule",
      "rule": "bind",
      "fields": ["**.ffmpeg.identity.dev", "**.ffmpeg.identity.ino"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The device and inode of the `ffmpeg` file iris detected (`ffmpeg.identity`, the cache key of a detection): the file a case seeds is created fresh in each run's private root, so its inode is that run's (2745116 and 2756094 on two runs of one case). Bound, then exact: every occurrence in one answer must carry the same value."
    },
    {
      "id": "range-ffmpeg-mtime",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.ffmpeg.identity.mtime_ns"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The modification time, in nanoseconds since the epoch, of the seeded `ffmpeg` file in `ffmpeg.identity`: the run's own clock. A floor (a date after 2001) the case declares; `size` beside it stays exact."
    },
    {
      "id": "text-keyboard-budget",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<='budget_spent': )[0-9]+(?:\\.[0-9]+)?",
      "replace": "<seconds>",
      "fields": ["stdout"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts durations in Range: the HUMAN form of a `--keyboard` shot prints the keyboard reading as a dict whose `budget_spent` is the seconds the walk spent pressing Tab (0.0 on a quiet box, 0.01 and 0.02 under load: three values on three runs of one page). A mask is the only form a text stdout has; the JSON form of the same field is the range `range-keyboard-budget`. Only the number after `'budget_spent': ` is masked, only in a text stdout; every other key of the dict and every other line stay Exact."
    },
    {
      "id": "cdp-request-id-in-timeout",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=waiting for id=)[0-9]+",
      "replace": "<id>",
      "fields": ["stdout.reason", "stdout.steps[*].reason"],
      "decision": "D-4",
      "row": "P8-11",
      "reason": "D-4 puts counters that belong to one implementation in a mask: the stand-in's never-answers fault makes iris's own CDP timeout end the capture, and its reason names the id of the request that went unanswered (`waiting for id=15`), which is the number of questions that implementation had asked before it (a port that sends a different set of probes has another number). Only the digits after `waiting for id=` are masked, only in `stdout.reason` and in a rehearsal's `stdout.steps[*].reason` (the step the timeout ended); the seconds the timeout was set to (`after 15.0s`, a documented constant of the caller) and the rest of the sentence stay Exact."
    },
    {
      "id": "gif-monitor-dropped-count",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=the network monitor dropped )[0-9]+",
      "replace": "<n>",
      "fields": ["stdout.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts counts that follow the box's timing in a mask: `iris cut --gif` with the browser's event buffer cap (`browser._MAX_BUFFERED_EVENTS`) lowered to 1 reads `refused:gif-monitor-overflow` and its reason names how many of the scratch browser's network events arrived past the cap, which is 6 on some runs of one case and 7 on others (one late `Network.*` event lands before the read or after it). Only the digits after `the network monitor dropped ` are masked, only in `stdout.reason`; the state, the leading state token and the rest of the sentence stay Exact."
    },
    {
      "id": "gif-timeout-numbers",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=did not finish within )(?:-974 s \\((?:34|35) frames\\)|-973 s \\(36 frames\\))",
      "replace": "<limit> s (<frames> frames)",
      "fields": ["stdout.reason"],
      "decision": "D-4",
      "row": "P8-13",
      "reason": "D-4 puts counts that follow the box's timing in a mask: `iris cut --gif` with `cut.GIF_TIMEOUT_BASE_S` given -1000 s reads `unverified:cut-timeout` at its first poll, and its reason names the limit and the frame count of the film. The count is the take's own length (a real-time recording has no fixed length: 34, 35 or 36 frames on runs of one take) and the limit is a function of it (`cut.GIF_TIMEOUT_BASE_S + frames * cut.GIF_TIMEOUT_PER_FRAME_S`, -1000 + 0.75 a frame, printed with `%.0f`, half to even): 34 frames print -974 (-974.5), 35 print -974 (-973.75), 36 print -973. So the mask matches those THREE pairs and no other, right after `did not finish within `: a port whose limit drops the per-frame term (`within -1000 s (35 frames)`), a limit of 60 s, a count of 999 or a limit that does not belong to its count (`-973 s (34 frames)`) is not masked and reads different (P8-12 review LOW 1, folded in by P8-13). Only in `stdout.reason`; the state, the prose and the unit stay Exact."
    },
    {
      "id": "range-achieved-bitrate",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.achieved_bits_per_second"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts timings and sizes of Chrome's own encoding in the range class: `quality.achieved_bits_per_second` of a take is the kept file's bytes over the film's seconds (the answer's own note says the real-time encoder does not spend what it is asked), and Chrome encodes two runs of one page to two sizes (39361 and 37088 measured for a one-pause take). A floor of 0 and a cap each case derives from what it keeps: a real film is capped at the recorder's own ask (2,500,000, which `video_bits_per_second` states Exact in the same answer; a plain page spends below the ask, `recorder._quality`), and the forced case that keeps ten bytes (80 bits) is capped at 54, which is 80 over the shortest film it can make (the 0.5 s pause plus `recorder.TAIL_SECONDS`, 1.0 s), so a port that reads the encoder's own byte count (37088 measured) reads DIFFERENT; `video_bits_per_second` (the recorder's setting) stays Exact."
    },
    {
      "id": "container-reason-bytes",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=the take wrote )[0-9]+(?= byte\\(s\\) and the file does not hold together)",
      "replace": "<n>",
      "fields": ["stdout.reason"],
      "decision": "D-4",
      "row": "P8-12",
      "reason": "D-4 puts byte counts of Chrome's own output in a mask: a take whose film's box tree did not hold together (`unverified:container`) says how many bytes the encoder wrote (`the take wrote 17245 byte(s) and the file does not hold together`), and Chrome encodes two runs of one page to two sizes (17245 and 16249 measured). Only the digits before ` byte(s) and the file does not hold together` are masked, only in `stdout.reason`; the state, the leading state token and the rest of the sentence stay Exact."
    },
    {
      "id": "chunked-take-reason-measures",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=the film is truncated at chunk )[0-9]+ of [0-9]+|(?<=A PARTIAL file of )[0-9]+(?= byte\\(s\\))|[0-9]+ of [0-9]+(?= fragment\\(s\\) could not be read)|[0-9]+(?: of [0-9]+)?(?= chunk\\(s\\)\\) that were appended while the take ran)|(?<=the )[0-9]+(?= chunk\\(s\\) already on disk are kept)",
      "replace": "<n>",
      "fields": ["stdout.reason"],
      "decision": "D-4",
      "row": "P8-44",
      "reason": "D-4 puts counts and byte sizes of Chrome's own output in a mask: a `--chunked` take names how many chunks MediaRecorder declared and how many reached the disk (`the film is truncated at chunk 7 of 9`, `3 of 9 fragment(s) could not be read out of the browser`, `A PARTIAL file of 18432 byte(s) (7 of 9 chunk(s)) that were appended while the take ran`, `the 5 chunk(s) already on disk are kept as a playable prefix`), and every one follows when Chrome cut and delivered each fragment (the `timeslice` is honoured only approximately: 8 and 9 fragments are measured for one film). Only those digits are masked, in five fixed phrases and only in `stdout.reason`; the state, the leading state token, the path the prefix was kept at and the rest of each sentence stay Exact."
    },
    {
      "id": "bind-chrome-node-ids",
      "kind": "rule",
      "rule": "bind",
      "fields": ["**.backend_node_id"],
      "decision": "D-4",
      "row": "P8-09",
      "reason": "Bound, then exact, like a pid: a DOM node id is assigned by Chrome and moved by one in two runs of one page (9 and 10 measured on a page that writes text from a handler). A recurrence pattern must still match; the value is not iris's to fix."
    },
    {
      "id": "range-take-measures",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.start", "**.end", "**.t0", "**.t1", "**.seconds", "**.bytes", "**.produced_bytes",
                 "**.duration_from_samples_s", "**.fps_from_samples", "**.samples", "**.size_bytes", "**.gap_max_s",
                 "**.frames_shielded", "**.shielded", "**.acked", "**.bytes_dropped", "**.dropped", "**.during_calls",
                 "**.relayed", "**.arrived", "**.pushed", "**.frames_between_calls", "**.between_calls",
                 "**.idle.gaps", "**.events_queued", "**.events_waiting", "**.fragments", "**.spool.chunks", "**.chunks_spooled",
                 "**.high_water_bytes", "**.after_stop", "**.events_replayed", "**.strikes"],
      "decision": "D-4",
      "row": "P8-09",
      "reason": "D-4 puts timings, byte counts and film durations in the range class. A live take's stop answer carries about a dozen of them (call and gap stamps, the film's bytes and seconds, the container's samples and fps), each different in two runs of one case; a case declares a floor or cap for each; P8-46 kept them as ranges (D-17 as corrected 2026-12-11). FOUR of them are counts that move with the box's load (a full gate leg runs six browsers side by side), and each has a bound from a constant iris documents, never from a recording: `film.idle.gaps` is the COMPLEMENT of the call spans (`timeline_film.idle_gaps`: at most one gap before the first call, one after each, so at most calls + 1; capped at `timeline_schema.IDLE_GAPS_MAX` 2000), so a gap more than a call has no explanation; `pump.deferral.events_waiting` is the queue the pump holds between two reads, whose size is capped by `live_take.DEFER_CAP_BYTES` (4 MiB, at least one byte an event); `events_queued` is the total queued over the take, and the queue is emptied by the next call, so at most (calls + 1) times the same cap. The last two are loose upper bounds: they stop a negative, a non-number or a runaway count and they do not pin a small change; P8-46 owns tightening them. `pump.deferral.high_water_bytes` is the most the deferral queue held at once (1180 and 21098 bytes measured for one page), capped by the same `live_take.DEFER_CAP_BYTES`; `pump.frames.after_stop` is the frames the browser had already sent when the stop went out (0 and 1 measured), a loose upper bound like the counts above; `pump.deferral.events_replayed` is the events the deferral handed back to a reader (5 and 6 measured), at most the events queued, so bounded like `events_queued`. `film.container.fragments` is the number of MediaRecorder fragments of the film: the recorder asks for a fragment every `recorder.CHUNK_MS` (500 ms, `--chunked`'s timeslice, honoured only approximately: measured 6 and 7 for one 13.6 s film), so at most 2 a second of film plus one; the case bounds the film at 30 s (its script holds about 9 s of pauses), so at most 61. The spool writes one chunk per fragment (`camera.spool.chunks`, `film.chunks_spooled`: 5 and 6 measured for one film), so the same bound. `camera.spool.strikes` (P8-12) is the CONSECUTIVE failed spool pulls (`recorder.py`: a failed or empty-error pull adds one, a good pull or a caught-up one resets it to 0), so it moves with the CPU the camera gets (0 and 2 measured for one case under load) and is bounded by the documented `recorder.SPOOL_STRIKES` = 3: at 3 the spool gives up and sets `spool.lost`, which stays Exact. So a spool that did not give up reads 0 to 2, and the case declares 0 and 2; 3 reads DIFFERENT, and the take's verdict and shield counters stay Exact."
    },
    {
      "id": "range-shield-rechecks",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.rechecks", "**.rechecks_failed"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts counts that depend on the box's speed in a range bounded by a documented cause: the shield re-reads a released field after a key (`live_film` bumps `rechecks` once per re-read and `rechecks_failed` once per failed one), a typing call has one key per character of its value, so the re-reads are at most the length of the value and the failures at most the re-reads. A page that renames, retypes, rewrites or masks the field while it is typed into is caught at a key that moves with the box. The case declares a floor and a cap; a Rust take reads equal when it re-reads after keys and puts the shield back."
    },
    {
      "id": "range-take-follow",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.first_frame_s[*]", "**.stale_dropped", "**.retire_answered", "**.movie_duration_s", "**.host_seconds"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts timings and race-dependent counts in a range bounded by a documented cause: the seconds from a tab switch to the followed page's first frame (1.248 and 1.249 s, 0.893 and 0.848 s measured for one script), the late frames of the old page that the tap dropped (0 or 1: a race), whether Chrome answered the stop asked of the retired tab (0 or 1), the movie header's duration (2.237 and 2.229 s) and the host seconds another session's calls took inside the take (0.167 and 0.162 s) move between two runs of one script. A second count is at most the take's wall cap (`live_take.WALL_CAP_S`, 1800 s); a count is at most what a take relays. The case declares a floor and a cap; the number of switches and every other key of the follow record stay Exact."
    },
    {
      "id": "range-live-take-single-reader",
      "kind": "rule",
      "rule": "range",
      "fields": ["messages[*].payload.pump.deferral.events_replayed", "messages[*].payload.pump.deferral.high_water_bytes",
                 "messages[*].payload.pump.frames.after_cap"],
      "decision": "D-17",
      "row": "P8-46",
      "reason": "D-17 (the owner, 2026-12-09, corrected the same day after the Rust live take was measured at 93725e83 over the 106 P8-46 cases): the frozen Python reads frames only between calls, so its live take keeps a deferral queue, replays the queued page events to a reader after a call and counts the frames in flight past a cap; the Rust reads frames on a thread, has no queue, and reports what it measures. 66 cases differ at `pump.deferral.events_replayed` (the Python's goldens say 5 or more, the Rust 0), 4 of them also at `pump.deferral.high_water_bytes` (a golden of 1062 or 1180 bytes against 0) and 1 at `pump.frames.after_cap` (3 against 1). This is the one entry D-17 allows, and it names exactly those three paths: a floor of 0 and a cap the case declares. A case declares a field only when it was measured to differ on it. The caps come from constants the frozen Python documents or are stated bounds, never a recording: `events_replayed` is the events handed back to a reader, at most the events queued, and the queue is emptied by the next call, so at most (tool calls in the script + 1) times `live_take.DEFER_CAP_BYTES` (4 MiB, at least one byte an event); `high_water_bytes` is the most the queue held at once, at most `live_take.DEFER_CAP_BYTES`; `after_cap` has no documented constant and gets the loose frame-count bound the cases give `after_stop` (100000), which stops a negative, a non-number or a runaway count and pins nothing small. The entry covers three paths in full, no `**`, so a neighbour that moved reads DIFFERENT under it (`tests.test_conformance_harness.TestTheLiveTakeEntriesOfD17`). Exact in every P8-46 case (D-17 as corrected 2026-12-11, `TestD17AgainstTheCommittedCases`): `pump.deferral.cap_bytes`, `deferral_capped`, `capped_now`, `frozen_s`, `camera.server_busy.calls` and `marks_failed`; `events_queued`, `events_waiting` and `high_water_bytes` are also D-4 ranges under `range-take-measures` (since P8-14, the Python's own counts move with load), and `camera.server_busy.host_seconds` a D-4 clock range under `range-take-follow` (since P8-10)."
    },
    {
      "id": "range-shield-reraise-one-back-navigation",
      "kind": "rule",
      "rule": "range",
      "fields": ["messages[*].payload.camera.shield.history_reraised"],
      "cases": ["bt-ls5-key-foreground-timer-control"],
      "decision": "D-17a",
      "row": "P8-46",
      "reason": "D-17a (the owner, 2026-12-09, `AskUserQuestion`, the recommended option): in `bt-ls5-key-foreground-timer-control` the page makes ONE back navigation. The frozen Python counts it twice (its idle read sees it, `_see_nav` in `iris/browser.py`, and the replay of the deferred event to an ordinary reader sees it again), so its golden says 2; the Rust has no replay and sees it once, 1. The shield is re-raised on that navigation in both, so only the counter differs. The entry is scoped by `cases` to that one case id: `schema.covering_entries` grants it to no other case (the loader refuses another case's range with `unlisted-widening`, and the comparator reads another id Exact whatever it declares). The case declares a floor of 1 (the shield re-raised at least once) and a cap of 2 at the stop answer; the field stays Exact in every other case and the Rust keeps reporting the true count. Rejected by the owner: copying the double count, and leaving the case red."
    },
    {
      "id": "take-stderr-bytes",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "[0-9]+(?= byte\\(s\\))",
      "replace": "<n>",
      "fields": ["stderr"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The film's byte count in the stderr line of a take that ended by a cap (`film written: film.mp4, 21026 byte(s)`) is Chrome's bytes, new on every run. Only the numerals before ` byte(s)` are masked; the cap's name, the call and step counts and the file name stay Exact."
    },
    {
      "id": "range-server-busy-gaps",
      "kind": "rule",
      "rule": "range",
      "fields": ["**.server_busy.gaps"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts a count that depends on whether a short call outlasts a floor in a range bounded by its cause: a take's film holds one `server-busy` gap per call another session made while it ran, and only a call above the floor is a gap, so a script with one such call has 0 gaps on a quiet box and 1 under load (the refused stop of a second session took 0.16 s). The case declares a floor of 0 and a cap equal to the number of such calls; `calls` and `host_seconds` are separate (`range-take-follow`)."
    },
    {
      "id": "wait-seconds",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=after )[0-9]+(?:\\.[0-9]+)?(?=s \\()",
      "replace": "<seconds>",
      "fields": ["messages[*].payload.reason"],
      "when": {"path": "messages[*].payload.state", "equals": "waited"},
      "decision": "D-4",
      "row": "P8-09",
      "reason": "D-4 puts durations in Range: the NUMBER of seconds in a met wait's reason (`is visible after 0.006s (1 poll)`) is this run's. Only that number is masked; the template, the poll count and the clamp note (`timeout was not finite, using 5.0`) stay Exact, so a silent clamp reads different."
    },
    {
      "id": "chrome-target-id",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9A-F]{32}$",
      "replace": "<target-id>",
      "fields": ["messages[*].payload.opened_pages[*].target", "**.switch.target"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The id Chrome assigns a page target (32 upper-case hex digits, new on every run of one page), named by a popup row's `target` beside the session's own tab id (`tab`: t2, which stays Exact). Only a value of that exact shape is masked, so an id that is not 32 hex digits reads as a difference; like a pid it is the browser's to pick, not iris's to fix."
    },
    {
      "id": "chrome-frame-id",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9A-F]{32}$",
      "replace": "<frame-id>",
      "fields": ["**.frame"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The id Chrome assigns a frame (32 upper-case hex digits, '12B81CEA9872FE238508C59223145B1D' and '9F18EA5992A40AA83934CEFBE1223921' on two runs of one page), named by a listed node of a frame and by a ref's `frame` (anywhere in an answer: `**.frame`) beside its ref and role, which stay Exact. Only a value of that exact shape is masked, so an id that is not 32 hex digits reads as a difference; like a pid it is the browser's to pick, not iris's to fix."
    },
    {
      "id": "chrome-frame-id-in-listing",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?m)^(--- frame: .*\\[)[0-9A-F]{32}(\\])$",
      "replace": "\\1<frame-id>\\2",
      "fields": ["messages[*].payload.listing"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The same id as `chrome-frame-id`, in the `--- frame: <url> [<id>]` line an observe listing opens each frame's rows with. Only the 32 hex digits between the last pair of brackets of a line that begins with the frame marker are masked; the url and every row of the listing stay Exact."
    },
    {
      "id": "chrome-frame-id-in-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=inside frame )[0-9A-F]{32}",
      "replace": "<frame-id>",
      "fields": ["messages[*].payload.reason", "messages[*].payload.actionable.reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The same id as `chrome-frame-id`, in the reason of the refusal of an act on a ref inside a frame (`button \"Inner\" is inside frame F4722FDC..., and iris measures a frame in that frame's own coordinates`). Only the 32 hex digits after `inside frame ` are masked; the state token and the rest of the sentence stay Exact."
    },
    {
      "id": "chrome-blob-uuid",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=[),]|$)",
      "replace": "<blob-uuid>",
      "fields": ["messages[*].payload.opened_pages[*].url", "messages[*].payload.reason"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "The path of a `blob:` URL Chrome mints for `URL.createObjectURL` is a fresh UUID on every run (`blob:http://127.0.0.1:PORT/2d3cea82-...`), named by a closed popup's row and by the act's reason. Only a value of the UUID shape after a slash and before a closing paren, a comma or the end is masked; the scheme, the origin and the `scheme_ok` flag stay Exact."
    },
    {
      "id": "any-film-hash",
      "kind": "rule",
      "rule": "any-string",
      "fields": ["**.sha256"],
      "decision": "D-4",
      "row": "P8-09",
      "reason": "A film is Chrome's bytes and differs between two runs of one page: a case compares it by decoded pixels (a `film` file item), never by hash. The field must still be a non-empty string."
    },
    {
      "id": "free-take-stop-reason",
      "kind": "rule",
      "rule": "free-text",
      "fields": ["messages[*].payload.reason"],
      "when": {"path": "messages[*].payload.state", "equals": "recorded"},
      "decision": "D-4",
      "row": "P8-09",
      "reason": "The stop answer's prose names the film's byte count and seconds, which are this run's. Only while the state is `recorded`; the state, and any leading state token, stay exact."
    },
    {
      "id": "free-take-partial-reason",
      "kind": "rule",
      "rule": "free-text",
      "fields": ["messages[*].payload.reason"],
      "when": {"path": "messages[*].payload.state", "equals": "unverified:live-take-partial"},
      "decision": "D-4",
      "row": "P8-12",
      "reason": "A live take whose finish bound ran out keeps the chunks already on disk as a `.partial` prefix and says so in its reason: the chunk it reached of the chunks declared, the bytes kept and the spool's count, all of which follow when Chrome delivered each fragment. Only while the state is `unverified:live-take-partial`; the state, and any leading state token, stay exact."
    },
    {
      "id": "property-pixels",
      "kind": "rule",
      "rule": "property",
      "fields": ["**.dominant", "**.colour"],
      "decision": "D-4",
      "row": "P8-07",
      "reason": "By property, not by byte: PNG and video bytes come from Chrome; compare a planted colour or a pattern."
    },
    {
      "id": "no-browser-reason",
      "kind": "rule",
      "rule": "free-text",
      "fields": ["stdout.reason", "stdout.preflight.reason"],
      "when": {"path": "stdout.arm", "equals": "refused:no-browser"},
      "decision": "C-21",
      "row": "P8-07",
      "reason": "D-6 requires the state to name `iris browser install`; Python's fixed text does not. The state token is unchanged and stays exact."
    },
    {
      "id": "no-browser-reason-wording",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "\\Achrome-headless-shell not installed(?:; run: (?:iris browser install|npx playwright install chromium)|: IRIS_CHROME=[^\\n]*, and iris cannot see anything there)?\\Z",
      "replace": "<no-browser-reason>",
      "fields": ["stdout.reason", "stdout.preflight.reason"],
      "when": {"path": "stdout.arm", "equals": "refused:no-browser"},
      "decision": "C-21",
      "row": "P8-32",
      "reason": "The exact sentences a native verb says for `refused:no-browser`: the Python's fixed text, the reworded `; run: iris browser install` of D-6 and the override sentence for an `IRIS_CHROME` that names nothing. Whole-string, only while the arm is `refused:no-browser`, each to one token on both sides; every other text, and every other field, stays Exact. The state token and the arm are untouched."
    },
    {
      "id": "no-browser-reason-wording-mcp",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "\\Achrome-headless-shell not installed(?:; run: (?:iris browser install|npx playwright install chromium)|: IRIS_CHROME=[^\\n]*, and iris cannot see anything there)?\\Z",
      "replace": "<no-browser-reason>",
      "fields": ["messages[*].payload.reason", "messages[*].payload.preflight.reason"],
      "when": {"path": "messages[*].payload.arm", "equals": "refused:no-browser"},
      "decision": "C-21",
      "row": "P8-40",
      "reason": "The MCP face of `no-browser-reason-wording` (P8-32): a native verb run by the MCP server says the sentences C-21 and D-6 allow for `refused:no-browser`, which no P8-12 MCP case could declare (none names the free-text rule). Whole-string, only while the payload's arm is `refused:no-browser`, each to one token on both sides; every other text, and every other field, stays Exact. The state token and the arm are untouched."
    },
    {
      "id": "no-browser-reason-mcp",
      "kind": "rule",
      "rule": "free-text",
      "fields": ["messages[*].payload.reason", "messages[*].payload.preflight.reason"],
      "when": {"path": "messages[*].payload.arm", "equals": "refused:no-browser"},
      "decision": "C-21",
      "row": "P8-07",
      "reason": "The same reworded reason over the MCP face."
    },
    {
      "id": "doctor-install-hint",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "run: (?:npx playwright install chromium|iris browser install)",
      "replace": "run: <install-command>",
      "fields": ["stdout.note"],
      "when": {"path": "stdout.chrome_shell_state", "equals": "absent"},
      "decision": "C-21",
      "row": "P8-21",
      "reason": "D-6 requires `iris doctor` to name `iris browser install` when no browser is installed; the Python names `npx playwright install chromium`. Only that clause is masked, to one token on both sides. The state words, the clauses around it and every other key stay exact."
    },
    {
      "id": "doctor-media-install-hint",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "run: (?:npx playwright install chromium|iris browser install)",
      "replace": "run: <install-command>",
      "fields": ["stdout.browser.error", "stdout.note"],
      "when": {"path": "stdout.browser.state", "equals": "absent"},
      "decision": "C-21",
      "row": "P8-48",
      "reason": "D-6 requires the native report to name `iris browser install` when no browser is installed; the Python's `iris doctor --media` names `npx playwright install chromium` in the same sentence. Only that clause is masked, to one token on both sides, in the browser's `error` and in the report's `note` (which repeats it), and only while the browser's state is `absent`. The state words, the clauses around it, the ffmpeg half and every other key stay exact."
    },
    {
      "id": "iris-version",
      "kind": "rule",
      "rule": "any-string",
      "fields": ["**.iris_version", "messages[*].result.serverInfo.version"],
      "decision": "C-19",
      "row": "P8-07",
      "reason": "iris_version names the build that answered, so it cannot be equal across implementations."
    },
    {
      "id": "flow-environment-iris-version-now",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9]+(?:\\.[0-9]+)*(?:[.+-][0-9A-Za-z.+-]+)?$",
      "replace": "<version>",
      "fields": ["stdout.after.flow.environment[*].now"],
      "when": {"path": "stdout.after.flow.environment[*].field", "equals": "iris_version"},
      "decision": "C-19",
      "row": "P8-39",
      "reason": "A flow replay names every header field that disagrees with the recording (`flow.compare_environment`), and for `iris_version` the `now` value is the answering build's own version, which C-19 lets differ (D-13 covers baselines and not flows). Only that value is masked, and only when it is shaped like a version (digits and dots, with a pre-release or build suffix): a `now` of any other shape, a missing row, an extra row, another field name, another `recorded` value or another wording of the clause in `reason` stays Exact. A case whose recording names the build that answers is NOT a twin: the Python replaying its own flow reports no drift and the port reports one, a difference of presence that no mask may equate."
    },
    {
      "id": "mcp-error-type-names",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "\\b[A-Z][A-Za-z0-9]*(?:Error|Exception|Warning)\\b",
      "replace": "<PyType>",
      "fields": ["messages[*].error.message"],
      "decision": "D-4",
      "row": "P8-07",
      "reason": "Python exception and type names (type(e).__name__ in mcp_server) inside a JSON-RPC error message. Only the name is masked: the rest of the text stays Exact."
    },
    {
      "id": "mcp-tool-error-type-names",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "\\b[A-Z][A-Za-z0-9]*(?:Error|Exception|Warning)\\b",
      "replace": "<PyType>",
      "fields": ["messages[*].result.content[*].text"],
      "when": {"path": "messages[*].result.isError", "equals": true},
      "decision": "D-4",
      "row": "P8-07",
      "reason": "The same names inside a tool's error text (isError true). The `bad arguments:` prefix and every other word stay Exact."
    },
    {
      "id": "argparse-usage-wording",
      "kind": "normaliser",
      "op": "argparse-signature",
      "fields": ["stderr", "stdout"],
      "when": {"path": "exit", "equals": 2},
      "decision": "C-22",
      "row": "P8-07",
      "reason": "argparse's usage wording is a Python library's text: the wrapping and metavars of the usage block and the `<prog>: error:` framing may differ. The parser that refused, the flags and verbs it offers, and the error message (which names the refused argument and may be iris's own fixed text) stay Exact."
    },
    {
      "id": "mcp-server-version",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9]+(?:\\.[0-9]+)*(?:[.+-][0-9A-Za-z.+-]+)?$",
      "replace": "<version>",
      "fields": ["messages[*].result.serverInfo.version", "messages[*].result._meta.io.modelcontextprotocol/serverInfo.version"],
      "decision": "C-19",
      "row": "P8-40",
      "reason": "The MCP server names the build that answered in `serverInfo.version` (`initialize`) and in the `serverInfo` of `server/discover`, as every artefact names its `iris_version`, and C-19 lets that name differ (the Rust build is not the frozen Python's `0.3.0.dev0`). Only a value shaped like a version (digits and dots, with a pre-release or build suffix) is masked, to `<version>`, and only in those two fields: the server's `name`, the protocol versions the reply lists and every other key stay Exact, and a version-shaped string anywhere else is not touched."
    },
    {
      "id": "baseline-stamp-iris-version",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9]+(?:\\.[0-9]+)*(?:[.+-][0-9A-Za-z.+-]+)?$",
      "replace": "<version>",
      "fields": ["files.*.json.environment.iris_version"],
      "decision": "C-19",
      "row": "P8-40",
      "reason": "A baseline's stamp file (`<dir>/baselines/NAME.json`, read by a case's `files.must` of kind `json`) records the build that wrote it in `environment.iris_version`: the frozen Python's `0.3.0.dev0` in the golden, this build's own version in a replay, which C-19 lets differ. Only that one value of a stamp file is masked, to `<version>`, and only when it is shaped like a version (digits and dots, with a pre-release or build suffix): the file, the rest of the `environment` object (`applied`, `dpr`, `os`, `swiftshader`, `viewport`, `device`, `browser_build`), `bytes`, `name` and the key sets stay Exact, and a version-shaped string anywhere else is not touched."
    },
    {
      "id": "baseline-stamp-browser-build",
      "kind": "recorded-null-vs-string",
      "fields": ["files.*.json.environment.browser_build"],
      "up": 2,
      "object_keys": ["bytes", "environment", "name"],
      "decision": "D-13",
      "row": "P8-40",
      "reason": "The frozen Python stamps `environment.browser_build` as `null` in EVERY baseline stamp file (its `Browser` has no `binary` attribute, a Python defect), and this port stamps the path of the browser it launched, a real check the Python never had: D-13 (its confirmed extension, 2026-12-04) skips a Python stamp's `null` build at the compare, and this entry is the same fact for the replay of a case that reads the file. It forgives ONE shape and nothing else: the golden holds `null` and the replay holds a NON-EMPTY string, at `environment.browser_build` of a file whose object holds exactly the keys `bytes`, `environment` and `name` (a baseline stamp file) and nowhere else. A replay `null` against a golden `null` is equal as before; a replay `null`, an empty string or a non-string against a golden `null`, any golden string against a different replay string, and every other key of the stamp (`iris_version` is masked by its own entry) stay Exact."
    },
    {
      "id": "flow-header-iris-version",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "^[0-9]+(?:\\.[0-9]+)*(?:[.+-][0-9A-Za-z.+-]+)?$",
      "replace": "<version>",
      "fields": ["messages[*].payload.header.iris_version", "files.*.json.header.iris_version"],
      "decision": "C-19",
      "row": "P8-40",
      "reason": "A saved flow's header records the build that wrote it in `iris_version`: the `saved` answer of `iris_flow` carries the header (`messages[*].payload.header`) and the flow file a case reads carries it again (`files.*.json.header`). The frozen Python's `0.3.0.dev0` is in the golden and this build's own version in a replay, which C-19 lets differ. Only that one value is masked, to `<version>`, and only when it is shaped like a version (digits and dots, with a pre-release or build suffix): the rest of the header (`browser_build`, `device`, `dpr`, `network_policy`, `profile`, `route`, `swiftshader`, `viewport`), the steps and the key sets stay Exact, and a version-shaped string anywhere else is not touched."
    },
    {
      "id": "mcp-ping-wait",
      "kind": "rule",
      "rule": "range",
      "fields": ["messages[*].elapsed_s"],
      "when": {"path": "messages[*].method", "equals": "ping"},
      "decision": "C-20",
      "row": "P8-07",
      "reason": "A ping waits behind a long call only because the Python server answers one call at a time."
    },
    {
      "id": "not-text-spelling",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "not-text:[A-Za-z_][A-Za-z0-9_.]*",
      "replace": "not-text:<type>",
      "fields": ["stdout.reason", "messages[*].result.content[*].text", "messages[*].payload.reason"],
      "decision": "C-22",
      "row": "P8-07",
      "reason": "The not-text:<type> spelling is built from type(v).__name__, a Python type name."
    },
    {
      "id": "film-gaps-no-frames-class",
      "kind": "list-class",
      "fields": ["**.film_gaps"],
      "where": {"why": "no-frames"},
      "timing_keys": ["t0", "t1"],
      "max_rows": 96,
      "min_row_seconds": 1.0,
      "slack_s": 0.002,
      "seconds_key": "seconds",
      "overlap_whys": ["idle", "overflow", "server-busy"],
      "decision": "D-4",
      "row": "P8-10",
      "reason": "D-4 puts a count that is built from when frames arrive in a range bounded by its cause. A `no-frames` gap is a stretch of at least FILM_GAP_MIN_SECONDS (1.0 s, `timeline_schema`) in which the compositor decoded no frame (`timeline_film.film_gaps`: the dark stretches between decoded frames, plus the tail, less every stretch a shield, dialog, tab switch, viewport or card covers). Whether one stall is one gap or two, and whether the tail of a page that stood still is long enough to be one, depends on the box's load: 3 and 4, 2 and 3, 1 and 2 (and 3 and 2) were measured on runs of ONE case, and every loaded full replay found one more case. The bounds are the documented ones, never a recording: the list holds at most `timeline_schema.FILM_GAPS_MAX` (96) page gaps in all, so the class holds at most 96 minus the other gaps; its rows are ordered and apart and each at least 1.0 s (less 0.002 s of the 3-place rounding), inside the film, so there are at most `film.seconds` over about one second of them; the case's own ranges on `t0` and `t1` bound the times. A class row carries no key but its two times and `why`, so an unknown field reads different. The page gaps (every kind but `idle`, `overflow` and `server-busy`, which may overlap them: `timeline_schema.CALL_GAP_WHYS`, `BUSY_GAP_WHYS`) must be in time order and apart from the one before, on each side, as `timeline_schema._check_film_gaps` holds them (`runs backwards in time`, `overlaps the gap before it`; the oracle takes every covered stretch out of a dark stretch and sorts by time, `timeline_film.film_gaps`): a `no-frames` row that overlaps a shield or a tab switch, or sits on the wrong side of one in time, reads different. Position is read from TIME, never from the list index: a `no-frames` gap's stretch is how many of the other page gaps begin before it. It may split, appear or go, but when the golden has one in a stretch the actual lacks AND the actual has one in a stretch the golden lacks it MOVED across a gap that is not one, and that reads different. NOTHING ELSE IN THE LIST IS RELAXED: the gaps of every other kind (`shield`, `tab-switch` with its `n` and `switch.target`, `dialog`, `viewport`, `card`, `idle`, `overflow`) are compared exactly, in order and field by field (their `t0` and `t1` are the take-measure ranges, as before), so a missing, extra or reordered `tab-switch` or `shield` reads different. `server-busy` rows are dropped first (`server-busy-marks`). The class is selected on `why`, which is not an Exact field, and the loader refuses a selector on one."
    },
    {
      "id": "server-busy-marks",
      "kind": "normaliser",
      "op": "drop-rows",
      "where": {"why": "server-busy"},
      "fields": ["**.gaps", "**.film_gaps"],
      "decision": "C-20",
      "row": "P8-07",
      "reason": "server-busy marks exist only because the Python server answers one call at a time."
    },
    {
      "id": "downloads-dir-in-opened-reason",
      "kind": "normaliser",
      "op": "mask-regex",
      "pattern": "(?<=downloads are SAVED \\(opted in\\) into ).+?(?=, at most )",
      "replace": "<dir>",
      "fields": [
        "stdout.reason"
      ],
      "decision": "D-4",
      "row": "P8-37",
      "reason": "D-4 puts temp and artifact paths in Bound: a session opened with --allow-downloads says in its reason where it saves (`into <artifact dir>/downloads`), and the artifact directory is named for the browser's pid, new on every run. Only the path between `into ` and `, at most ` is masked, only in `stdout.reason`; the sentence, the cap and the file count stay Exact, and the `downloads.dir` field beside it is bound."
    }
  ]
}
```
