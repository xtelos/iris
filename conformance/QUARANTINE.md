# Quarantine

SPEC standing rule 6: a flaky contract row is quarantined BY NAME and COUNTED, never retried into a pass and never normalised
into one. This file is the only list the harness reads (`conformance/harness/schema.py`: `load_quarantine`); P8-14 commits the
final list with a count and a reason per row.

What quarantine does (`suite.run_suite(..., quarantine=)`, `python3 -m conformance.harness replay`):

- A quarantined case still RUNS on every replay and its result is printed in a block of its own (`QUAR-EQUAL`, `QUAR-DIFFERENT`,
  `QUAR-FAILED`), with the difference, and a `quarantined:` line in the summary.
- It is never counted: not in `equal`, `different`, `failed`, `stamps` or `by_owner`. A porting row's "all equal, all stamped
  rust" is read from those totals, so a quarantined case can never help a row reach it.
- A quarantined case that DIFFERS does not fail the run (that is the point), but only at the paths its entry names in `fields`: a
  difference anywhere else is not the flake and fails the run (`NOT COVERED BY THE QUARANTINE` is printed under the case). A run
  failure still fails it, except a code the entry lists in `codes`, which can only be one of `schema.QUARANTINABLE_CODES`
  (`film-colour-missing`: a control that saw nothing; a leak, a containment break or a shown colour can never be quarantined).
- A run whose every selected case is quarantined is a failure (`only-quarantined`): it counted nothing.
- A recording is never quarantined.

What the loader refuses (each has a control in `tests/test_conformance_harness.py`): an entry with no `fields`, evidence or reason (or
one under 20 characters of either), an unknown key, a repeated id, a malformed row, an entry naming a case that does not exist, and a field that
covers a whole answer (`messages**`, `stdout.**`, `messages[*]`, a bare `payload`: a quarantine names the field that flakes, not the case).
The bare top-level `exit` loads only spelled exactly (P8-14): it is the one exit code of a CLI answer, a scalar.
An unlisted case cannot be skipped: there is no flag, no environment variable and no default list.

Do not quarantine pre-emptively. An entry needs a MEASURED flake: the run, the case and the two values it read. It is not a place to
park a row that is slow or hard, and it is not a way to avoid hardening the case (an Exact field a case could bound by a documented
constant is bounded; this list is for a field that moves between two verdicts or two states by load, where no bound exists).

**The list P8-14 committed: 18 entries, each with a count of N (17 measured over the soak below, plus `st-twin-no-baseline`).** The soak (2026-11-18, a fresh `bin/sweep-copy` of the committed tree,
`PYTHONDONTWRITEBYTECODE=1`, one replay at a time) ran 49 full replays of the 1438 cases that share these 17 goldens: 20 at `--workers 6` on the
commit before the last rule change, 20 at `--workers 6` on the final tree (595 s each, 1421 equal and 17 quarantined every time, with the 17-entry list) and 9 at `--workers 1`
on the final tree (3200 to 3300 s each). Each entry's `evidence` ends with its own count. Five entries differed (the three `bt-vp-*` dialog-on-resize
cases 11 (`batch-answer`), 9 (`close-with-a-stale-override`) and 6 (`dialog-defers-the-clear`) of 49, `bt-ls5-key-b-navigates-by-location` 2,
`st-pair-29-no-baseline` 1), and the other 12 never differed in the 49: those were measured under CPU burners, so they stay until the coordinator
re-measures them loaded. Five entries LEFT this
file in P8-14, because a bound from a documented constant exists: `bt-wt-ready-met`, `bt-wt-ready-text-met`, `bt-wt-ready-text-unmet`,
`bt-wt-mcp-ready-flag-is-not-injectable` and `bt-wt-mcp-ready-object` (`ready.polls` is `range-ready-polls`, `presence.FIRST_POLL`; the same polls in the
reason are `ready-timeout-polls-in-reason`; the unmet 0.5 s wait read 5 polls where the recording read 4 in 19 of 20 replays and the 5 s wait read 14
against 13 in 20 of 20, so they were no flake but a recording a poll short). An 18th entry joined after those runs: `st-twin-no-baseline` read
`pass` and exit 0 where the golden holds `unverified:no-baseline` and exit 1 (1 of 9 at `--workers 1`, 5 of 300 shots alone, 1.7 percent, no load needed).
Its verdict and exit code flip together, so the coordinator ruled (P8-14) that the bare top-level `exit`, spelled exactly with no wildcard, is a field a
quarantine may name: it is one CLI answer's exit code, the scalar the loader's docstring already allowed as a concrete path, and every wildcard that
reaches it (`exit*`, `e*t`) is still refused. The runs above used the 17-entry list. The row's Done-when (20 consecutive equal replays at `--workers 6`
and 20 at `--workers 1`) was judged on a fresh run over the tree with this 18-entry list (2026-11-20, one `bin/sweep-copy` of `7a2596d3`,
`PYTHONDONTWRITEBYTECODE=1`, one replay at a time, started when the box read quiet: loadavg 0.69, cpu `some avg10` 0.00): 40 of 40 replays equal,
each `selected=1438 ran=1438 equal=1420 different=0 failed=0 quarantined=18 real_browser=997 stand_in=16`. At `--workers 6`, 20 consecutive, 625 to
737 s each by the driver's clock (572.6 to 673.2 s by the harness's `wall=`), loadavg 0.69 to 31.19 from other work; at `--workers 1`, 20
consecutive, 3161 to 3401 s each (3079.0 to 3161.3 s by the harness), loadavg 0.70 to 4.45.

**One entry joined on 2026-12-12, by the owner's ruling under D-12 (22 entries now): `st-cli-cut-ok-audio-ramp`, whose Rust cut declines an audio move the frozen Python always makes when the box did not
present steadily.** It names six fields of the one resync row and the error beside it, and since 2026-12-28 the decoded length of the calibration tone (`st-cli-cut-ok-audio-plain` still holds that one exactly); the quiet-box claim is the Rust test its reason names.

**Three entries joined on 2026-12-06, by the owner's ruling under standing rule 6 (so the list is 21 entries: P8-14's 18 plus these three, each named in its
`row` as P8-46, the owner of the cases).** They are P8-46 live-take cases that read one count off by one inside full gates and nowhere else: the frozen Python,
replaying its own goldens (no Rust involved), read `messages[9].payload.camera.spool.strikes` as 1 for 0 in `bt-lsr-shape-export-key-default`,
`messages[9].payload.pump.deferral.events_replayed` as 6 for 5 in `bt-lsr-shape-nickname-default` and `messages[12].payload.pump.deferral.events_replayed` as 6 for 5 in
`bt-ls4-name-changes-after-typing` (two different gate runs between them). Each entry names that one field and no other. Replayed alone the first two were equal 8 of 8 on
`c10-teardown-identity` and 8 of 8 on main `9091347e`; the sibling check `tests.test_live_pump.TestEveryEndStopsTheScreencast` sees one trailing event after the
stop in 1 of 10 runs on main and in 0 of 10 on that branch. The P8-49 Done-when ("a subset of P8-14's") reads as P8-14's list plus these three.

Entry fields: `id` (the case), `fields` (the field paths that flake, with `[*]` and `*` as in a case's `expect`), `codes` (optional: the
run-failure codes covered), `evidence` (the run and the values), `reason` (why it moves), `row` (the row that added the entry).

```json quarantine
{
 "format": 1,
 "entries": [
  {
   "id": "st-twin-no-baseline",
   "fields": [
    "exit",
    "stdout.arm",
    "stdout.reason",
    "stdout.verdict"
   ],
   "evidence": "P8-14 soak, 2026-11-18, 1-worker replay 9 of 20 of all 1438 cases (loadavg 1.26 at the start, quiet box, 3115.9 s): exit read 0 where the golden holds 1, stdout.verdict read 'pass' where the golden holds 'unverified', stdout.arm read null where the golden holds 'unverified:no-baseline', and stdout.reason read 'rendered, console clean, survived bounce' where the golden's says the first mount never held still, so iris has no baseline (the four differing paths of the run, all one answer; the only difference of that replay; the case took 3.1 s). Alone, 300 shots of the case's own argv at a served copy of its page on a quiet box read unverified:no-baseline 295 times and pass 5 times (about 1.7 percent per shot, no load needed). The sibling `st-pair-29-no-baseline` (same first-mount page, entry below) read its own verdict flip once in the first 6-worker replay of the same row.",
   "reason": "the page churns on its first mount of a browser session (a sessionStorage flag, random text and timer steps from Math.random) and `--bounce` reloads it; whether the settle watch sees the first mount hold still before its budget ends is decided by where the page's own random ticks fall against the screencast's frames, so the same page answers unverified:no-baseline or pass (survived the bounce). Each is a different verdict and exit code, so no bound exists and the case is quarantined, not relaxed. The mechanism is an inference from the answers; the frames were not traced. A `pass` on a page whose first mount churned is the one answer a reader should look at again: it is raised for P8-30, the owner of the verb, not decided here.",
   "row": "P8-14"
  },
  {
   "id": "sec-num-mcp-snap",
   "fields": [
    "messages[8].payload.arm",
    "messages[8].payload.bytes",
    "messages[8].payload.out",
    "messages[8].payload.reason",
    "messages[8].payload.state",
    "messages[8].payload.viewport.capture",
    "messages[8].payload.viewport.settle.looks",
    "messages[8].payload.viewport.settle.reason",
    "messages[8].payload.viewport.settled"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 1 of 8 on 2026-11-15: messages[8].payload.state read 'unverified:unsettled' where the golden holds 'snapped' (the page did not hold still at dpr 1.5 within the 3.0s budget; the nine differing paths are the fields of that one answer, listed in `fields`); batch 2's single 24-burner full replay read the same difference; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "snap at dpr 1.5 waits for the page to hold still inside a 3.0 s settle budget; a settle sampler that does not get the CPU answers unverified:unsettled, an honest not-pass and a verdict change, and no bound exists for a verdict (a widened rule would equate a pass with a not-pass)",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-switch-while-dialog-held",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 2 of 8 on 2026-11-15: messages[3].payload.opened_pages[0].title read '127.0.0.1:$FIXTURE_PORT/tab.html?n=2' (the url) where the golden holds 'Tab 2'; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-three-tabs",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 3 of 8 on 2026-11-15: messages[2].payload.opened_pages[0].title read null where the golden holds 'Tab 1'; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-close-current-returns-to-opener",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 4 of 8 on 2026-11-15: messages[3].payload.opened_pages[0].title read null where the golden holds 'Tab 2'; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-close-no-opener",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 4 of 8 on 2026-11-15: messages[2].payload.opened_pages[0].title read '127.0.0.1:$FIXTURE_PORT/tab.html?n=1' (the url) where the golden holds 'Tab 1'; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-switch-act-stale",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "replay of the 46 popup-server cases plus sec-num-mcp-snap (--id list) under 32 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), run 8 of 8 on 2026-11-15: messages[4].payload.opened_pages[0].title read '127.0.0.1:$FIXTURE_PORT/tab.html?n=2' (the url) where the golden holds 'Tab 2'; the other 7 of those 8 load runs, 3 quiet full replays of the 502 cases (206.8 s, 226.4 s, 210.5 s, all equal) and one 24-burner full replay of the 502 (325.1 s, all equal) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "bt-tab-flow-header-viewport",
   "fields": [
    "messages[*].payload.opened_pages[*].title"
   ],
   "evidence": "run 2 of 3 of `python3 -m unittest tests.test_conformance_replay` on 2026-11-15, on a box under other load, at loadavg about 28 on 16 CPUs (no burners of mine): messages[3].payload.opened_pages[0].title read null where the golden holds 'Tab 5' (the only difference); runs 1 and 3 of those 3 and the 8 burner runs above read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one.",
   "row": "P8-10"
  },
  {
   "id": "sec-film-live-control-plain-field",
   "fields": [
    "files.film.colours.magenta.met"
   ],
   "codes": [
    "film-colour-missing"
   ],
   "evidence": "run 1 of 3 of `python3 -m unittest tests.test_conformance_replay` on 2026-11-15, on a box under other load, at loadavg about 28 on 16 CPUs (no burners of mine): files.film.colours.magenta.met read false where the golden holds true, so `film-colour-missing` fired (the only difference); runs 2 and 3 of those 3 and the 8 burner runs above (this case was not in their --id list) read it equal P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "This is the CONTROL of a credential film test: a live take of a plain field must show the planted magenta so that the password field's zero count proves something. A take starved of CPU can encode no frame that shows it. The guard says the control saw nothing (not a leak); the password field's own case is not quarantined and still fails on a colour that is shown.",
   "row": "P8-10"
  },
  {
   "id": "bt-vp-dialog-defers-the-clear",
   "fields": [
    "messages[2].payload.arm",
    "messages[2].payload.reason",
    "messages[2].payload.state",
    "messages[2].payload.viewport.applied",
    "messages[2].payload.viewport.error",
    "messages[2].payload.viewport.read",
    "messages[2].payload.viewport.read_back",
    "messages[2].payload.viewport.reason",
    "messages[2].payload.viewport.settle",
    "messages[2].payload.viewport.settled",
    "messages[2].payload.viewport.will_retry",
    "files.c.width",
    "messages[4].payload.reason",
    "messages[5].payload.bytes"
   ],
   "evidence": "on 2026-11-16 (P8-10f), in a full 809-case replay under 24 CPU burners (loadavg 2.99 at start, burners killed by recorded pid, none left) the same race ended with the first snap's emulation command FAILED on the open dialog (viewport.applied false, will_retry false), so the page stayed at 1280 wide and the readings DOWNSTREAM of it moved too: files.c.width 1280 against the golden's 390, messages[4].payload.reason and messages[5].payload.bytes (the later snaps of the same session); the three full quiet replays of that day were equal. Earlier: replay of the three dialog-on-resize cases (--id list) and, before that, of the 19 bt-vp-* cases, under 24 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), 9 loaded runs on 2026-11-15: bt-vp-dialog-defers-the-clear differed in 3 of 9; the differing paths are messages[2].payload.state/arm/reason and the viewport.read/read_back/reason (and applied/error/will_retry in one run, settle/settled in one QUIET replay with no burners, loadavg about 1) of the FIRST snap, which read 'unverified:unsettled' where the golden holds 'unverified:viewport'; the golden was recorded twice on a quiet box with equal answers P8-14 soak, 2026-11-18, count: DIFFERED in 6 of 49 full replays of the 1438 cases (2 of 40 at --workers 6, 4 of 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work); every difference was messages[2].payload.state/arm moving from 'unverified:viewport' to 'unverified:unsettled' (with the read-back fields).",
   "reason": "a page that raises a confirm in its resize handler races iris's own read-back of the viewport: the same snap answers unverified:viewport (read back refused, a dialog open), unverified:unsettled (read back, the settle sampler then hit the dialog) or an emulation command that failed on the open dialog, by which side of the call the dialog landed on; the three are each an honest not-pass with a different arm, and no bound exists for a verdict (a widened rule would equate one not-pass with another and the test itself allows all three)",
   "row": "P8-10"
  },
  {
   "id": "bt-vp-batch-answer-then-click-at-session-size",
   "fields": [
    "messages[2].payload.arm",
    "messages[2].payload.reason",
    "messages[2].payload.state",
    "messages[2].payload.viewport.applied",
    "messages[2].payload.viewport.error",
    "messages[2].payload.viewport.read",
    "messages[2].payload.viewport.read_back",
    "messages[2].payload.viewport.reason",
    "messages[2].payload.viewport.settle",
    "messages[2].payload.viewport.settled",
    "messages[2].payload.viewport.will_retry",
    "messages[3].payload.steps[0].reason",
    "messages[3].payload.steps[1].dom_changed",
    "messages[4].payload.actual",
    "messages[4].payload.arm",
    "messages[4].payload.polls",
    "messages[4].payload.reason",
    "messages[4].payload.session_verdict",
    "messages[4].payload.state"
   ],
   "evidence": "replay of the three dialog-on-resize cases (--id list) and, before that, of the 19 bt-vp-* cases, under 24 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), 9 loaded runs on 2026-11-15: bt-vp-batch-answer-then-click-at-session-size differed in 7 of 9; the differing paths are messages[2].payload.state/arm/reason and the viewport.read/read_back/reason (and applied/error/will_retry in one run, settle/settled in one QUIET replay with no burners, loadavg about 1) of the FIRST snap, which read 'unverified:unsettled' where the golden holds 'unverified:viewport'; in one run the dialog answer's reason also lost 'the per-call viewport that dialog kept from being cleared was cleared before the next step' (the emulation command had failed on the dialog, so nothing was left to clear); the golden was recorded twice on a quiet box with equal answers; WIDENED 2026-11-16 (P8-10g) by the measured downstream fields of the SAME mechanism: in run 3 of 3 quiet full replays of the 937 cases (loadavg 4.68 at start, 404.0 s, runs 1 and 2 equal) the first answer's emulation command failed on the open dialog (`viewport.error` 'a dialog is open, so the browser would not answer the command', `applied` false, `will_retry` false), so the page stayed at its first size and the later answers of the script moved with it: messages[3].payload.steps[1].dom_changed and the whole of messages[4] (the text check's arm, state, reason, polls, actual and session verdict) differed; the run printed `-> FAIL` with `different=0 failed=0` (`NOT COVERED BY THE QUARANTINE`). The same failure of the emulation command is the one that widened `bt-vp-dialog-defers-the-clear`; the earlier 24-burner full replay of this batch read the first answer's fields only P8-14 soak, 2026-11-18, count: DIFFERED in 11 of 49 full replays of the 1438 cases (10 of 40 at --workers 6, 1 of 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work); every difference was the first snap's messages[2].payload.state/arm moving from 'unverified:viewport' to 'unverified:unsettled' (with the read-back fields); in one of the 6-worker runs the emulation command also failed on the open dialog and the downstream fields of messages[3] and messages[4] moved with it (all inside this entry's `fields`).",
   "reason": "a page that raises a confirm in its resize handler races iris's own read-back of the viewport: the same snap answers unverified:viewport (read back refused, a dialog open), unverified:unsettled (read back, the settle sampler then hit the dialog) or an emulation command that failed on the open dialog, by which side of the call the dialog landed on; the three are each an honest not-pass with a different arm, and no bound exists for a verdict (a widened rule would equate one not-pass with another and the test itself allows all three)",
   "row": "P8-10"
  },
  {
   "id": "bt-vp-close-with-a-stale-override",
   "fields": [
    "messages[2].payload.arm",
    "messages[2].payload.reason",
    "messages[2].payload.state",
    "messages[2].payload.viewport.applied",
    "messages[2].payload.viewport.error",
    "messages[2].payload.viewport.read",
    "messages[2].payload.viewport.read_back",
    "messages[2].payload.viewport.reason",
    "messages[2].payload.viewport.settle",
    "messages[2].payload.viewport.settled",
    "messages[2].payload.viewport.will_retry"
   ],
   "evidence": "replay of the three dialog-on-resize cases (--id list) and, before that, of the 19 bt-vp-* cases, under 24 CPU burners on 16 CPUs (burners started and killed by recorded pid, none left), 9 loaded runs on 2026-11-15: bt-vp-close-with-a-stale-override differed in 1 of 9; the differing paths are messages[2].payload.state/arm/reason and the viewport.read/read_back/reason (and applied/error/will_retry in one run, settle/settled in one QUIET replay with no burners, loadavg about 1) of the FIRST snap, which read 'unverified:unsettled' where the golden holds 'unverified:viewport'; the golden was recorded twice on a quiet box with equal answers P8-14 soak, 2026-11-18, count: DIFFERED in 9 of 49 full replays of the 1438 cases (7 of 40 at --workers 6, 2 of 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work); every difference was messages[2].payload.state/arm moving from 'unverified:viewport' to 'unverified:unsettled' (with the read-back fields).",
   "reason": "a page that raises a confirm in its resize handler races iris's own read-back of the viewport: the same snap answers unverified:viewport (read back refused, a dialog open), unverified:unsettled (read back, the settle sampler then hit the dialog) or an emulation command that failed on the open dialog, by which side of the call the dialog landed on; the three are each an honest not-pass with a different arm, and no bound exists for a verdict (a widened rule would equate one not-pass with another and the test itself allows all three)",
   "row": "P8-10"
  },
  {
   "id": "bt-ls5-key-b-navigates-by-location",
   "fields": [
    "messages[11].payload.actionable.ref.backend_node_id",
    "messages[11].payload.ref.backend_node_id"
   ],
   "evidence": "review round 1 fixes, 2026-11-16, `python3 -m unittest tests.test_conformance_replay` (loadavg 9.8 rising to 18.7, box under other work, no burners of mine): backend_node_id (bind), reported then at the group's first occurrence (messages[5]; since review round 2 a bind difference is reported where the two patterns first part, here occurrence 4 = messages[11].payload.actionable.ref.backend_node_id): bound value 'node' recurs differently, golden pattern [0, 0, 1, 1, 1, 1], actual pattern [0, 0, 1, 1, 2, 2] (the only difference); equal in the other runs of that round (three clean full replays of the 962, loadavg 6.8 to 15.6) and in every run of the batch that recorded the golden P8-14 soak, 2026-11-18, count: DIFFERED in 2 of 49 full replays of the 1438 cases (2 of 40 at --workers 6, 0 of 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work); both differences were the `backend_node_id` bind of messages[11].payload.actionable.ref (a recurrence pattern, not a value), the two first-seen runs of the final tree, both at --workers 6.",
   "reason": "the case binds the backend node ids the refs carry and compares only how they recur (equal ids stay equal, different ids stay different); a navigation that Chrome finishes a moment earlier or later decides whether the page's node is re-created between two readings, so two readings that held one id in the golden hold two in the actual. No range or bind rule can hold a recurrence pattern that moves, and a Chrome node id is not a value iris states. Only the node ids of the two readings in messages[11] (after the navigation) are forgiven: a bind difference is reported at the first occurrence where the golden's and the replay's recurrence patterns part, so a pattern that parts earlier (a `ref` and an `actionable.ref` of one answer naming different nodes, or messages[5] against messages[7]) is at a path this entry does not name and fails the run",
   "row": "P8-10"
  },
  {
   "id": "bt-ls5-switch-is-followed-into-one-film",
   "fields": [
    "messages[11].payload.nodes[0].backend_node_id",
    "messages[11].payload.nodes[1].backend_node_id"
   ],
   "evidence": "P8-11 follow-up, 2026-11-16, full replay 1 of 2 at --workers 6 of all 974 cases (loadavg 10.2 at the start, box under other work, no burners of mine): backend_node_id (bind) at messages[11].payload.nodes[1] reported 'bound value node recurs differently (first at occurrence 7 of 10)': golden pattern [0, 1, 2, 3, 0, 0, 4, 0, 5, 6], actual pattern [0, 1, 2, 3, 0, 0, 4, 5, 6, 7] (the only difference of the run; the node a later reading saw as an old one was a fresh one). Replayed alone straight after, 4 of 4 equal (loadavg 6.8 to 8.1), and equal in full replay 2 of the same hour (452.9 s, 957 equal). WIDENED by one field, P8-12 batch 1, 2026-11-17, full replay of all 1041 cases at --workers 6 under 24 CPU burners (started and killed by recorded pid, loadavg 30 at the end, /tmp/p8-12-replay-load.log): the same bind at messages[11].payload.nodes[0].backend_node_id read 'recurs differently', golden pattern [0, 1, 2, 3, 0, 0, 4, 0, 5, 6], actual pattern [0, 1, 2, 3, 0, 0, 0, 1, 2, 3] (the only difference of that run); equal in the quiet full replay of the same session (1041 ran, 1021 equal, loadavg 0.7). Chrome's node-id recurrence moves with load for the whole group of readings in messages[11], not only the second node. P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "the case binds the backend node ids the refs carry and compares only how they recur (equal ids stay equal, different ids stay different). In the golden the id the textbox of b.html carries at this occurrence equals the id the Open B link of a.html carried earlier: two different documents and roles, a node id SHARED BY CHANCE between a.html and b.html, not one node seen twice. Whether such a collision happens on a run (the actual run read the textbox as a fresh id) was not traced to its cause; it appeared once under a busy box and was equal 4 of 4 alone, so it is treated as load-dependent, which is an inference. C-18 allows a bind to be no looser than recurrence and a collision is not a bound a documented constant can give, so the field is quarantined, not relaxed. The bind itself compares collisions across two documents: raised for the P8-46 owner.",
   "row": "P8-11"
  },
  {
   "id": "bt-vp-reactive-150ms-is-settled",
   "fields": [
    "messages[6].payload.viewport.settle.changes"
   ],
   "evidence": "P8-11 round 2, 2026-11-16, full replay 1 of 2 at --workers 6 of all 974 cases, quiet by my reading (loadavg 19.3 at the start, the decay of my own just-killed burners, 5 to 8 while it ran, other work on the box): messages[6].payload.viewport.settle.changes (exact) read 1 where the golden holds 0 (the only difference of the run). Replayed alone straight after, 4 of 4 equal (loadavg 3.4); equal in run 2 of the same hour (956 equal) and in the 24-burner full replay of the same hour. P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "a page that repaints 150 ms after a resize is watched by the settle sampler for a quarter of the 3.0 s budget; `settle.changes` counts the looks whose picture differed from the one before, so it reads 1 when the sampler's first look came before the repaint and 0 when it came after, which moves with the CPU the sampler gets. The verdict (`settled: true`) is the same either way and the count has no bound a documented constant gives (0 and 1 are both a settled page), so the field is quarantined, not relaxed.",
   "row": "P8-11"
  },
  {
   "id": "bt-ls5-key-b-no-navigation-control",
   "fields": [
    "messages[7].payload.opened_pages[0].title"
   ],
   "evidence": "P8-11 round 2, 2026-11-16, full replay of all 974 cases at --workers 6 under 24 CPU burners (started and killed by recorded pid, none left; loadavg 17.2 at the start, 29.3 at the end): messages[7].payload.opened_pages[0].title (exact) read '127.0.0.1:$FIXTURE_PORT/k/b.html' (the url) where the golden holds 'K B' (the only difference of the run). Equal in the quiet full replays of the same hour. P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "An act that opens a popup reports opened_pages[*].title as the document's title, null, or the url, by whether Chrome had parsed the new document when the act read it; C-18 forbids relaxing a null (a null is Exact in any field), so there is no rule for it, and iris stating no title before the load event would be a P8-37 ruling, not a harness one. The same race the three bt-tab-* entries above are quarantined for.",
   "row": "P8-11"
  },
  {
   "id": "bt-dl-seventeenth-refused",
   "fields": [
    "messages[18].payload.download.downloaded.bytes",
    "messages[18].payload.download.downloads[0].bytes"
   ],
   "evidence": "P8-12 batch 3, 2026-11-17, full replay of all 1112 cases at --workers 6 under 24 CPU burners (started and killed by recorded pid, loadavg 45 at the end, /tmp/p8c-replay-load.log): download.downloaded.bytes and download.downloads[0].bytes at messages[18].payload both read 100 where the golden holds 0 (exact; the only two differences of that case, which was equal in the quiet full replay of the same session: 1113 ran, 1090 equal, loadavg 1.8, and equal in every earlier quiet replay of batch 1 and 2). The arm (refused-too-many), the count and the name stayed equal. Run alone under 24 burners (loadavg 7.5 after a 20 s ramp), the case was equal 6 of 6 (P8-12 batch 4, 2026-11-17): the race needs the load of a whole replay (6 workers plus 24 burners), not of burners only. P8-14 soak, 2026-11-18, count: DIFFERED in 0 of 49 full replays of the 1438 cases (40 at --workers 6, 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work): never in the quiet soak, so the entry stands on the loaded measurement above and is a candidate for the coordinator to retire only after a loaded re-measurement.",
   "reason": "the 17th download of a session is refused as too many (the arm stays exact), but Chrome may already have received the response body when iris cancels the download: the bytes the refused entry reports are the bytes Chrome had counted at the instant of the cancel, 0 on a quiet box and 100 (the whole body) when the cancel loses the race on a loaded one. No documented constant bounds it (the range is 0 to the body length, which is a property of the fixture, not of the contract) and the verdict does not depend on it, so the two byte fields are quarantined and the arm is not. This is an inference from the two readings; the cancel's timing was not traced.",
   "row": "P8-12"
  },
  {
   "id": "st-pair-29-no-baseline",
   "fields": [
    "stdout.arm",
    "stdout.reason",
    "stdout.verdict"
   ],
   "evidence": "P8-14 soak, 2026-11-18, measurement replay 1 of all 1438 cases at --workers 6 (loadavg 0.67 at the start, no other work on the box, 576.5 s): stdout.verdict read 'unverifiable:hover' where the golden holds 'unverified', stdout.arm read 'unverifiable:hover' where the golden holds 'unverified:no-baseline', and stdout.reason said iris hovered 0 selectors and 1 remained unseen (the hover arm's reason) where the golden's says the first mount never held still, so iris has no baseline (the three differing paths of the run, all one answer; the only difference of that replay). P8-14 soak, 2026-11-18, count: DIFFERED in 1 of 49 full replays of the 1438 cases (1 of 40 at --workers 6, 0 of 9 at --workers 1; no burners of mine, loadavg 1 to 10 from other work); the one difference in the 49 was verdict/arm/reason ('unverified:no-baseline' to 'unverifiable:hover') in a 6-worker run of the previous commit; the measurement replay that opened the entry makes it 2 of 50. Run alone, 2 cases for 150 rounds with `replay --id`, the pair read 3 differences in 300 case-runs between this case and `st-twin-no-baseline` (about 1 percent, quiet box): the flake is not load.",
   "reason": "the page animates only on its FIRST mount of a browser session (a sessionStorage flag) and `--bounce` reloads it; which mount iris judges as the first, and whether the first mount's churn is seen before the settle budget ends, moves with the CPU the browser gets, so the same page answers unverified:no-baseline (the missing baseline, the higher arm of pair 29) or unverifiable:hover (the lower arm the page also carries). Each is an honest not-pass and a different verdict and arm, and no bound exists for a verdict, so the fields are quarantined, not relaxed. The mechanism is an inference from the two answers; the mount order was not traced.",
   "row": "P8-14"
  },
  {
   "id": "bt-lsr-shape-export-key-default",
   "fields": [
    "messages[9].payload.camera.spool.strikes"
   ],
   "evidence": "The owner's ruling of 2026-12-06 under SPEC standing rule 6. A bin/gate run (full legs, the box loaded by the gate's own workers) read messages[9].payload.camera.spool.strikes as 1 where the golden holds 0. It differs only inside full gates (two different runs flaked, this case in one of them), against the FROZEN PYTHON replaying its own golden, so no Rust is involved. Replayed alone it was equal 8 of 8 on branch c10-teardown-identity and 8 of 8 on main 9091347e. The goldens are byte-identical to main's. The sibling check `tests.test_live_pump.TestEveryEndStopsTheScreencast` sees one trailing screencast event after the stop in 1 of 10 runs on main and in 0 of 10 on this branch.",
   "reason": "the spool counts a strike when a service of it between two calls finds the compositor slower than `live_film.IDLE_CALL_S` (0.25 s); whether the compositor answers inside that bound is the CPU the page and Chrome get, so the count is 0 on a quiet box and 1 when one service ran slow. A single strike is not the stop's verdict (three leave the rest to the write-out). The verdict, the state and every other field of the stop answer are not named by this entry and stay exact. This is an inference from the two readings and the sibling check; the event's arrival was not traced. Added by the owner's ruling, 2026-12-06, so the quarantine list is P8-14's 18 plus these three; it is raised for the P8-46 owner to decide whether the count can be bounded.",
   "row": "P8-46"
  },
  {
   "id": "bt-lsr-shape-nickname-default",
   "fields": [
    "messages[9].payload.pump.deferral.events_replayed"
   ],
   "evidence": "The owner's ruling of 2026-12-06 under SPEC standing rule 6. A bin/gate run (full legs, the box loaded by the gate's own workers) read messages[9].payload.pump.deferral.events_replayed as 6 where the golden holds 5. It differs only inside full gates (two different runs flaked, this case in one of them), against the FROZEN PYTHON replaying its own golden, so no Rust is involved. Replayed alone it was equal 8 of 8 on branch c10-teardown-identity and 8 of 8 on main 9091347e. The goldens are byte-identical to main's. The sibling check `tests.test_live_pump.TestEveryEndStopsTheScreencast` sees one trailing screencast event after the stop in 1 of 10 runs on main and in 0 of 10 on this branch.",
   "reason": "`pump.deferral.events_replayed` counts the screencast events Browser handed back to an ordinary reader after holding them while a call ran; whether one more event reaches the connection before the stop answer is Chrome's own timing, so it reads 5 on a quiet box and 6 when one more event arrived in time. The sibling check names that trailing event. The verdict, the state and every other field of the stop answer are not named by this entry and stay exact. This is an inference from the two readings and the sibling check; the event's arrival was not traced. Added by the owner's ruling, 2026-12-06, so the quarantine list is P8-14's 18 plus these three; it is raised for the P8-46 owner to decide whether the count can be bounded.",
   "row": "P8-46"
  },
  {
   "id": "bt-ls4-name-changes-after-typing",
   "fields": [
    "messages[12].payload.pump.deferral.events_replayed"
   ],
   "evidence": "The owner's ruling of 2026-12-06 under SPEC standing rule 6. A bin/gate run (full legs, the box loaded by the gate's own workers) read messages[12].payload.pump.deferral.events_replayed as 6 where the golden holds 5. It differs only inside full gates (two different runs flaked across the three cases of this ruling), against the FROZEN PYTHON replaying its own golden, so no Rust is involved. It was not replayed alone for this ruling (the 8 of 8 alone runs were taken for the other two cases); the same field of the same pump moved in `bt-lsr-shape-nickname-default`. The goldens are byte-identical to main's. The sibling check `tests.test_live_pump.TestEveryEndStopsTheScreencast` sees one trailing screencast event after the stop in 1 of 10 runs on main and in 0 of 10 on this branch.",
   "reason": "`pump.deferral.events_replayed` counts the screencast events Browser handed back to an ordinary reader after holding them while a call ran; whether one more event reaches the connection before the stop answer is Chrome's own timing, so it reads 5 on a quiet box and 6 when one more event arrived in time. The sibling check names that trailing event. The verdict, the state and every other field of the stop answer are not named by this entry and stay exact. This is an inference from the two readings and the sibling check; the event's arrival was not traced. Added by the owner's ruling, 2026-12-06, so the quarantine list is P8-14's 18 plus these three; it is raised for the P8-46 owner to decide whether the count can be bounded.",
   "row": "P8-46"
  },
  {
   "id": "st-cli-cut-ok-audio-ramp",
   "fields": [
    "files.sidecar.json.audio.calibration.decoded_seconds",
    "files.sidecar.json.audio.ramp_resync_error_s",
    "files.sidecar.json.audio.ramp_resyncs[0].applied",
    "files.sidecar.json.audio.ramp_resyncs[0].correction_s",
    "files.sidecar.json.audio.ramp_resyncs[0].held_error_s",
    "files.sidecar.json.audio.ramp_resyncs[0].passes",
    "files.sidecar.json.audio.ramp_resyncs[0].why"
   ],
   "evidence": "The owner's ruling of 2026-12-12 under SPEC D-12 and standing rule 6. Measured on the Rust front: equal 3 of 3 alone at load average 0.74 to 0.95; different alone once at 1.46 and once at 5.24 (window spreads 26 and 38 ms against the 25 ms gate), and different in the stage 6 replays at load 13 to 17 and at 9. Beside 16 busy processes on 2026-12-12 it was different 2 of 2: ramp_resyncs[0].applied false where the golden holds true, passes 0 for 1, correction_s and held_error_s null, why a sentence for null, ramp_resync_error_s null for 0.0235. The owner added calibration.decoded_seconds on 2026-12-28: a full gate read 0.82 where the golden holds 0.88 and failed on nothing else, and one run at a time the field differed in 1 of 8 runs on main (0.64) and in 1 of 8 on the branch that gate judged (0.82), whose diff did not touch the code that measures it.",
   "reason": "after a ramp the frozen Python always moves the audio; under D-12 the Rust moves it only when the frames and the audio clock it reads held steady, so on a box that did not present steadily it declines and says why, which is the ruled difference and not a defect. Which of the two a run gets is the CPU the browser had in one second, so no bound exists. The claim that a quiet box DOES apply the resync, within its reported error, is held by the quiet-box cut of `cut_audio_ramp_real.rs::one_recorded_take_is_cut_with_audio_on_a_quiet_box_beside_16_busy_processes_and_under_a_late_load` (the function `on_a_quiet_box_a_ramp_cut_applies_its_resync_and_the_measured_error_is_within_the_reported_one` it calls first; one take recorded once and cut three times since 2026-12-17), measured on the decoded film. One of the two runs beside 16 processes also read `target_lag_s` 0.5137, past the 0.5 s cap the case declares; the owner's rulings name these seven fields and not that one, so such a run still fails the replay.",
   "row": "P8-47"
  }
 ]
}
```
