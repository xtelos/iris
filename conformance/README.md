# conformance: the contract suite (P8-07)

The harness that decides parity for the Rust port: it replays recorded cases against the Rust binary and compares each answer with a golden, field by field. Stdlib Python, no browser needed for most cases.
The labels used below (D-4, C-16, standing rule 6, P8-13 and the like) are the numbers of rulings and work rows from the port's design record, which is not part of this repository. Each claim here stands on its own.
The frozen Python the goldens were first recorded from is gone; the two port-support changes it took (the last section) and the C-10 fixes (the third is the `--user-data-dir` check, below) are recorded there for the history.

    python3 -m conformance.harness check                       # load every case and the allowed-differences file
    python3 -m conformance.harness record --oracle rust --reviewed-by "<who, against what>" --id <new id>   # a NEW case's golden, run twice (see below)
    python3 -m conformance.harness replay --workers 6          # run each case against $IRIS_BIN, compare
    python3 -m conformance.harness replay --expect-native P8-22 --owner P8-22     # a porting row's check
    python3 -m conformance.harness census [--write [--retire ID --reason TEXT]]   # the case set against census.json

`$IRIS_BIN` selects the binary (default: the frozen Python, `bin/iris`, while the tree holds it; **with no `bin/iris` the default is a named refusal, `no-binary`, and `--front` is implied**: see "The harness with no Python tree" below). Selection: `--owner`, `--id`, `--no-browser`
(skip cases that need a real chrome: they are the browser-free lane of `bin/gate`'s replay), `--expect-cases N`. Exit 0 only when every
selected case ran and is equal (and, with `--expect-native`, stamped `rust`).

## The harness with no Python tree (the cutover)

The frozen Python (`iris/`, `bin/iris`, `tests/`) is no longer in the repository. The contract suite stays: it replays the committed goldens against the Rust binary, and runs with those three
ABSENT. Nothing under `iris/` changed to make this so; what changed is in `conformance/` only.

    cd rust && cargo build -p iris --features conformance           # the one build that has the seam doors (`conformance-seam`)
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-22 --owner P8-22 --workers 4
    IRIS_BIN=<conformance front> python3 -m unittest discover -s conformance/tests -t .       # the harness's own tests (they need a real binary for the driver ones)
    python3 -m unittest discover -s bin/tests -t .                                             # the gate's own tests (throwaway gates)

**How `bin/gate` replays (the cutover gate, D-24).** The gate does not call `python3 -m conformance.harness replay` once: it runs `bin/gate_replay.py`, which loads the same cases
and the same quarantine and calls `suite.run_suite` in lanes, against the conformance front the gate built into its own directory and COPIED OUT of the build tree (a conformance build
finds a checkout by walking up from its own path, and a worktree under another checkout would find that one). The replayed set is every case the harness loads (2135), less any id named in `conformance/contract/replay-excluded.json` with a written reason and the gate step that judges it
case for case (none today; the five families the old module skipped replay equal against the Rust front). The stamp's `of=` is the whole loaded set and `excluded=N` appears beside it when N is above 0. Lanes: `free` (no browser, 8 workers), `light` (a browser, 8 workers),
`heavy` (a browser and a real-time answer: a settle window, a film, a take, a popup, a learn budget, a tab, viewport or `ls` case, and every quarantined case; 4 workers), then the `serial`
lane alone, then the `sec-` rows that print a path (a golden naming `$TMP`) again under a TMPDIR eight levels deep (`--nightly`: every `sec-` row under a one-level and an eight-level TMPDIR).
Each lane is heaviest first (by `timeout_s`, a ceiling and not a cost). A lane changes WHEN a case runs, never how it is judged: the comparison is the harness's, a quarantined case runs and is
printed and counted nowhere, and a case that needs a browser or ffmpeg the box lacks is a named refusal (`replay-no-browser`, `replay-no-ffmpeg`), never a skip. The fast gate replays every
browser-free case and one browser case per (owner, tag, face) and calls itself sampled. `bin/tests/test_gate_replay.py` pins the lanes, the sample and the two replay floors to the case set.
The gate also runs the tests of this directory as a counted leg BESIDE the replay (`bin/gate_tooling.py`, `nice -n 10`, `tooling[...]` in the stamp): `python3 -m unittest discover -s conformance/tests -t .` less
`conformance.tests.test_conformance_replay` (which replays the committed cases through this suite, exactly what `bin/gate_replay.py` already does, so it would be the same cases twice), judged against an exact floor
(`TOOLING_CONF_FLOOR`; the fast gate runs the quick modules only, `FAST_TOOLING_CONF_FLOOR`), with `bin/tests` beside it (`TOOLING_BIN_FLOOR`, `FAST_TOOLING_BIN_FLOOR`). The counts are at the top of `bin/gate`.

**Every way `conformance/` read, imported or ran the frozen tree, and its fate.**

| Coupling | Where | Fate |
| --- | --- | --- |
| Fixture servers imported from `tests/` (`fixture_proc`, `tls_certs`, `device_`, `redirect_`, `nodoc_`, `popup_fixture`) | `harness/execute.py` | MOVED to `conformance/servers/` with their helpers (`pages_fixture`, `static_fixture`, `login_fixture`, `fixture_dump`, `fixture_life`, `device_pages`), byte for byte but the test base class that imports `iris`, which stays in `tests/`; `tests/<name>.py` re-exports (the same module object), so the frozen suite is unchanged |
| `install` seam cases copied `bin/` and `iris/` and edited `iris/*.py`, even through `--front` | `execute.install_copy` | A front replay copies and runs NO Python: an `edit` is the conformance variable (`execute.rust_seam_env`, a pure function of the edit's text, ONE variable per pair and every pair must map or be on `execute.SEAM_COMPOUND`: `seam-has-no-door`); a `remove` or `replace` is a synthetic checkout (`execute.rust_checkout`) made from `fixtures/served/` bodies; the Python copy path stays for `bin/iris` itself and dies with it |
| `IRIS_FRONT_PYTHON` was always `bin/iris` | `execute.run_case` | Named only for a synthetic checkout. A `--route-table` that would hand ANY argv to the Python, by any road, is refused `route-table-hands-to-python` (the build is asked, `IRIS_CONFORMANCE_RESOLVE`), so no run needs the tree |
| A credited `install.edit` was read against `iris/*.py` when a case loads | `schema.edit_kind_problem` | Pinned: `contract/install-edits.json` (written by `tools/pin_install_edits.py`, the last reader of the tree) holds the hash of each credited edit; without the tree a pinned edit loads, an unpinned one is refused |
| The default binary was `bin/iris` | `execute.bin_path` | `$IRIS_BIN`, else `bin/iris` while it exists; else the named refusal `no-binary` (also from `run_case`) |
| Recording ran the frozen Python as the only oracle | `suite.record_one`, `frozen_problem`, `tree_sha256`, `iris_version_of`, the `side` module run | Kept as the `--oracle frozen` path (reads `iris/` to hash it, runs `bin/iris`); inert without the tree. New: `--oracle rust` |
| `import tests` ran `tests/__init__.py` in the harness process (it sets `IRIS_BROWSER_SLOTS`, `IRIS_ARTIFACT_ROOT`, `XDG_*` there) | every `from tests.x import` | Gone with the import. A case's own env is built from nothing, so no answer read it (the owner replays are equal with and without) |
| Harness unit tests lived in `tests/` | `tests/test_conformance_harness.py` and others | MOVED to `conformance/tests/`; what reads the frozen tree stayed in `tests/` (classes at the end of the same re-export module) |
| Tools that import `iris` or `tests` | `conformance/tools/` (the generators and extractors) | **DELETED with the tree** when they imported the frozen modules and nothing surviving imported them: `bt_dialogs2`, `bt_live`, `bt_misc2`, `bt_misc4`, `bt_misc5`, `bt_misc6`, `bt_misc8`, `checks_contract`, `extract_contract`, `gen_front_cases`, `gen_mcp_tools`, `perform_golden_js_only`, `settle_contract`, `st32_p847_cut`, `st33_p847_cut_gif`, `st34_p847_cut_audio`, `st35_p848_media`, `st3_cut`, `st4_mcp`, `st4_seam`, `st_cut`, `st_p848c_size`, `verb_capture` (`gen_state_cases.BATCH2_GROUPS` lost the nine it listed). **KEPT** because `conformance/tests/` imports them (`boundary_tests`, `gen_boundary_cases`, `gen_clock_cases`, `gen_security_cases`, `gen_state_cases`, `coverage_report`, `coverage_reasons`, `restamp_goldens`), `state_doors_replay` (the Rust tests drive it), and the group modules they load (`bt_*`, `sec_*`, `st*`). The generators among them can no longer REGENERATE (`gen_state_cases --check` needs `iris/planted`, `gen_boundary_cases --check` and `verb_ledger` need `tests/`, `restamp_goldens` needs `bin/iris`, `coverage_report --check` needs `iris/ritual_judge.py`): the committed cases, goldens and ledgers are the data and are replayed as before, and a follow-up may delete the rest of the family with the harness tests that import it |

**The seam cases (50 with `install`).** A Rust replay reads none of the Python it used to be handed: all 50 replay `--front` equal, stamped `rust`, with the Python copy never run.
(a) the 43 `edit` cases (13 `cdp-rename`, 12 `constant`, 18 `forced`) replay as they are: the edit's text names the variable (`IRIS_CONFORMANCE_CDP_RENAME`, `_CONSTANT`, `_FORCED`,
`_HOLD_VIEWPORT_REPLY`) the conformance build reads. (b) the 6 `remove` cases and the 1 `replace` case are re-aimed at the conformance build's checkout door (`IRIS_FRONT_PYTHON`
names `<synthetic>/bin/iris`, a path never run, and the build derives its checkout from it). (c) none: no seam case can only run with the Python. A NEW seam case needs a
conformance variable the build already reads and an `install` block that names it by the same text; a case for a seam the build has no door for waits for that door (a Rust change).

**Recording a NEW case after the cutover (`record --oracle rust`).** The frozen Python is the oracle of every golden recorded before the cutover and of nothing recorded after:

    IRIS_BIN=<conformance front> python3 -m conformance.harness record --oracle rust --reviewed-by "<who read it, and against what>" --id <new id> [--front implied]

The rule is reviewed by hand. A Rust golden is a regression pin, not parity evidence: it says the Rust still answers what a person read and accepted, and a replay prints it apart
(`goldens: N from the frozen Python (parity), M recorded from the Rust front and read by hand (a regression pin, NOT parity)`); a porting row never quotes it as parity. The run is twice
(stable under the case's own rules, as ever), every run is stamped `rust` the right number of times (`golden-not-from-rust` otherwise), `--reviewed-by` is required and goes into the
golden's header (`recorded_with.reviewed_by`, `impl: "rust-reviewed"`; a replay refuses one with no sentence: `golden-unreviewed`), and a case that already has a golden is refused
(`golden-exists`): an existing golden, frozen or reviewed, is never overwritten by a record, so the parity set cannot be quietly rewritten from the binary under test. Deleting the golden first does not get round it: the ids whose golden the Python recorded are committed (`contract/frozen-goldens.json`, `tools/pin_frozen_goldens.py`) and a Rust record of one is refused (`golden-was-frozen`) unless `--replace-frozen` is given with `--reviewed-by`, which writes `replaces_frozen` into the header; replay refuses a rust-reviewed golden for such an id without it (`golden-replaced-frozen`), and every replay prints how many of its goldens are parity, how many are a pin, and how many of those replaced a frozen one. The case runs through a conformance build only (`not-a-conformance-build`) and a seam needs its door for EVERY pair of its edit (`seam-has-no-door`, `seam-pairs-collide`). **The frozen-id list cannot shrink quietly:** its count and a SHA-256 of the sorted ids are pinned in `test_cutover.TestAFrozenGoldenIsNotQuietlyReplacedByARustOne` (a `git archive` copy has no history to compare with), so deleting a golden AND its id turns a test red and the pin moves in a diff a reviewer reads; removing an id is a maintainer's decision, and `tools/pin_frozen_goldens.py --write` only adds. The review is
the PR's: the golden diff is read in review and the sentence says so; `census --write` follows, as for any new case. Nothing re-records an existing golden.

**The 39 `doctor` cases** (recorded at the cutover; `reg-` cases added since are read by hand). A conformance build finds a checkout by the layout above its binary; with no Python tree it finds none, and `doctor` says what the shipped binary says: `flows_fallback_dir` is `null` and
`flows_in_checkout_note` is `this iris reads no checkout and ships no flows of its own; every flow is read from flows_dir` (iris ships no flow since 2026-12-18; D-24 had named the built-in ones). The cases are
every `doctor` answer: the 32 of P8-21, `reg-version-two-doctor` (P8-13) and six of P8-40. Their goldens were re-recorded from the Rust front when the built-in flows left, so no normaliser touches these two keys any more
(the four `doctor-flows-*` entries that masked the frozen Python's values are gone from `ALLOWED-DIFFERENCES.md`): both keys are Exact, and `conformance/tests/test_cutover.py` `TestTheDoctorFlowsKeysAreExact` holds that on the committed goldens.

## A case

One JSON file, `conformance/cases/<owner>/<id>.json` (JSON because Python 3.10 reads it with no dependency and the Rust
side will read the same file). Keys: `id`, `face` (`cli` or `mcp`), `owner` (exactly one row id, `P8-NN`), `tag` (the
row's `Cases:` tag), `argv` or `script` (MCP steps: `{method|notify, params, bind, time}`), `fixture` (static files
served on 127.0.0.1, plus `routes`, plus `tls`: `healthy`, `selfsigned`, `expired`, `wrongname` or `devhost`, the same pages over TLS with a certificate the `openssl` tool makes, P8-32; plus `port`: an integer from 1024 to 65535 the page server binds instead of an ephemeral port, for a case that needs a shipped profile's own port answered so its verdict does not lean on how the box treats a closed port, which differs (a closed loopback port times out on the WSL2 box); a held port fails the case by name, never skips and never gets another port, C-36 round 3), `state` (files seeded into the private root), `env` (`IRIS_*`, and `SSL_CERT_FILE` / `SSL_CERT_DIR`, the trust of an `https` target), `parse`, `expect`, `files`
(`must`, `forbid`, `tree`), `forbid` (strings or `{regex}` that must never appear in the RAW BYTES of stdout, stderr (for MCP
every line the server wrote) or a listed file, in any escaped form: JSON, `\uXXXX`, percent, HTML, `repr`, case-folded; a hit is
reported by place, never by the text, and a diff redacts it the same way), `lane` (`parallel` or `serial`, the serial lane runs alone after), `needs`
(`browser`), `stand_in` (`{fault, transcript, params, launch}`, P8-11: the scripted stand-in browser, below), `silent` (a case whose right answer is no output), `side` (`timeline`, P8-45: the case runs the side entry point of C-26, `iris timeline validate FILE...`; its golden is recorded from `python3 -m iris.timeline_schema FILE...` over the same files, run from the frozen tree with `PYTHONPATH` set, and a replay of any other binary is given `timeline validate FILE...`; the case is a CLI case with no browser and no seam, and it stays off the usage lines, whose first word names the program: `usage: python3 -m iris.timeline_schema` against `usage: iris timeline validate`), `config_trailing_slash` (true: the run's `XDG_CONFIG_HOME` is its config directory WITH a trailing slash, which a case cannot say in `env` because that variable is the harness's; `os.path.join` prints one `/` and a port that concatenates prints two, P8-43), `timeout_s`.
Placeholders: `$TMP $HOME $CFG $STATE $OUT $SESSIONS $IRIS_STATE $FIXTURE_URL $FIXTURE_PORT $FIXTURE_CA $REPO $REAL_CHROME $CASE_ID`
(`$FIXTURE_CA`: the PEM file that trusts a `tls` fixture, its CA or the self-signed certificate itself; `$FIXTURE_SPKI`: the base64 SHA-256 of that fixture's public key, a sandbox's `spki`; `$FIXTURE_URL` is `https://127.0.0.1:PORT` then) and, over MCP, a name a step `bind`s.

Every run is in a private root: `HOME`, `XDG_*`, `TMPDIR`, `IRIS_SESSIONS` (a FILE) and `IRIS_STATE` are inside it, `PATH`
is one directory holding only `python3` (so the box's git and ffmpeg change no answer), the caller's other `IRIS_*`
variables are dropped, and `IRIS_IMPL_LOG` always names a file there. The recorded answer has
the root turned into `$TMP` (and the checkout into `$REPO`), nothing else.

## The classes, and the one place a field is relaxed

Every field is **exact** by default: key sets, list lengths, types and values. A case may declare, per field path
(`stdout.rows[*].pid`, `**` any depth), a rule for a LEAF only: **bind** (first value seen binds and must recur), **range**
(a floor or cap the case declares, never one recording), **property** (the one property is `colour-near`: both answers within a stated per-channel
tolerance, at most 32, of a named `expected` colour; there is no regex form, a character class constrains nothing), or a listed
rule (`free-text`, `any-string`, `prefix`, `one-of`). `one-of` is the strict one: its entry holds a `values` list (non-empty, distinct JSON scalars, none of them a boolean, a null or a state or verdict word, which stay Exact), and the field must be exactly one of them on BOTH answers, type-exact (the string `"movie"`, never a number, a bool or `null`); a typo, an empty string, a third word, another type or a missing key reads DIFFERENT, and a case writes `{"rule": "one-of"}` alone (a `values` key on a case's rule is refused). The property class covers pixel-derived fields only (`dominant`, `colour`). Each needs an entry in `ALLOWED-DIFFERENCES.md` that covers the path (the
fenced `json allowed-differences` block is the only thing the comparator reads), with its D or C number and the row that
added it. An entry with a `when` applies only while the condition holds on both answers.
**One name per document (a bind beside a bind).** The first `expect` key that matches a field governs it, as ever. The one exception is between two `bind` keys: when the first match is a `bind` and another matching `bind` key is the same key with a concrete array index where the first has `[*]` (`messages[11].payload**.backend_node_id` beside `messages[*].payload**.backend_node_id`), the indexed one governs, so a document of its own binds under its own name (`schema.index_specialises`, `compare.compare`). It exists for node ids: Chrome numbers nodes from a counter per renderer process, so a second tab's id equals the first tab's by chance, and one name over both documents read that chance as a difference (`bt-ls5-sticky-on-a-stays-across-a-switch-until-a-navigation` binds tab B as `node_b`). What it does not relax: every occurrence inside ONE document is still held to the golden's recurrence pattern under its name, and no pair of keys other than bind and bind is ranked (a range beside a range keeps the first match, as every case written before this was judged). Held by `TestFieldClasses` (the `test_bind_*` cases) and `TestTheLs5CaseBindsEachTabApart`.

A `normaliser` entry applies to every case, to the fields it names, on both sides: `mask-regex` (it may not match a state word
or write a state token, and at run time it raises if it changes a leading `refused:x` token), `drop-rows` (it may not select on
an Exact field or value, and at run time it raises on a row that carries any Exact leaf) and `argparse-signature` (at exit 2,
argparse's usage block and `<prog>: error:` framing become `{usage_prog, flags, choices, error_prog, error, rest}`: the refusing
parser, the flags, the verb list and the error message stay Exact). MCP replies keep their `jsonrpc` member and it is compared.
A `list-class` entry (`film-gaps-no-frames-class`) also applies to every case, to the list it names (`**.film_gaps`): the rows its
`where` selects (`why: no-frames`, a stretch where no frame arrived, whose number moves with the box's load) are a class whose count is
a range bounded by documented constants (`timeline_schema.FILM_GAPS_MAX`, and the film's length over `FILM_GAP_MIN_SECONDS`), whose
rows must each look like one (at least the floor, inside the film, no key but their two times and `why`), whose page gaps must be in time
order and apart (`timeline_schema`), and which may split, appear or go but not move across a row of another kind (read from time, not from the list index); every OTHER row is compared exactly, in order, field by field, so a missing
or extra `tab-switch` or `shield` gap reads different. The loader refuses a selector on an Exact field or value.
A `recorded-null-vs-string` entry (`baseline-stamp-browser-build`, D-13) also applies to every case, and forgives ONE shape: at the leaf its `fields` name, the golden holds `null` and the replay a non-empty string, inside an object whose keys are exactly the entry's `object_keys` (a baseline stamp file: `bytes`, `environment`, `name`; the object sits `up` segments above the leaf). A `null` is Exact in every field and no normaliser sees both sides, so this is its own kind; a replay `null`, an empty or non-string value, a golden string and every other key stay Exact, and the loader refuses a `**` field, an Exact name, an `up` outside 1 to 4 and an object that names fewer than two keys.

A `mask-regex` entry for a build's own version (C-19, P8-40: `mcp-server-version`, `baseline-stamp-iris-version`, `flow-header-iris-version`) masks ONLY a version-shaped value (digits and dots with a pre-release or build suffix) to `<version>`, at the fields it names and on both sides. `flow-header-iris-version` covers `header.iris_version` of a saved flow, in the `saved` answer of `iris_flow` (`messages[*].payload.header.iris_version`) and in the flow file a case reads (`files.*.json.header.iris_version`); every other key of the header stays Exact. It is separate from the flow's DRIFT check (`flow.compare_environment` calls two unequal non-null values drift and says so in the replay's `reason` and `environment`): the six MCP flow cases whose recording would have made one build report drift now record an unknown `iris_version` (`null`) in their fixture flow, so neither build does (the P8-39 precedent: the port cannot be a twin of a recording that names the Python, and a case that wants the drift states it in its own header).

**A rule entry may be scoped to named cases** (D-17a, P8-46): an entry with a `cases` key (a non-empty list of distinct case ids; the loader refuses anything else, and the key on a non-rule entry) is granted to those ids alone. `schema.covering_entries` takes the declaring case's id (`validate_rule` from the loader, `compare.compare` from the case it is comparing) and skips a scoped entry for any other id or for none, so a second case that declares the range is refused at load (`unlisted-widening`) and a hand-built one is compared Exact. The one use is `range-shield-reraise-one-back-navigation` (`camera.shield.history_reraised`, floor 1, cap 2, `bt-ls5-key-foreground-timer-control` only). `range-live-take-single-reader` (D-17) is the other P8-46 range of this kind but is NOT scoped: it names three full paths (`pump.deferral.events_replayed`, `pump.deferral.high_water_bytes`, `pump.frames.after_cap`, no `**`), and which cases declare them is `D17_*` in `tools/gen_security_cases.py` (a case that was measured to differ; the cap is derived there from the script). `conformance.tests.test_conformance_harness.TestTheLiveTakeEntriesOfD17` holds both.

**An Exact field is never relaxed** (C-18): `verdict`, `state`, `arm`, the exit code, every key set, enum, count and
boolean, the leading `refused:x` token of any text, MCP tool names, schemas, annotations and error codes, static prose.
The loader refuses a case that declares anything weaker (`exact-field-weakened`), refuses an entry or normaliser that
names one, the comparator compares such a field exactly whatever it is told, and a normaliser that would change an Exact
value raises. The vocabulary is `conformance/contract/`: a string that is a state or verdict word is Exact in any field.

## How the stamp is read (C-17)

`IRIS_IMPL_LOG` is set for every run. One line per answered invocation (per tool call over MCP), `rust` or `python`.
Python does not write it yet, so today a run reads no lines, and a replay told to expect native
(`--expect-native all|P8-22,P8-21`, or `--native-verbs profiles,sessions`) fails each case with `stamp-missing`,
`stamp-python`, `stamp-garbage` or `stamp-count`. The summary prints a per-owner count and the stamp tally; a porting row
quotes "N cases, all equal, all stamped rust". A golden is never recorded from a `rust` stamp.

## What fails a run, by name

`dropped` (selected, no result), `ran-nothing`, `timeout`, `killed:<signal>`, `launch-failed`, `stdout-not-json`, an MCP server line that was not the awaited reply (kept as `unsolicited` and compared),
`census-narrowed` / `census-unlisted` / `census-moved` / `census-orphan-golden` (the case set on disk is not `census.json`; a
case moves forward by name, it is never dropped, and it leaves only by `census --write --retire ID --reason TEXT`, which records
it under `retired`), `case-count`, `nothing-selected`, `no-golden`,
`stale-golden` (the case changed after recording), `golden-not-from-frozen-python` / `golden-not-frozen` (a golden is recorded
from `bin/iris` of the tree `conformance/contract/` was extracted from, or, after the cutover, from the Rust front with the sentence of the person who read it; replay refuses any other),
`golden-unreviewed` / `golden-exists` / `golden-not-from-rust` (the Rust record, below),
`no-browser-build` / `golden-without-build` / `browser-build-mismatch`, `unstable` (record: two runs differ under
the case's own rules, so it is quarantined and never recorded; a case is never retried into a pass).

## Adding a case

Write `conformance/cases/<owner>/<id>.json`, `check`, record its golden with `record --oracle rust --reviewed-by ... --id <id>`
against a conformance build (see "Recording a NEW case after the cutover" above; a plain `record` needs the frozen Python and is refused), read the golden diff in review, then
`census --write`. A case needing a later row is moved to that row's directory by name. MCP-face cases are owned by
P8-40 or later (standing rule 8): the loader refuses an earlier owner, because before P8-40 the MCP server was the frozen
Python and the comparison would have been Python with Python.

## Cases that need a profile (2026-12-18)

iris ships no profile and no flow, so a case that needs a profile, a sign-in or a dev server seeds the file in its own private config: `conformance/tools/neutral.py` holds the three (`remote-demo`,
a remote format 2 file with a login on a `.test` host and the base of every sandbox copy; `demo-serve`, a format 2 file with a `start`; `demo`, a plain format 1 file), the generators add them with
`neutral.with_remote(state)`, `with_serve` and `with_local`, and the guard's rules (a 0700 directory, a file others cannot write) are met by the harness's own seeding (`state.modes` 0600).

## Fixtures as language-neutral assets (P8-08)

`conformance/fixtures/` holds what the Rust port is replayed against. The fixture servers are in `conformance/servers/`,
each its own process started and stopped by a recorded pid. Every fixture server honours `IRIS_FIXTURE_DUMP=<dir>` (and `IRIS_FIXTURE_DUMP_TAG=<module>`):
it writes each body it served to `<dir>/<fixture>/<sha256>.body` and one line per response to
`<dir>/manifest.jsonl`. The recorder that ran the suite's modules with that on is gone with the Python suite (cutover, D-24); its
committed output stays as data in `conformance/fixtures/served/`: `bodies/<sha256>.body` (deduplicated) and `MANIFEST.json` (path, status,
content type, sha256, size, fixture and test module per response, and the 11 planted pages of `iris/planted/` by path
and hash). The case `fixture` key above is served the same way (`conformance/servers/pages_fixture.py`, a process of its own).

## The security rows (P8-09)

`conformance/cases/**/sec-*.json` are 234 adversarial cases, written by `conformance/tools/gen_security_cases.py` (the table of attacks, one
module per property group beside it) and reviewed golden by golden in `conformance/cases/SECURITY-REVIEW.md`. They use five things the
seed did not: `stranger` (a live process a forged record points at: `processes.stranger` must stay alive and intact; its command line carries `--user-data-dir=<dir>` for each `$TMP/tmp/iris-session-*` the case's state names, as a browser's does, unless the case sets `stranger_user_data_dir: false`, C-10), `$EXT` (a second
private directory), `state.links | fifos | dirs | modes`, `files.scan` (every file under a directory held to `forbid`) and a `film`
file item (frames decoded by ffmpeg, a planted colour counted `absent` or `present`; the case says `needs: [browser, ffmpeg]`). Over
MCP a `raw` step sends a line verbatim (`NaN`, `Infinity`), a reply's JSON text is compared as its `payload`, and a bound value is a
`${bound:name}` token in the recorded answer. `held_on: "Q-7"` marks a case that holds an open question: the frozen Python's answer is the
oracle and not the intended rule. `conformance/tests/test_conformance_harness.py` (the `P8-09` section) holds a negative control for every `forbid` guard kind, for containment and
for the film count. Cases that would show a leak in the frozen Python are not recorded: they are listed in `SECURITY-REVIEW.md`.

## The boundary tests (P8-10)

`conformance/tools/boundary_tests.py` lists, by a rule written in its docstring (static `ast`, no browser, nothing imported), the tests
that already drive the CLI or MCP at the process boundary: `conformance/boundary/tests.json` (946 on 2026-11-15, 952 after a first review round corrected the rule; R6's 895 was counted over
10,349 tests on 2026-11-11, and the suite has since grown to 10,760, with the `tempfile.tempdir` patch counted as the `TMPDIR` a case sets).
`conformance/tools/gen_boundary_cases.py` writes the `bt-*` cases from the `bt_*.py` group modules beside it and the ledger
`conformance/LEDGER-P8-10.json` (rendered as `LEDGER-P8-10.md`, with the pending count by module): one row per listed test, `case`, `dup`
(an existing case holds the same assertion), `dropped` (a kind and a written reason) or `pending`. `conformance/tests/test_conformance_harness.py`
fails when a listed test has no row, when a row names a case no file holds, and when `pending` grows (`PENDING_CEILING`).
Nine harness extensions, each with a control: `fixture: {"server": "popup"|"device"|"redirect"|"nodoc"}` (the popup, tab, download and dialog server of `conformance/servers/popup_fixture.py`, the user-agent-sensitive device pages of `conformance/servers/device_fixture.py`, the pages that MOVE of `conformance/servers/redirect_fixture.py`, the routes that produce NO document of `conformance/servers/nodoc_fixture.py`: a closed set of named standalone servers), `{signal: TERM|KILL}` (the last step of an MCP script: a signal to the server's own pid, the exit status and the registry it leaves are the answer) and `signal_after` (SIGTERM while the last call is in flight), `{pause: seconds}` (an MCP step that waits and sends nothing), `fixture.routes` (a response the page server sends exactly: status, content type, headers, a body or a `fill` of one repeated character, for a download or a file past a cap; and `first_browser`, a response only the FIRST request that carries a User-Agent gets, so a page can disagree with itself between two runs of one command: `shoot --repeat`), `state.sparse` (a file of N bytes holding no
data), `fs.modes` (the mode of a file a step writes), and `reply: any|none` on a raw MCP step (a line answered with id null, a batch, or not at all).

The first review round of the row added: `files.snapshot` (a before and an after of every file's mode, size, mtime, inode and bytes and every directory's mode and
mtime: the write-free cases use it, so an in-place rewrite of a seeded file is a difference; `$TMPDIR`'s own mtime is not read, because Python's `tempfile`
probes it), `{signal: HUP}`, `fs.rename` and `fs.utime` with `state.mtimes` (a swap that keeps the size and the mtime), and a `state.sparse` that refuses a
link. A ledger row can be `partial` (cases hold part of the test; `uncovered` is a drop kind and a written reason), a reason that names a case or claims a
quarantine is checked against the files, a quarantine field may not cover a whole answer, and a range on `png_bytes` starts at `schema.PNG_MIN_BYTES`.

## The stand-in browser (P8-11)

`conformance/standin/chrome_standin.py` is a scripted program behind `IRIS_CHROME` (ruling C-28: an explicit override, not hash-checked, which is
what lets one stand-in drive either implementation; never a fallback, I-2). `--version` prints a fixed marked line (`iris stand-in browser 1.0
(a scripted CDP replay, not Chrome)`), so `doctor` reads it. Launched with `--remote-debugging-pipe` it speaks NUL-terminated CDP on fds 3 and 4
(no port, no socket), replays a recorded transcript and injects ONE named fault from a closed vocabulary, `chrome_standin.FAULTS`:
`no-frames` (the screencast delivers nothing), `held-dialog` (a dialog opens after a trigger command and the page answers nothing until it is
answered), `swallowed-override` (the override is acknowledged and ignored; applied when the transcript is RECORDED, so the page's answers are the
real un-overridden ones), `target-crash` (the browser dies on reading a command), `never-answers` (a command is read and never answered, so the
caller's own timeout runs), `event-flood` (more events than iris keeps), `error-reply` (a named command is refused with a CDP error). The
header of the program documents each. A transcript is recorded from the real chrome-headless-shell, over the same pipe, by
`python3 -m conformance.standin.record conformance/cases/<owner>/<id>.json`; it replays the questions the FROZEN PYTHON asked, and a question it was
never asked, or asked with other parameters (a fault never decides first: it is applied only to a request that matched the recorded fault target), is a counted error and a named failure (`standin-unscripted`), never an invented answer and never the
next recorded answer of its method. Each unscripted question is written to the stand-in's log the moment it happens (flushed, one line), the stand-in reads what is left on the pipe when iris closes it and SIGTERMs it, it leads its own process group so the harness's group kill of a binary that exited without waiting cannot take it, and the harness waits (up to 5 s, else `standin-left-running`) for the stand-in to exit BEFORE it reads the log. What is guaranteed: a question written to the pipe before the binary's end is counted when the binary closes the pipe, SIGTERMs the stand-in, or just exits. What is not: a question the stand-in had not yet read when something SIGKILLed the stand-in itself by pid (nothing here does: iris SIGTERMs and waits 5 s first, the harness kills only a stand-in that outlived the run, after the wait), or a binary that ends before it has written the question. A parameter that differs
run to run by design (the handler probe's random name) is declared in the transcript header, `variable`: `{method, field, pattern, reason}`, the
pattern a name from the closed set in the program (`handler-nonce`), never a wildcard.

A case declares `"stand_in": {"fault": <name or null>, "transcript": "<file>.jsonl", "params": {...}}` (or `{"launch": "version"}`, which is
only ever asked its version). The harness, not the case, sets `IRIS_CHROME` and `IRIS_STANDIN_SPEC` for that one case. The loader refuses an
unknown fault, a missing or malformed transcript, a fault whose command the transcript never sends, a fault that needs a parameter without it,
`swallowed-override` on a transcript not recorded with it, `needs: [browser]` on the case (`stand-in-counted-as-browser`), and any `IRIS_CHROME`
or `IRIS_STANDIN*` in its env. The golden header carries `recorded_with.stand_in` (version line, transcript and its sha256, fault, params), the
transcript's hash is part of the case's hash (a re-recorded transcript is a stale golden), and the replay refuses a golden without it. A stand-in
row is NOT a real-browser row: it needs no chrome (it is in the browser-free lane of the gate's replay), the run's last line reads `real_browser=N
stand_in=M` with the stand-in rows listed apart (`stand-in rows (a scripted browser, NOT real-browser rows): ...`), and a porting row's "N cases,
all equal, all stamped rust" line is quoted with them separate. A run fails `standin-never-started` (a version-only case
included: its stand-in must have been asked `--version`), `standin-unscripted`, `standin-launched-on-pipe` (a version-only stand-in iris launched
on the pipe) or `standin-left-running` (a stand-in alive after the run is killed by its recorded pid and command line).

What it is for: the states that only a browser that misbehaves can reach (R6 section 3). Its shipped cases are the porting rows' own
(`conformance/cases/P8-21`, `P8-27`, `P8-28`, `P8-30`, `P8-31`, `P8-33`, `P8-36`, ids `si-*`), each citing the mock test that pinned the state.
What it is not: an encoder (no film bytes are ever produced, `iris authors no encoder`), a second implementation of Chrome, or evidence about a
real page.

## Every state, every arm pair, every case owned (P8-12)

`conformance/COVERAGE-P8-12.md` is generated (`python3 conformance/tools/coverage_report.py --write`) from the goldens and `conformance/contract/`: each
of the 190 colon states and the 45 plain non-pass words with the cases whose golden holds it (as a whole string or the first token of a string or a
line, where a result puts its state), or the written reason none does (`conformance/tools/coverage_reasons.py`: `reserved`, `cannot`, or `deferred`, which
is a state the frozen Python reaches and no case drives yet and is NEVER counted as covered). The same file lists the 31 adjacent pairs of the 32-entry
`ARM_ORDER` (`conformance/tools/gen_state_cases.py` holds the table): for each, the case that plants both defects on one page (the higher arm wins), the
control that plants the lower alone, or why the pair is not planted. `conformance/TAGS-P8-12.md` lists every `Cases:` tag of the map with its case count.
`conformance/tests/test_conformance_harness.py` regenerates both and fails on drift, on a state with neither a case nor a reason, on a reason for a state that now has a
case, on a case with no owner or a tag its row does not list, and on a pair whose case reads another arm.

The `st-*` cases (owner P8-30 unless the row's own verb says otherwise) are written by `gen_state_cases.py`: the settle twins (one page, with and without
`--settle`: R6 measured that the flags change the verdict, and occluded without a settle answers `unverified:occluded`), the arm pairs, the 11 planted pages
of `iris/planted/` shot both ways, the withdrawal rule, and the browser-free CLI refusals. A page that must settle paints 300 ms after load: iris's watch
needs one change to end, and a page that never changes reads `unverified:unsettled` however clean it is.

**`install`** (a case key, CLI face only): `{"remove": ["iris/planted/occluded.must-fail.html"]}` runs the binary from a COPY of its install tree (`<root>/bin`
and `<root>/iris`, no bytecode) in `$EXT/install`, with those files removed. It is the withdrawal rule's boundary form: a check whose planted file is
missing may not report `fail:`, and the answer is `unverified:unproven-check`. The real tree is never written. A binary not laid out `<root>/bin/<name>` over
`<root>/iris/` is refused `install-layout-unknown`; the porting row that owns the state names a Rust-side seam (the layout is never guessed).

**Batch 2** (`gen_state_cases.py` imports three group modules beside it, `BATCH2_GROUPS`): `st_cli.py` (browser-free CLI refusals: profile files, screenplays, a session another process holds, `measure`, and `media remux` against a STUB ffmpeg the case seeds into its private root and names with `IRIS_FFMPEG`, so no real ffmpeg is needed; plus the slot pool, the unwritable registry, and two stand-in attempts at `no-capture` and `no-console`), `st_cut.py` (`iris cut` over a seeded take and sidecar: every refusal before the Chrome pass) and `st_mcp.py` (the step and reading states of a live session, and the live take's refusals, over MCP, owner P8-40). Two state-file extensions with a control (`TestAStateFileOfExactBytes`): `state.files` takes `{"base64": text}` (exact bytes: a take's film, a wav) and `{"base64": text, "pad": N}` (N more zero bytes held as a hole, so a 22 MB silent wav costs no case bytes). Two D-4 entries: `wait-timeout-measures-in-reason` (a mask of the seconds and poll count inside `(waited ..., ... polls)`) and `range-wait-polls` (a cap from `waits.FIRST_POLL`). `COVERAGE-P8-12.md` says what each of the states still without a case needs.

**Batch 3** (`BATCH2_GROUPS` now also holds `st3_cut.py`, `st3_cli.py`, `st3_prof.py`, `st3_mcp.py`): the real take `conformance/fixtures/takes/real-two-frames.mp4` (1920x1080 H.264, 3.5 s, recorded once by `iris record`, kept as a file so the case bytes never change) for `iris cut` on a real browser (`cut-failed` on a film nothing decodes, `cut-output` on a film whose `tkhd` box lies about its size); seeded LOCAL profiles whose port is the case's own `$FIXTURE_PORT` (`bt_misc6.py`'s way) for `sweep` (`indistinct`, `unchanged-state`, `unverified:after`), `verify` (`stay: true`: `moved`, `elsewhere`) and `--after` pair cases; `learn --write` into a FILE (`refused:write`); `prove` of a page that rebuilds itself (`NOT-PROVEN`); a corrupt server state file (`state-unreadable`) and a shipped profile's `npm run dev` under a PATH of python3 only (`start-failed`); MCP cases for `moved-under-cursor`, `unknown-verb` and `refused:url` and two probes of a stale ref. Two harness extensions with controls (`TestTheInstallCopy`): `install.replace` (`{"iris/vendor/gifenc/gifenc.js": "text"}`: a pinned asset that is present and wrong, `refused:vendor-mismatch`) beside `remove`; and `conformance/servers/pages_fixture.py` expands `$FIXTURE_PORT` inside a route's header VALUE (a redirect to the same server under another host name, another origin). D-4 entries: `learn-stanza-port`, `learn-mount-seconds-in-reason`, `range-learn-mounts`, `learn-budget-seconds-in-reason`, `recurrence-seconds-in-reason`. Eighteen of the 31 arm pairs are planted now (pairs 1, 2, 3, 6, 7 added; 4 and 5 need a profile with a sign-in and are named as cannot).

**Batch 4** (`BATCH2_GROUPS` now also holds `st4_seam.py`, `st4_mcp.py`, `st4_si.py`): the SEAM cases. A case may carry `install.edit` (`{"iris/ffmpeg.py": [["USE_TIMEOUT = 300.0", "USE_TIMEOUT = 2.0"]]}`): the binary runs from a copy of its install tree in `$EXT/install` with that text swapped once (each `old` must occur exactly once, else `install-edit-missing` or `install-edit-ambiguous`; the real tree is never written; an MCP case takes `edit` alone). Two uses: a constant no flag or variable sets (`USE_TIMEOUT`, `CALL_BUDGET_SECONDS`, `DEFAULT_BYTE_BUDGET`, `MAX_BATCH_SECONDS`, `MAX_TAKE_SECONDS`, `GIF_TIMEOUT_BASE_S`), and a CDP command renamed (`Page.captureScreenshot` to `Page.captureScreenshotNo`) so a REAL Chrome answers its own "wasn't found" and the state the Python emits for a refused command is read. A seam names the Python layout, so a Rust binary is refused `install-layout-unknown` until the porting row that owns the state names a Rust-side seam; `COVERAGE-P8-12.md` marks every state reached only by a seam case ("SEAM only"). (Review round 1: a seam now DECLARES its kind, `constant`, `cdp-rename` or `forced`, `schema.edit_kind_problem` reads the edit against it, and only the first two are credited; see the last paragraph.) 19 colon states and 3 plain words came this way in the first draft (`refused:busy` by the slot `flock` answering as a held slot does, `ffmpeg-timeout`, `budget`, `refused:budget`, `motion`, `visual`, `measure`, `cut-timeout`, `gif-failed`, `gif-network`, `gif-output`, `gif-monitor-overflow`, `batch-budget`, `dispatch-failed`, `look`, `upload-dispatch`, `tab-switch`, `take-deadline`, `unmeasured`; `could-not-inject`, `observe-failed`, `unmeasured`). Also built: `dialog-not-held` (a `--after` flow that answers a dialog), `in-progress` (the popup server's `/dl-hang`), arm pairs 13 and 14 by two new stand-in transcripts recorded from the real Chrome (`shoot-blank.jsonl`, `shoot-console.jsonl`), and pair 27 (an unread frame with `--a11y` refused by a seam). Pairs 28 and 29 are named as not plantable with what was tried. One D-4 normaliser (`cut-progress-lines`: the `cut 1.0 / 3.5 s` progress lines on stderr) and one range (`range-film-attempts`, from `motion.RETRIES`). One quarantine entry: `bt-dl-seventeenth-refused`, the two byte fields only.

**Batch 5** (`BATCH2_GROUPS` now also holds `st5_rec.py` and `st5_verbs.py`): the last 7 colon states (`unverified:no-file` by a real take with no `--out`; `encoder`, `record`, `container` by three source seams in a take; `live-take-lost`, `live-take-failed`, `live-take-partial` by three seams in the live take) and the last 2 plain words (`canceled`: a route with the new `declared_length` key, a `Content-Length` longer than the body it sends, validated at load with controls; `recurred`: a page that paints late and then flips a block every 120 ms). Nothing is left deferred: 178 of 189 colon states and 33 of 45 plain words are reached, and the other 11 and 12 each carry a written `cannot` or `reserved` reason (`COVERAGE-P8-12.md`). Five D-4 entries (`range-record-take`, `record-no-file-reason-measures`, `held-seconds-in-step-reason`, `recurred-measures-in-reason`, `free-take-partial-reason`), each with the measurement that asked for it.

**The 808 verb-shaped fixture tests (R6 section 1) have a ledger** (`LEDGER-P8-12-VERBS.json` and `.md`, written by `tools/verb_ledger.py`, the P8-10 statuses). The ids are `boundary/verb-tests.json`; `tools/verb_capture.py run` runs every one of them with `ritual.verify` wrapped and records each call (the route, the keyword arguments, the window, the verdict the test's own process read and the pages the fixture server gave: `boundary/verb-captures.json`, 410 calls from 289 tests); `tools/st5_verbs.py` turns the calls that have a `shoot` spelling into `st-vt-*` cases on a fixture that serves exactly those pages. A case is credited to a test only when its golden reads the verdict the test's process read: a test that patches iris or injects a fault reads another verdict from the page alone, and that case is a control of the page, not the test's assertion (`white-box` in the ledger). Calls the recording found not reproducible are listed in `st5_verbs.EXCLUDED` with the measurement. Tests that drive `actions.act`, `observe.observe`, `waits.*`, `flow.run`, `recorder.record` or a session are `pending`, each with the row that owns its case; no extractor exists for them yet, so they are NOT translated. **P8-30 settled the 58 the ledger had left under it by default** (the fallback owner for a test with no `ritual.verify` call is a placeholder, not a decision): `tools/st6_verb_pending.py` holds `HAND` (two tests whose case is written there against a redirect or a second-mount page and recorded from the frozen `bin/iris`: `st-vp-bounce-a-page-that-dies-on-remount`, `st-vp-moved-another-origin-reads-elsewhere`; the ledger credits one only while its golden reads a verdict the test's own process read) and `MOVES` (56 tests forward by name, with the reason per test, to the row that ports what each drives; they stay `pending`, owned there). A closed row owns no pending test (`verb_ledger.owner_problems`).

**The harness removes every private root on every way out** (P8-12 item 0): each cleanup step is its own `try`, a directory the case made unreadable is
opened first, a process a case left that still carries this run's random root (in its environment or on its command line, never by name) is ended before the
removal and the removal is retried, `keep=True` still removes `$EXT` and stops the fixture server, and the harness's own SIGTERM, SIGINT and SIGHUP end it
through `SystemExit` so an `atexit` hook removes what was in flight. SIGKILL of the harness itself cannot be caught.


**Review round 1 (P8-12)** changed what the numbers above mean. (1) A seam DECLARES its kind (`install.kind`: `constant`, `cdp-rename` or `forced`), `schema.edit_kind_problem` reads the edit against it when the case loads, and `coverage_report.py` credits a state to a case only for the first two: a bound given another value or a command a real Chrome refuses is a real run of the real code; a rewritten condition, an injected exception or injected bytes is `forced`, kept as a case that records what the Python does when forced, never counted as reaching the state. 11 of the 35 seam cases are `forced`; 5 colon states they alone held (`refused:busy`, `unverified:gif-failed`, `unverified:gif-output`, `unverified:live-take-failed`, `unverified:live-take-lost`) are now `cannot`, each with the reason and the forced ids in the report. Six states came back through a constant or a rename (`unverified:gif-network` by `cut.GIF_RESOLVER_RULE`, `refused:gif-monitor-overflow` by `browser._MAX_BUFFERED_EVENTS`, `unverified:encoder` by `recorder.MAX_WRITE_SECONDS`, `unverified:container` by `mp4.MAX_DEPTH`, `unverified:record` by the `Page.startScreencast` rename, `unverified:look` by the `Target.createTarget` rename of the overlay's scratch page); three D-4 entries came with them (`gif-monitor-dropped-count`, `container-reason-bytes`, `range-achieved-bitrate`). Now 173 of 189 colon states and 33 of 45 plain words are reached. (2) Pairs 28 and 29 ARE plantable (a page that animates only on its first mount, `sessionStorage` flag: `st-pair-28-unmeasured`, `st-pair-29-no-baseline`), and the report refuses a `cannot` pair whose reason names an arm no golden reaches when one does (class `unreached`), whose arms are not on opposite sides of `ev.settled` at the cited lines of `iris/ritual_judge.py` (class `exclusive`), or that is not `structural` (`pass` or the bare `unreachable`). Pairs 16, 21 and 23 are `cannot` (exclusive): their kept cases show 16 over 18, 21 over 23 and 23 over 25. A planted pair's control must read the pair's LOWER arm. 20 pairs are planted, 11 cannot be. (3) The 540 pending verb-shaped tests are enforced: `verb_ledger.owner_problems` fails when a pending test is owed to a (row, tag) the owner does not list, and when a row with glyph `x` still owns one. (4) `COVERAGE-P8-12.json` holds every case id of every state (the markdown prints ten); a closed row, or a row through P8-12, that lists a tag with no case and no reason fails the tag check.

**Review round 2 (P8-12)** held the kinds to the ruling that a seam is credited only when the edit swaps ONE module-level UPPER_CASE constant to a literal of the same type (or renames one CDP command so a real Chrome refuses it) and changes nothing else. (1) `schema.edit_kind_problem` now reads the edit against the SOURCE as syntax: a credited kind is ONE `[old, new]` pair; a `constant` is one line that starts at column 0 of the real file, whose two parsed trees differ in exactly one top-level assignment of one UPPER_CASE name to a finite literal number (or a dict, tuple or list of them) of the same type and shape (`1/0`, `1e999`, a string, a name or a call are not literals), and a `cdp-rename` is one `X.call("Domain.command", ...)` changed to `Domain.commandNo` with the two trees equal everywhere else. Controls: a local, a deleted guard, injected code, `1/0`, a string swap, a forged value, a two-line edit, a lowercase name, a type change, a comparison renamed. (2) A `constant` whose name is the REFERENCE VALUE of an equality check (`==`, `!=`, `is`, `is not` anywhere under `iris/*.py`) is not credited and is a problem (`coverage_report.reference_value_problem`): moving it moves the question and the check together. `cut.GIF_RESOLVER_RULE` is one (`resolver_rules_in(cmdline) == [GIF_RESOLVER_RULE]`), so `st-cli-cut-gif-blackhole-rule-is-not-the-expected-one` is `forced` and `unverified:gif-network` is `cannot` with a reason; the cut pass's limit is a local, so `st-cli-cut-chrome-pass-outlasts-its-limit` is `forced`, and `unverified:cut-timeout` is reached by the new `st-cli-cut-gif-pass-outlasts-its-limit` (`cut.GIF_TIMEOUT_BASE_S` given -1000 s, so the GIF pass's limit is behind the clock at its first poll; entry `gif-timeout-numbers` masks the limit it prints and the frame count). (3) The note of `st-mcp-seam-look-cannot-compose-the-overlay` says the boxes are measured and listed while no picture is composed. (4) `range-achieved-bitrate` is capped per case from what it keeps: a real film at the recorder's ask (2,500,000, Exact beside it), the forced ten-byte case at 54 (80 bits over the 0.5 s pause plus `recorder.TAIL_SECONDS`); a port that reads the encoder's bytes reads DIFFERENT. Now 172 of 189 colon states and 33 of 45 plain words are reached; 36 seam cases, 13 `forced`.

## The two port-support changes in the frozen Python (P8-13, D-9, C-5, C-29)

The only edit to `iris/` since the freeze (D-7), and `git diff f22224b <tip> -- iris bin/iris` shows exactly it. Both are off or invisible unless
asked for, and each has cases (`conformance/cases/P8-13/`, written by `conformance/tools/gen_clock_cases.py`, tags `clock-seam` and `registry-version`).

**The test clock, `IRIS_TEST_CLOCK=<start>[,<step>]`** (`iris/testclock.py`; test-only; the 17th `IRIS_*` variable of `contract/env.json`). A value alone arms NOTHING (ruling C-30): the seam arms only when every state location lies inside ONE private directory (`IRIS_SESSIONS` and `IRIS_STATE` in the same directory, `HOME`, `TMPDIR`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME` inside it, `IRIS_ARTIFACT_ROOT` and `IRIS_GRADUATION_KEY` inside it when set, by realpath, and the directory is not `/`, a shared temp directory or the real home), which is exactly the harness's private root and nothing a shell or an agent sets by accident. Absent, empty, malformed or outside such a root it does nothing: one dictionary lookup at `import iris`, and every code path is as before. A case reaches the "set but not armed" state with the one variable a case may move, `IRIS_ARTIFACT_ROOT=$EXT/artifacts` (HOME and the other four are reserved). Armed, it replaces `time.time`, `time.monotonic`, `time.perf_counter` and `time.sleep` with one virtual timeline per process: it starts at `start` (monotonic readings at 1000.0 plus the same offset), moves `step` seconds (default 0.001) on every reading and by the requested seconds on every sleep, which still sleeps for real; and every door that spawns answers `refused:test-clock` first (a browser launch, a dev server, ffmpeg, the cut; the browser probe and ffmpeg's detection say `unprobed`). So a row whose only moving part is a clock reading replays to the same number however slow the box is: `clk-sessions-listing-is-exact` and `clk-session-list-is-exact` (`age` and `expires_in` of a listed session, Exact, not a range) and `clk-expiry-between-two-readings` (a deadline between the clock's first and second reading: `expires_in` is -0.1 every run). The controls `clk-off-*` read the real clock (an `age` no virtual start reaches) with the variable absent, with four malformed values, with a good value and an artifact root outside the private root, and with a future start that must not reap a stranger's session; `clk-armed-shoot|observe|session-open-spawns-nothing` run a stub browser that records any exec and show it never ran. **A Rust binary meets these cases by arming under the same rule**; the porting rows list them under the `clock-seam` tag of P8-13.

What it does not do, measured: a row that waits on something outside the process is not made exact. The twin of `si-held-dialog-shoot` (a dialog's `at`) read one tick apart between two recordings, and the twin of `si-rehearse-click-measure-never-answers` never ended, because a CDP timeout is a real `select` while the virtual deadline moves only by readings. `threading`, `subprocess`, `socketserver` and `select` keep the real clock they bound at import (`install` loads the second and third before it patches). The seam is never set by a real run and no case outside this section sets it.

**The registry format version** (`iris/registry.py`, `VERSION = 1`): `sessions.json` and `servers.json` carry a top-level integer `version` beside `boot_id`. A file
with none (written before) reads exactly as before and a read writes nothing; the first write stamps `version: 1`; `Store.reap` and every rewrite keep it. A version above
`VERSION` is refused with the fallback `unsupported-version` (C-29): never written over, reaped from or deleted from, and every door that already says "could not tell" for a corrupt or
unreadable file says it (`state-unreadable` for `close`, `down`, `stop`; `iris doctor` names the fallback and the way out); the version is checked before `boot_id`. A `version`
that is not a whole number of one or more is `corrupt`. The cases: `reg-legacy-file-is-read-unchanged`, `reg-first-write-stamps-the-version`, `reg-version-one-is-kept`,
`reg-version-two-is-refused-*` (sessions, close, down, servers, doctor, and `far-future`: a version past 2^53), `reg-version-*-is-corrupt`, and the control
`reg-version-one-servers-is-read`. Each refusal case seeds a canary the reaper would drop (a forged record) beside a live stranger and reads the file back byte for byte.
An older Python rebuilds the file from `boot_id` and the records alone, so it erases the field the first time it rewrites; the box's Python must be post-P8-13 before a Rust
writer writes versioned files (SESSION-MAP P8-17).

**The Rust replay of the registry, containment and clock cases (P8-17).** `python3 -m conformance.tools.state_doors_replay --bin <iris-state-doors>` runs all 44 `sec-contain-*` cases (41 of P8-09 and the 3 of C-10; `state_doors_replay.EXCLUDED` is empty since P8-34 ported the reaper's claim of a record whose process does not name its `--user-data-dir`, which `sec-contain-stranger-without-user-data-dir-sessions` shows) and the `clk-*` and `reg-*` cases above (70 in all; `reg-version-two-doctor` needs the doctor) against the `iris-state-doors` test binary of `rust/crates/iris-state`, in place of
`bin/iris`. The binary is not the CLI (it answers four doors and the three browser doors an armed clock refuses), so what is compared is what a containment or registry case proves: the
registry and every canary file after the door, every stranger process, and each of `state`, `reason`, `note`, `count` and `sessions_closed` where the golden's answer has it. It refuses to run
outside a private root and signals nothing. `cargo test -p iris-state` runs it (`tests/forged_records.rs`), so it is part of the Rust leg of `bin/gate`.

**The goldens' stamp.** The tree moved, so `iris_tree_sha256` in `contract/` and in every golden's header moved. `tools/restamp_goldens.py` carried the header
value to the new tree for the goldens whose answer did not change, and nothing else (it refuses unless `iris/` is the tree the contract names, rewrites only that one
header key and checks `observed` untouched). 40 goldens were RE-RECORDED, because the registry file iris wrote now carries `version` (39 `registry` files, 1 `sessions.json`); their diffs
are that key and the run-specific values the cases bind or range (pids, session ids, deadlines). `FROZEN_COMMIT` stays `f22224b`: it names the audited commit, and the tree hash is the proof.

## The soak (P8-14): the oracle's own wall time and flakes

Python replayed against its own goldens, one replay at a time, in a `bin/sweep-copy` of the committed tree with `PYTHONDONTWRITEBYTECODE=1`
(the 2026-11-18 numbers, 1438 cases, 998 on a real browser, 16 on the stand-in): **a full replay at `--workers 6` takes 593 to 605 s of wall clock** (the first measurement 621 s,
the harness's own `wall=` 576.5 s; then 20 runs at 591.0 to 598.3 s by the harness's clock, the box's loadavg between 4 and 8 from other
sessions' work), **at `--workers 1` 3213 to 3309 s** (nine runs; 3354 s the first time; the harness's `wall=` reads about 190 s less, 3115.9 s in
the one run printed). 20 + 20 of those back to back is about 3.3 h and 18 h. 20 consecutive replays at `--workers 6` were equal (1421
equal, 17 quarantined, 0 different, 0 failed, every time). The quarantine list (`QUARANTINE.md`) holds 18 entries: 17 with their count of N in that
soak, and `st-twin-no-baseline`, which joined after it (three P8-46 live-take cases joined by a maintainer ruling of 2026-12-06, 21 entries, and one P8-47 cut case by another of 2026-12-12, 22 entries now: see `QUARANTINE.md`). The row's soak ran fresh over the 18-entry list (2026-11-20, one copy of `7a2596d3`):
40 of 40 equal (1420 equal, 18 quarantined, 0 different, 0 failed each time), **a full replay at `--workers 6` taking 625 to 737 s** (572.6 to
673.2 s by the harness, loadavg up to 31 from other work) and **at `--workers 1` 3161 to 3401 s** (3079.0 to 3161.3 s by the harness); five wait cases left it for a range (`range-ready-polls`, `ready-timeout-polls-in-reason`: a bound from `presence.FIRST_POLL`). A replay that
reads a shown colour is never quarantined: `bt-ls4-username-beside-a-password` read the planted magenta in 1 decoded frame in 1 of 7 loaded
replays (the stale frame a non-sticky shield leaves), so its case stopped asking the non-sticky e-mail echo absent from the whole film and keeps the sticky
password echo absent (the stricter twin `bt-ls4-username-beside-a-password-window` asks the e-mail absent inside the shield's windows, `files.must[*].windows` below). The Exact-field refusal is `conformance.tests.test_conformance_harness.TestNormalisersCannotTouchExactFields` (`check` also
refuses an entry or normaliser that names one; a planted `stdout.verdict` rule and a planted `stdout.arm` normaliser were each refused in a `/tmp` copy).

## The Rust front binary, the routing table and the stamp (P8-20)

`rust/crates/iris` is the front binary: it parses every verb and flag with a port of the frozen CLI's `argparse` (its grammar is generated
from `iris.cli.build_parser()` by `tests/front_grammar.py`, and 25,000 recorded parses replay through it in `cargo test -p iris`), consults ONE
compiled-in routing table (`rust/crates/iris/src/route.rs`, `SHIPPED`: P8-20 shipped every verb on Python and each porting row flipped its line; since P8-48c stage 2 NO line is `python`), answers what the table says is
native, hands everything else to the frozen Python by `exec` (argv, stdin, environment, pid, exit code, stdout and stderr are the Python's own),
and stamps `rust` or `python` into `IRIS_IMPL_LOG` (C-17). The harness runs it, never `bin/iris`, when told it is one:

    cd rust && cargo build -p iris                                           # the shipped build: no row-scoped door
    cd rust && cargo build -p iris --features conformance                    # the one build that reads IRIS_ROUTE_TABLE and IRIS_FRONT_PYTHON
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --route-table '*=usage' --expect-native P8-20 --owner P8-20
        # the row's own cases: the front answers its usage errors, equal, every case stamped `rust`. The table is accepted because the BUILD says every argv of these cases resolves native
        # (a usage error is the front's own answer); `--route-table '*=usage'` over a case that runs a verb is refused, see below. Since the cutover no run reaches the Python (the harness
        # copies, runs and needs none), so the all-Python transparency run of P8-20 (`--route-table '*=python' --expect-python`) is gone: it is refused `route-table-hands-to-python`

`--front` says `$IRIS_BIN` is a front. It names no Python (a conformance build finds a checkout by LAYOUT, the nearest directory above the binary that holds `bin/iris`
beside `iris/cli.py`, and none when there is none), copies nothing, and for a case with an `install` step it first PROBES the binary (`execute.conformance_problem`: `IRIS_ROUTE_TABLE=sessions=fail`
makes a conformance build answer `iris sessions` with exit 70 and `a native entry forced to fail (conformance build)`, a release build lists the sessions) and refuses a release build,
`not-a-conformance-build`, because it would run the case unfaulted; an `install.edit` PAIR with no `rust_seam_env` door that is not on `execute.SEAM_COMPOUND` (the five compound cases and why each extra pair is a no-op: the four GIF cases' `frames = 3` pair is carried by the other pair's one named value, and the C-10 viewport case's reader loop by `IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY`), or two pairs that write one variable, is `seam-has-no-door` or `seam-pairs-collide`, at record and at replay: a half-armed fault is never run.
`--route-table` (implies `--front`) hands a conformance build the table:
a comma list of `PATH=HANDLER` or `PATH=HANDLER:--flag+--flag`, `PATH` a parser path with `/` for the space (`shoot`, `session/open`), `(root)` or `*`;
`HANDLER` is `python`, `usage` (the front answers this parser's usage errors and its `-h`; a clean parse has nothing native to run), `shoot` (the one-shot's early answers), `mcp` or `fail` (a native entry that
fails, the control that a native failure is never retried in Python). **The harness accepts a table only under which every argv it is about to run resolves to the front's OWN answer.** Three roads reach the Python, and `python` is only the first: a
`python` entry, a `usage` or `mcp` entry on a clean parse (`Why::NothingNativeToRun`), and a flag outside an entry's `:flag+flag` list (`Why::FlagOutsideNativeSet`; both in `route::resolve_in`). The harness does not re-implement that router: before each case it asks the conformance
build (`IRIS_CONFORMANCE_RESOLVE=1` makes it print `native` or `python: <why>` and run nothing; `execute.hands_over_refusal`), and a `python` answer is the named refusal `route-table-hands-to-python`, at replay (a record takes no table, and a
Rust record is stamp-checked below), before the case runs, whether or not the frozen tree is on the box and for an `install` case as for any other. A build with no such door is `not-a-conformance-build`; an answer it cannot read is `route-resolution-unreadable`. After the run the binary's own stamp
is read too: a `python` line (an MCP tool call a table hands over, which the dry run of `iris mcp` cannot foresee) is the same refusal, at record and at replay. An entry that names no parser is ignored in silence, so a misspelt verb leaves
the verb where the shipped table has it (native) and the stamp is where it shows. Neither variable can be named by a case
(`schema.RESERVED_ENV`) and neither exists in a golden: a golden is recorded from the frozen `bin/iris` (`record --oracle frozen` refuses `--front`) or from the Rust front by the reviewed-by-hand rule below.

**`iris mcp` is the Rust server in the shipped table since P8-46 (D-16, 2026-12-10).** An MCP case replays through the shipped front with `--front` and NO `--route-table`
(`mcp=mcp` is the same entry, kept so a run can name it; `mcp=python` hands the server back to the frozen Python), and `--expect-native <owner>` wants a `rust` stamp
for each `tools/call` (a case with no call has no stamp, and a front that handed `mcp` to the Python would write one `python` line at the hand-off, which fails
`stamp-python`). The shipped build serves it too, with no conformance feature: `rust/crates/iris/tests/front_binary.rs` holds that, `mcp_sigint.rs` and `config_guard_door.rs`
run it from the shipped binary.

`--expect-python` was the transparency half of the stamp check (a case not expected native failed `stamp-missing`, `stamp-garbage`, `stamp-rust` or `stamp-count`). **It can no longer pass through a front:** a run the binary stamped `python` is
refused `route-table-hands-to-python`, and a table that would make one is refused before it runs, so the flag survives only as the unit-tested half of `suite.stamp_failures` and goes with the frozen Python.

## `iris doctor` and `iris browser install` (P8-21)

`doctor` is the first verb the shipped table answers natively (`rust/crates/iris/src/route.rs`, `SHIPPED`: native for `--json` and no flag; `--media` went whole
to the Python until P8-48 stage 3, which answers it in Rust: the eight `doctor-media` cases replay `--front --expect-native P8-48` equal, with the one entry `doctor-media-install-hint`). The row replays 32 of 32 cases equal and stamped `rust` through the shipped front, with one listed difference (the entry
`doctor-install-hint`, C-21):

    cd rust && cargo build -p iris
    IRIS_BIN=<front> python3 -m conformance.harness replay --front --expect-native P8-21 --owner P8-21 --workers 6 --expect-cases 32
        # 32 equal, all stamped rust
    IRIS_BIN=<front> python3 -m conformance.harness replay --front --expect-native P8-48 --id <the eight doctor-media ids>
        # the eight `doctor --media` cases (now P8-48, native since its stage 3): equal, stamped rust (8 of 8 measured at the cutover harness; stamped python as of P8-21). The four `session close` argv cases are P8-34's and replay
        # through the shipped table the same way

`iris browser install` has no Python golden, so the harness has no case for it: its suite rows are cargo tests (`rust/crates/iris-browser/tests/`,
`rust/crates/iris/tests/browser_install.rs`, `doctor_native.rs`). A conformance build reads `IRIS_BROWSER_PLATFORM` and `IRIS_BROWSER_MIRROR` (a release build
reads neither); neither is a case variable (they are not `IRIS_*` variables a recorded Python run could honour).

## The settle sampler, the console and network arms and `--ready-*` (P8-28)

The sampler (`iris-ritual/src/settle.rs`), the console and network evidence (`console.rs`, `netwatch.rs`) and the readiness parser and wait (`ready.rs`) are native, with
every window read from one table (`consts.rs`) that `conformance/tools/settle_contract.py` holds to the live Python (`tests/test_settle_contract.py`,
`iris-ritual/tests/settle_contract.rs`). The row's cases are the 23 `rd-ready-*` refusals (`--ready-*` flags `cmd_shoot` refuses before any browser):

    cd rust && cargo build -p iris --features conformance
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --route-table 'shoot=shoot:--json+--out+--outside-root+--window+--dpr+--allow-scheme+--allow-all-hosts+--allow-host+--allow-internal-hosts+--settle+--ready-role+--ready-name+--ready-nth+--ready-text+--ready-timeout' --expect-native P8-28 --owner P8-28 --expect-cases 23
        # 23 equal, all stamped rust

The 16 `settle` cases and the one `network` case moved to P8-30 by name (C-16): their goldens carry the readings of the checks and the frame survey, so the sampler's half
of each is held to the golden by `iris-ritual/tests/settle_real.rs` instead. A page whose `--ready-*` condition is valid reaches the page and the run STOPS (exit 70): the
page reads of a condition are P8-35 to P8-37's.

## The page checks, the planted proof, graduation and the two side entry points (P8-29)

The five checks are native readings in iris's isolated world (`iris-ritual/src/readings.rs`, `contrast.rs`, `visual.rs`, `clipping.rs`, the arms in
`verify.rs`), `checks.gate` and the planted proof are `checks.rs` and `proof.rs`, and the graduation ledger (C-15: the Python's key scheme) is
`graduation.rs`. `python3 -m iris.checks` and `python3 -m iris.graduation` are `iris checks` and `iris graduation status|record` (C-26, additions under
C-13; no routing-table entry, no golden: the Python has no such verb). The row's cases are the 59 `checks` shoot cases, answered WHOLE by the row-scoped
`shoot` handler for a page that carries no frame, canvas, hover-gated rule or dialog; the other four tags have no golden (`coverage_reasons.py`
`TAGS_WITHOUT_CASES`, `rust-only`) and are proved by cargo tests:

    # build the conformance front in a sweep copy of the COMMITTED tree, then
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --route-table 'shoot=shoot:--json+--out+--outside-root+--window+--dpr+--allow-scheme+--allow-all-hosts+--allow-host+--allow-internal-hosts+--settle+--ready-role+--ready-name+--ready-nth+--ready-text+--ready-timeout+--contrast+--a11y' --expect-native P8-29 --owner P8-29 --expect-cases 59
        # 59 equal, all stamped rust
    cd rust && cargo test -p iris-ritual --test planted_real --test checks_contract --test page_scripts && cargo test -p iris --test side_pair

The one case that moved: `st-vt-modern-colour-10` (a page that paints a canvas) is P8-30's now (`shoot-default`, C-16), because its census and paint read are the later
row's. Four parity facts the row's tests hold: the 11 planted pages all prove (every must-fail page fires its own `fail:`, every twin
passes), a missing planted file demotes that check's `fail:` to `unverified:unproven-check`, `iris checks` exits 0, 1 and 2 on the same setups as the Python, and a
graduation row recorded by either side is read equal by the other. `conformance/tools/checks_contract.py` writes the data the Rust tests read (`tests/test_checks_contract.py`
keeps it fresh).

## `iris serve` and `iris down` (P8-32, slice B)

Both are whole in the shipped table, so every invocation (`-h` included since P8-48c stage 2) is answered by Rust and stamped `rust`. The row's 21 cases that need no `verify` (tags `serve`, `down`, `remote`, `sessions` and
`security-containment`; the `sec-contain-*` ones are the forged registry records of P8-09, run through the real `down`) replay equal through the conformance front, and the cases of P8-13 and P8-34 that run
`down` or `serve` are now answered by Rust too:

    cd rust && cargo build -p iris --features conformance
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-32 --owner P8-32 --id <the 21 ids> --expect-cases 21
        # 21 equal, all stamped rust (7 s)
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --id reg-version-one-servers-is-read,reg-version-two-is-refused-down,reg-version-two-is-refused-servers,bt-sess-down-sessions-carries-a-state
        # 4 equal, stamped rust

No case starts a REAL dev server: `servers.start` refuses under `IRIS_TEST_CLOCK`, a profile file's `start` (format 2, behind the owner-only guard) names a command (`npm run dev`, `npx vite ...`) that is not on the harness's `PATH` (python3 only), so what a
case can say of `serve` is its refusals and `start-failed`. One kind of case starts a STAND-IN: `record` over the profile file `demo-serve` (P8-44 stage 4b, `tools/st22_p844_start.py`, the file is `tools/neutral.py`'s) plants a stub `npm` in the case's own `bin` directory that runs a python3 static server, which is how the start, the take and the stop are all recorded from the frozen Python; the leak arm (a server nobody can account for) would hold the profile's fixed port 4321, so it is a differential cargo test (`rust/crates/iris/src/record_cli.rs`, `tests`), not a case. The server trees are cargo tests with real processes: `rust/crates/iris-ritual/tests/servers_clock.rs` (the two C-10 waits), `servers_tree.rs` (the `npx` then `vite` wrapper killed during
`down`, a `setsid`'d worker, a server started by the Python and stopped by Rust and the reverse, the strangers), `servers_records.rs` and `rust/crates/iris/tests/serve_down_native.rs` and `serve_down_differential.rs` (the real CLIs, in every pairing,
and the same setup and argv through the front and `bin/iris`, byte for byte).

## `iris verify`, `--stay` and sandbox copies (P8-32, slice C)

`verify` is a WHOLE native entry since P8-48c stage 1 (`flags: None`; `verify_cli::NATIVE_FLAGS` is gone): `--keyboard` joined at P8-36, the sign-in of `verify remote-demo` and `verify remote-demo@...` (a remote profile file) and `--after` at P8-39, and `--device` and `--widths` last, so no flag and no name is handed to the Python from argv (until P8-32 to P8-39 they were, stamp `python`). The 43 cases of `conformance/cases/P8-48c/` (`conformance/tools/st_p848c_size.py`, tags `verify-device` and `verify-widths`) replay `--front --expect-native P8-48c --owner P8-48c --workers 2` equal and stamped `rust`. The row owns 105 cases now (`conformance/cases/P8-32/`):
the 29 `st-c32-*` ones of this slice (`conformance/tools/st9_c32.py`, recorded from the frozen Python: eight `shoot --stay` runs, 17 `verify` profile-field cases each with its control, a page
behind a pinned certificate that reaches `pass` and the wrong pin that never does, two remote-host refusals), the four `verify` cases that reach `refused:no-browser` (they declare nothing for the
reason fields and are held by the `no-browser-reason-wording` entry, which masks three exact sentences and nothing else), and the earlier slices'. Two harness additions: `fixture.tls: "devhost"`
(a self-signed certificate that also names the shared remote host, the shape a sandbox pins) and the placeholder `$FIXTURE_SPKI` (the base64 SHA-256 of that certificate's SubjectPublicKeyInfo, made
with the `openssl` tool, which the harness REQUIRES: a case that needs it fails without it, never skips). A sandbox case declares its sandbox in `state` (a `sandboxes.json` whose `spki` is `$FIXTURE_SPKI` and whose `ca_file` is `$FIXTURE_CA`) and `shoot`s `https://<remote host>:$FIXTURE_PORT/...`, because every sandbox copy is a copy of the remote profile file `remote-demo` (seeded by the case, `tools/neutral.py`), which signs in, so `verify remote-demo@...` cannot show the pin before P8-39; the remote host's name with this run's fixture port is turned into `$FIXTURE_PORT` in the observed answer.

**Help, the root and the text of a usage error are the front's since P8-48c stage 2.** `-h` and `--help` print the frozen CLI's own help (embedded, 80 columns, `rust/crates/iris/src/help/`, generated by `tests/front_grammar.py`), the root is `usage`, and the usage error of an argument that is not plain ASCII, or not UTF-8, is the Python's byte for byte. 45 cases, owner `P8-48c`, written by `conformance/tools/gen_front_cases.py` (tags `help`: 40, `argv-text`: 5) and recorded from the frozen Python, replay through the SHIPPED table (no `--route-table`), every one stamped `rust`; a lone-surrogate case holds the JSON escape `\udcff` in its `argv`, which the harness hands the child as the byte 0xff:

    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-48c --id <the 45 fr-help-* and argv-text ids> --expect-cases 45
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-20 --owner P8-20 --expect-cases 31      # the usage cases of P8-20, now through the shipped table
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --route-table '*=python' --id fr-help-shoot,fr-help-root,fr-surrogate-escape-verb      # the control: refused `route-table-hands-to-python` for all three, nothing runs (this was the hand-over to the Python by name)

**`prove`, `sweep` and `learn` pin a sandbox natively since P8-48c stage 3 (D-14, D-21a).** A sandbox name (`remote-demo@p5`) and a `--url` or learn url on the remote host's name used to go whole to the frozen Python from argv (`Why::SandboxOrigin`, now retired and never produced); they take D-14's private certificate store and leaf check at the one launch, and every document of the run is read as it commits. Eight cases, owner `P8-48c`, tags `prove`, `sweep` and `learn` (`conformance/tools/st_p848c_pinned.py`, recorded from the frozen Python twice, the `tls: devhost` fixture and a `sandboxes.json` as in `st-c32-shoot-pinned-certificate-reaches-pass`): `prove --url` of the true sandbox (`proven`), the wrong pin (`refused:not-passing`), `prove --repo remote-demo@p5` with the sign-in, `sweep remote-demo@p5` with the sign-in and its wrong pin, the same two over `iris_sweep`, and `learn` of the true sandbox. They replay equal and stamped `rust` through the shipped table. **What is NOT a golden, because the frozen Python passes it** (the hole D-14 closed; held by Rust tests in `crates/iris/tests/sandbox_pin_doors.rs` and `crates/iris-ritual/tests/sandbox_pin_real.rs`): a document served under a certificate the browser accepts and the pin did not sign (each verb, each later document: a second route, a bounce hop, the reload after the sign-in), an allow-host the pin would vouch for, and a `learn` of a WRONG pin (the Python films Chrome's own error page and prints `learned`). The two wrong-pin `sweep` cases ignore `home/.local` in their file-tree comparison and nothing else: the frozen Python's Chrome creates its NSS store under the run's `HOME` to refuse the certificate, a pinned Rust run keeps a private `HOME` inside its profile directory (D-14 trap 8). P8-41, P8-42 and P8-43 replay equal (29, 25 and 31) and so do the 31 sandbox-named cases (`remote-demo@`, `devhost`, `remote-demo.example.test` in the case): `IRIS_BIN=<front> python3 -m conformance.harness replay --front --expect-native P8-48c --id <the eight st-p848c-pinned-* ids> --workers 2 --expect-cases 8`. P8-41's two seam cases need the conformance build (`cargo build -p iris --features conformance`).

**The odd inputs are answered natively since P8-48c stage 4 (D-21, D-21b), and the shipped table has no Python entry.** 35 cases, owner `P8-48c`, tags `act`, `observe`, `measure`, `look`, `baseline`, `session-open`, `prove` and `learn` (`conformance/tools/st_p848c_odd.py`, recorded from the frozen Python three times, equal but for the bound `session`): an empty `--session`, `--url` or `--repo` is "not given" and answers `unknown repo None` (or `''`), `act --session ""` is `no-such-session`, `prove` with no target (no browser: `unverified` over a `null` url; with one: `refused:not-passing`, `no host in url None`), `prove --url ""` is `refused:scheme`, and an integer past 64 bits prints exact (`observe --budget`, `look --grid`, `look --at`, `measure --dpr`). They replay equal and stamped `rust` through the shipped front: `IRIS_BIN=<front> python3 -m conformance.harness replay --front --expect-native P8-48c --owner P8-48c --workers 2 --expect-cases 131`. WHAT IS NOT A GOLDEN, because the Python ends in a traceback or answers the verb's own: `look --repo REPO` with no `--route` (`AttributeError`; over MCP the frozen server answers it as a tool error, `iris_look failed: AttributeError: ...`, and so does the Rust, with the true sentence), `learn` of `http://[::1` with a browser or `--write` (`ValueError`; no MCP tool), and everything D-21b refuses by name (a configuration location, a temporary or working directory or an artifact root that is not UTF-8, `record` of a flow name and `cut --gif` with no checkout above the binary): Rust tests (`rust/crates/iris/tests/no_python.rs`, `media_native.rs`, `cut_native.rs`, `config_guard_door.rs`, `doctor_media_native.rs`) and the intended differences `non-utf8-path-is-refused-by-name`, `a-traceback-is-a-named-refusal` and `a-shipped-build-needs-no-install-tree` (which replaced `no-install-tree-is-a-named-refusal` at the cutover) in `ALLOWED-DIFFERENCES.md`. **The seam cases (an `install.edit` that renames a CDP command, the forced slot pool) replay through the CONFORMANCE build and not the shipped one**, as they did before this row (`cd rust && cargo build -p iris --features conformance`, then `--front --expect-native <owner> --id <the seam cases>`): the Rust-side seam is a conformance-build door. **`dr-installed-browser-is-not-counted` (P8-21) is RETIRED** by the discovery switch (P8-27's rule, moved by this stage): its golden is `paths.py`'s discovery, which never looks in iris's data directory, and with no browser verb on the Python the shipped front looks there (hashing the build against its receipt at use); `rust/crates/iris/tests/doctor_native.rs` holds both halves (the shipped table judges the installed build, and `IRIS_ROUTE_TABLE=verify=python` on the conformance build still answers what the Python answers).

The browser cases need the pinned `chrome-headless-shell` (`needs: browser`, `$REAL_CHROME`), so replay them with two workers on this box (the pool of browser slots is 2 since the 8-CPU cap;
goldens that print the pool were recorded at 4, an environmental difference the frozen Python shows too):

    cd rust && cargo build -p iris --features conformance
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-32 --owner P8-32 --no-browser --workers 2 --expect-cases 32
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-32 --id <the browser ids, in chunks of about 25> --workers 2

Five cases left the row by name (C-16): `bt-aah-observe-url-names-the-resolver-policy` to P8-35, and `st-cli-verify-an-after-flow-that-answers-a-dialog`, `bt-sbx-hostile-name`, `bt-sbx-verify-undeclared` and
`bt-sbx-verify-unsafe` to P8-39; each replays equal and stamped `python` under its new owner. The cargo tests that hold what no case can say: `iris-ritual/tests/tls_differential.rs` (140 scenarios against
the frozen `iris.preflight.check`), `tls_pinned.rs`, `tls_sweep.rs`, `tls_name_hash.rs`, and in the `iris` crate `down_sessions_live.rs` and `verify_server_native.rs`.

## Device, `--widths`, `snap` and `baseline` (P8-33)

`shoot --device` and `shoot --widths` are native (`shoot::NATIVE_FLAGS`), and `snap` and `baseline` are whole native entries in `route::SHIPPED`; a `baseline` of a sandbox name (`--repo x@y`) or of a url on the remote host's name went whole to the
Python from argv until P8-39 and is pinned natively since (D-14). The row's cases replay through the shipped table, with no `--route-table`, and every one is stamped `rust`:

    cd rust && cargo build -p iris --features conformance
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-33 --owner P8-33 --workers 2

`st-p833-*` are the cases the row adds, written by `tools/st10_p833.py` and recorded from the frozen Python: every sentence of `emulation.check_viewport` on `snap` and `baseline` (no browser), the five refusals of `--device`
(no browser), and `baseline compare` with a tolerance a caller got wrong against a name with no baseline (a real browser: `unverified:no-baseline` carrying the tolerances it WOULD have used, which is the answer
that does not lean on a stored stamp, so it is equal across implementations whichever stamp is stored). Four cases came with the third review round's fixes: `st-p833-baseline-record-pair-is-refused-whole` (a foreign `home.json` under `--outside-root`: the pair is refused whole and no `home.png` appears), `st-p833-baseline-record-sized-one-shot` and `st-p833-baseline-compare-sized-one-shot` (the `viewport` block of a one-shot launched at a size is the ten keys of `emulation.launch_record`, no `settled`, no `restored`), and `st-p833-baseline-record-repo-remote-demo-is-the-plain-path` (`--repo remote-demo` is a remote profile file and no sandbox: decided native, no browser so it never dials the remote host). The row owns 50 cases. Nine cases left the row by name (C-16), all to P8-44 (`record`): the `bt-rh-*` and `bt-wrh-*` rehearsals and
`bt-tab-cli-record-refuses-keep-tabs`. The four `sec-num-baseline-*` cases now parse their answer as JSON (it is `refused:no-browser`, not a parser refusal, as their old note said) and the entry
`no-browser-reason-wording` masks the one more exact sentence they reach. The Rust side of the C-10 viewport seam is `IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY=<width>` (a `conformance-seam` build; P8-40 reads it).
The cargo tests that hold what no case can say are in `rust/crates/iris-ritual/tests/`: `emulation_real.rs` (T-15, T-20, `scale_of`, every device, the per-call viewport), `emulation_standin.rs` (the take-back, the
order a real Chrome only sometimes picks), `emulation_door.rs` (one door), `baseline_real.rs` (the store and the diff, and the Python-stamped sidecar that D-13 lets through) and `page_scripts.rs`.
## The upload door (P8-38)

`session open --allow-uploads DIR` (with `--max-upload-mb`) is native: the root is judged before any browser exists, in the frozen Python's order (the `--window`, `--device` and `--owner` checks of `cmd_session_open`, then in `open_session` the
host list, the root, the cap, `--keep-tabs` beside a device, the owner again and the scheme policy), and `iris upload` from a shell can answer only the registry's refusal (T-25: a CLI process holds no CDP pipe), natively since this row. The row's 39
cases replay through the shipped table, no `--route-table`, every one stamped `rust`:

    cd rust && cargo build -p iris --features conformance
    IRIS_BIN=<conformance front> python3 -m conformance.harness replay --front --expect-native P8-38 --owner P8-38 --workers 2

`sec-upload-cli-*` (10) are P8-09's adversarial cases (a root that is `/`, a home, a link to `~/.ssh` or to iris's state, a credential directory, a relative or missing root, no session); `st-p38-*` (29) are written by `tools/st16_p838.py` and recorded
from the frozen Python: the ORDER of the refusals around a bad root (host list, then root, then the scheme policy and `--keep-tabs` with a device; the owner tag beats the root because the CLI judges it first), a good root that reaches the next
check, the `opened` result of a held session that opted in (a real browser: the `uploads` block, the reason clause and the cap's clamp notes, seven and a negative and a non-finite one), a probe that leaves nothing behind, and the verb's refusal
for a session another process holds, one nobody recorded and a name with a quote. The nine real-browser cases need the pinned `chrome-headless-shell` and fail without it. **The 41 MCP `upload-adversarial` cases stay stamped `python`** until P8-40
puts `IRIS_UPLOAD_ROOTS` and `Session.uploads` behind the MCP server: no case moved by name in this row. What no case can say is in cargo tests, `rust/crates/iris-ritual/tests/`: `uploads_door.rs` (every refusal against files the test plants),
`uploads_real.rs` (the page is handed the private copy and never the caller's path, a read-back mismatch is `unverified`), and `uploads_differential.rs`, which runs every judging function and the verb over one fixture tree through the Rust and through
the frozen worker `tests/uploads_differential_worker.py` and compares each answer whole (the one mask, NTFS 8.3 `NAME~N`, is counted and named in its header).

## The `--user-data-dir` check on a recorded session (C-10, 2026-11-24, a change under the freeze)

`iris/procs.py` and `iris/session.py` (`Registry._kill`, and `adopt(check_user_data_dir=True)` from `session._teardown_recorded`): a recorded session is signalled only if the live process's OWN command line carries `--user-data-dir=<the recorded text>`, read once per decision between two reads of the start time (the Rust has made the same check since P8-18). The check is made at the signal and nowhere else: no view, listing, cap, touch, TTL or reaper claim changes, and the Python keeps no held-record state. A record that fails it is refused at the signal: `session close`, `down --sessions` and `session close --everyone` answer `identity-unconfirmed` with the Rust's own sentence, and at the reaper nothing is signalled, the record and the profile directory stay and `reaping: true` is written as before. Servers are untouched. The cases are `sec-contain-stranger-without-user-data-dir-close` and `-sessions` (both P8-34) and `-down` (P8-32); `-sessions` is a record past its deadline, so the reaper at the entry is the door, the answer lists the record with `reaping: true`, and `IRIS_BROWSER_SLOTS=4` keeps the slot pool's size off the box's CPU count. Each asks for a stranger whose command line carries no profile directory with `stranger_user_data_dir: false`, over a record with the stranger's TRUE pid, group, exe and start time and a REAL profile directory iris would name, so only the command line can tell it from a browser. Before the change the frozen Python SIGTERMed the stranger at each door. The Rust `iris-state-doors` replay (above) reads `-close` and `-down` equal and leaves `-sessions` out, by that exact name and nothing else (P8-34 owns it: the Rust listing leaves such a record out).

**`files.must[*].keep` (P8-46 stage 5).** A `json` file item may carry `keep`, a non-empty list of dotted key paths through objects (`timeline.steps`, `timeline.cursor.clicks`), none inside another: the case then compares those subtrees at their own place and nothing else of the file (`harness/execute.py` `project_keep`), and the record holds `keep_missing`, every path the file lacks, so a file without them differs from a golden that has them and is never an empty comparison. The bytes are still read whole for `forbid`. It exists for the live take's sidecar, whose film, container and file blocks carry measures that move run to run and are not what a case about the timeline's rows asks. `bt-lt-a-batch-has-gate-targets-and-own-windows` is the one case that uses it; the load refusals and the projection have `tests.test_conformance_harness` controls.

**`files.must[*].windows` and a colour `within` one (P8-46 stage 3).** A `film` item may carry `windows`, and a colour may name one with `within`: the colour is then counted over the decoded frames inside the window only, `absent` from every one of them or (`expect: "every"`) in every one of them. A window is `{name, from, where, sidecar, inset_s, min_frames, outside_min}`: `from` is `steps` (the rows of the take's own sidecar `timeline.steps`, their `start` and `end`) or `film_gaps` (`t0` and `t1`), `where` the keys a row must equal (`{"verb": "type", "name": "Email"}`, `{"why": "shield"}`), `sidecar` a json file under the case's private root. Decoded frame `i` is at `i / 10` s (`filmprobe.FPS`) and film seconds start at 0, as the sidecar's do. The tolerance is `inset_s` (`schema.MIN_WINDOW_INSET_S` 0.2 to 2.0 s: at least two decoded frames) taken off BOTH ends of every span; a frame nearer an edge can still hold the picture from before the shield rose, or the first one after it came down. It is held to a measure, never masked: the probe reads the film's OWN frame times (`filmprobe.source_times`, `ffmpeg showinfo -fps_mode passthrough`) and records `covered` only when the first picture the film holds at or after each span's start came within `inset_s` less one decoded frame, so a box so loaded that the compositor painted late is `film-window-uncovered`, never a smaller window. The record holds booleans only (`read`: the sidecar names a span; `frames_in`: at least `min_frames` frames inside; `frames_out`: at least `outside_min` frames clear of every span, so the window is not the whole film; `covered`), because a frame count moves run to run. The comparator names each failure: `film-window-unread`, `film-window-thin`, `film-window-open`, `film-window-uncovered`, and a windowed colour breaks as `film-colour-shown` or `film-colour-missing`. Two kinds of window, on purpose: a `film_gaps` window is the camera's own claim (a port whose shield never rose writes no span, so it is `film-window-unread` or `-thin`, never a pass), and a `steps` window is the call's span, which no shield claim produces (a shield that never rose leaves the call and the colour in it). `conformance.tests.test_conformance_harness.TestFilmWindowsBite` holds the controls on synthetic films: a colour outside the window is not counted and the mutant of `filmprobe.window_frames` that ignores the window counts it (red), a colour inside it is found, a colour in the inset is the tolerance, a hole in an `every` window is named, a one-picture-a-second film is `uncovered`, and the schema refuses every window that could check nothing. `bt-ls4-username-beside-a-password-window` is the case that uses it (a P8-14 ruling: the e-mail's echo absent from every frame while its shield is up). The stale frame a non-sticky shield leaves when it LIFTS is a frame after a span's end, so it is outside every window by construction and the case cannot flap on it; the twin without the suffix keeps the whole-film card and password echo.
