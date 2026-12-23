//! The routing table (SPEC C-6) and the decision it makes from argv alone.
//!
//! An entry is a parser path (`shoot`, `session open`, or the root) and one of: Python, or native for a named flag set.
//! The decision is made before anything runs: the argv is read by [`crate::argparse`], the deepest parser it reached
//! names the entry, and an invocation that uses any flag outside the entry's native set goes WHOLE to the frozen Python.
//! Nothing is split between the two, and a native answer that is a failure is never retried in Python: the only place
//! a second implementation is chosen is [`decide`], before the call (invariant I-2).
//!
//! Since P8-48c stage 2 the front answers every `-h` and `--help` with the frozen CLI's own text (generated, `help/*.txt`, fixed at 80 columns), the root
//! entry (no verb, an unknown verb) and every usage error whatever characters it holds, and an argument that is not UTF-8 is read as the Python reads it
//! (`os.fsdecode`, [`read_argv`]) so a usage error or help is exact; one that reaches a verb's own work is refused by name ([`NON_UTF8_STATE`], D-21b).

use std::ffi::OsString;

use crate::argparse::{self, Kind, Parsed};
use crate::grammar::PARSERS;

/// What a native entry runs once the argv has parsed cleanly. A usage error needs no handler: when an entry is native
/// the front answers its parse failures itself, because the parser is the front's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handler {
    /// Nothing runs natively for a clean parse yet: the verb itself is still the Python's. This is what every row before
    /// the one that ports a verb has to say "the Rust answers this verb's usage errors" with.
    Usage,
    /// `iris doctor` (P8-21): the report, answered natively for the flags it carries (`--json` and, since P8-48 stage 3, `--media`: the launch-based media check, CLI only).
    Doctor,
    /// `iris profiles` (P8-22): the listing a dashboard reads, answered natively for `--repo` and `--json`.
    Profiles,
    /// `iris sessions` (P8-22): the registry's listing and the slot pool, written nowhere.
    Sessions,
    /// `iris ports PORT` (P8-22): who has a socket on a port.
    Ports,
    /// `iris flow validate PATH` (P8-22): the first user of `iris-script`. `flow save` and `flow run` need a session and none is live in a CLI process, so each answers the registry's refusal natively ([`crate::flow_cli::answer`], P8-39); the
    /// action is a positional, so [`decide`] reads it from the parse and not from the flag set.
    FlowValidate,
    /// `iris serve REPO` (P8-32): a dev server started as a supervised tree, never a remote one (I-13).
    Serve,
    /// `iris down [REPO] [--sessions]` (P8-32): sessions first, then the server and the children it moved out of its group; the reap on entry is native.
    Down,
    /// `iris session open` (P8-34): a session opened, held or probed, recorded in the registry the Python reads. Native for [`crate::session_cli::OPEN_FLAGS`] (`--login` since P8-39; `--keep-tabs` and `--allow-downloads` since P8-37, `--allow-uploads` since P8-38); a remote-host url is pinned
    /// natively since P8-48c stage 3 and [`crate::session_cli::decide_open`] answers every invocation, so nothing of it is left to the Python.
    SessionOpen,
    /// `iris session close [SID] [--all] [--owner TAG] [--everyone]` (P8-34): by record and identity, never a session another process holds LIVE unless it is named.
    SessionClose,
    /// `iris session list` (P8-34): the registry's listing, the same function as `iris sessions`.
    SessionList,
    /// `iris snap --session SID` (P8-33): session-only, so from the CLI the answer is the registry's refusal (or `refused:viewport` before it); the picture is the MCP server's.
    Snap,
    /// `iris baseline record|compare` (P8-33): a one-shot over `--url` / `--repo` through the in-Chrome diff, and the refusals of `--session` (no session is live in a CLI process).
    /// A sandbox name or a remote-host url is pinned natively (P8-39, D-14): `baseline` takes the private certificate store and the leaf check at its launch.
    Baseline,
    /// `iris verify REPO ROUTE` (P8-32): a profile's route through the same browser and the same judge as `shoot`, with what the profile declares (its `settle`,
    /// `ready`, canvas routes, `optional_requests`, `scrolls_horizontally`, `stay`, `recur`, `contrast`, `a11y`), the dev server it may start and stop, a sandbox copy and
    /// the remote barrier. Whole since P8-48c stage 1: every flag is native (the sign-in of a profile that signs in and its sandbox copies since P8-39, `--device` and `--widths` last).
    Verify,
    /// `iris prove` (P8-41): break the page on purpose and check iris notices, through one browser for the whole run (`iris_ritual::prove`). Whole: no flag is left to the Python. A sandbox name
    /// and a remote-host url are pinned natively since P8-48c stage 3 (D-14, D-21a); a run with no target (or an empty one) is answered natively since stage 4.
    Prove,
    /// `iris sweep REPO` (P8-42): every route of a profile in ONE browser (C-11), then its states, the compact frame rows and the cross-route arm (`iris_ritual::sweep`). Whole: no flag is
    /// left to the Python. A sandbox copy is pinned natively since P8-48c stage 3 (D-14, D-21a); an undeclared name is refused here.
    Sweep,
    /// `iris record SCREENPLAY` (P8-44, whole since P8-45 stage 4): film a screenplay, or replay it with `--rehearse` (`iris_ritual::recorder`, `iris_ritual::take`). No flag and no screenplay key is left to
    /// the Python: the answers that come before a take exists, a rehearsal, and a take with every step key and header card drawn by the pinned compositor are all native. Nothing is handed to the
    /// Python since P8-48c stage 4: a configuration location that cannot be named is refused by name, and a flow NAME that needs the frozen checkout's `flows/` when none lies above this binary is
    /// `refused:screenplay`. The router test `record_is_a_whole_native_entry_and_answers_what_comes_before_a_take` keeps this entry honest.
    Record,
    /// `iris cut TAKE` (P8-47, stage 2): re-frame a take to 16:9, 9:16 or 1:1 by Chrome (the media crate's `cut`). CLI only: no `iris_cut` tool, and nothing under `mcp/` names the media crate. Whole: every
    /// answer that comes before a browser (the flag and file refusals, the vendored encoder's re-hash, the plan's refusals, the out-path door, the audio door, `refused:no-browser`, the test clock) is
    /// native, and since stages 3 to 5 so are the passes of an mp4, of a `--gif` and of an mp4 with the caller's `--audio`, normalised or not (P8-48 stage 4 ran `--audio-normalize` through the media crate's `ffmpeg`
    /// adapter). Nothing is handed to the Python (P8-48c stage 4): an environment the front cannot name as text is a named refusal ([`crate::cut_cli::decide`]).
    Cut,
    /// `iris media remux SOURCE OUT` (P8-48 stage 2): a take (or any mp4) copied into a progressive mp4 with a real `mvhd` duration by an optional, capability-detected `ffmpeg` (the media crate's `ffmpeg`
    /// adapter, its `pipeline` module). CLI only: no tool names it and nothing under `mcp/` reaches the adapter. Whole: no flag is left to the Python, and nothing is handed to it
    /// (P8-48c stage 4): a temporary directory, working directory or artifact root the front cannot name as text is a named refusal ([`crate::media_cli::decide`]).
    MediaRemux,
    /// `iris learn URL` (P8-43): measure a running app and print a profile stanza (`iris_ritual::learn`), and with `--write` save it as a profile FILE through the out-path door's atomic
    /// writer. Whole: no flag is left to the Python. A remote-host url is pinned natively since P8-48c stage 3 (D-14, D-21a); a url the Python's `urlsplit` raises on is a named refusal where the Python ends in a traceback.
    Learn,
    /// `iris observe` (P8-35): the one-shot (`--url`, `--repo`) is a browser read of the accessibility tree through `iris_ritual::observe`, and `--session` is the registry's
    /// refusal (no session is live in a CLI process). Nothing goes to the Python (P8-48c stage 4: an empty target and an integer past 64 bits are answered here).
    Observe,
    /// `iris measure` (P8-35): where targets are in the viewport's own CSS pixels, a reading and no verdict. `--url`, `--repo` and `--session` as `observe`; a role and name
    /// locator is native since P8-36.
    Measure,
    /// `iris act` (P8-36): from a shell no session is live in the process, so every single-act form answers the registry's refusal (`refused:not-live-here` or `no-such-session`; an empty `--session` is the second);
    /// the verbs are `iris_ritual::act`, driven by a held session (P8-40). `--steps` answers the same refusal with the verb `steps` (P8-37; the batch runner is `iris_ritual::batch`, its caller the MCP server of P8-40).
    Act,
    /// `iris check`, `wait`, `pause`, `tabs`, `tab switch`, `tab close` and `downloads` (P8-37): each drives a session its process holds, and from a shell none is live (T-25), so each
    /// answers the registry's refusal (`refused:not-live-here` or `no-such-session`) in its own words; the verbs are `iris_ritual::{check, wait, tabs}`, driven by a held session (P8-40).
    Held,
    /// `iris look` (P8-35): a capture with a grid and a box on every ref, drawn in a scratch target. `--at` is native since P8-36.
    Look,
    /// `iris mcp` (P8-40): the server loop. A clean parse is never answered by [`decide`]: the process serves (`crate::mcp::intercept`, before the table is read for an answer), so a decision for it is the
    /// Python's (the entry names nothing native to run), and the entry answers the parse failures of `iris mcp --bogus` as every native entry does. On a platform with no server loop (P8-51) that
    /// decision is the one named exception of the routing table.
    Mcp,
    /// `iris shoot` (P8-27 to P8-30): the whole default path, from the target and scheme refusals through the settle watch, the readiness wait and
    /// the page checks to the verdict and the written capture. The SHIPPED table routes here since P8-30, for [`crate::shoot::NATIVE_FLAGS`].
    Shoot,
    /// A native entry that fails, for the test that a native failure is never retried in Python. Not in a release build.
    #[cfg(any(test, feature = "conformance"))]
    ForcedFailure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    Python,
    /// Native for these flags (`None`: every flag of the verb).
    Native { flags: Option<Vec<String>>, handler: Handler },
}

/// The table: one entry per parser of the grammar.
#[derive(Clone, Debug)]
pub struct Table {
    routes: Vec<(&'static str, Route)>,
}

/// The shipped routing table, written out: every parser of the frozen CLI, and who answers it. P8-20 shipped every verb on
/// Python (the router was transparent); the row that ports a verb flips its line here and nowhere else. NO LINE IS `python` since P8-48c stage 2 (the root entry, the last,
/// is `usage`): `the_shipped_table_has_no_python_route` holds it, and a `python` entry exists only in a conformance build's row-scoped table (`IRIS_ROUTE_TABLE`). `mcp` flipped last, at P8-46
/// (D-16): the server is native whole or not at all, so its line moved when the live take, the last held-session tool, was native.
/// `table_names_are_the_grammars` fails when a name here is misspelt, missing or not a parser.
pub const SHIPPED: &[(&str, &str)] = &[
    // the root answers the root parser's own words since P8-48c stage 2: no verb (its usage, exit 2), an unknown verb (a usage error) and `-h`; every `-h` is native, so no entry here is `python`
    ("", "usage"),
    ("doctor", "doctor"),
    ("media", "usage"),
    // whole since P8-48 stage 2: every answer and the run are native (`doctor --media` is stage 3, answered through `doctor`'s own entry; `cut --audio-normalize` followed at stage 4)
    ("media remux", "media-remux"),
    // whole since P8-47 (stages 2 to 5): every answer and every pass is native; `--audio FILE --audio-normalize` was the one request handed to the Python from argv until P8-48 stage 4 ran `ffmpeg` for it
    // (`cut_cli::decide`), held by `cut_hands_nothing_over_for_audio_normalize_since_p8_48_stage_4` below
    ("cut", "cut"),
    ("profiles", "profiles"),
    ("sessions", "sessions"),
    ("ports", "ports"),
    ("shoot", "shoot"),
    ("prove", "prove"),
    ("sweep", "sweep"),
    ("verify", "verify"),
    ("serve", "serve"),
    ("down", "down"),
    ("session", "usage"),
    ("session open", "session-open"),
    ("session close", "session-close"),
    ("session list", "session-list"),
    ("snap", "snap"),
    ("observe", "observe"),
    ("measure", "measure"),
    ("pause", "held"),
    ("look", "look"),
    ("act", "act"),
    ("check", "held"),
    ("wait", "held"),
    ("tabs", "held"),
    ("tab", "usage"),
    ("tab switch", "held"),
    ("tab close", "held"),
    ("upload", "held"),
    ("downloads", "held"),
    ("record", "record"),
    ("flow", "flow"),
    ("learn", "learn"),
    ("baseline", "baseline"),
    ("mcp", "mcp"),
];

/// Every parser path that can start (or probe for) a browser. `doctor`'s readiness and the verbs' own discovery switch to the installed
/// build TOGETHER, and only when none of these still runs on the frozen Python, for any flag (P8-21 and P8-27: a `doctor` that counted a browser a
/// Python verb would not run says `ready` while that verb refuses `no-browser`). Since P8-48c stage 4 the shipped table answers every flag of every one of them
/// (`flow` included: `validate`, `save` and `run` are all native), so the shipped build runs in [`iris_browser::discover::Mode::Installed`] for every verb at once. Not a hand list in spirit: `tests/browser_verbs.py` DERIVES the
/// set from the frozen Python (every verb whose handler reaches `paths.chrome_shell`, `paths.probe_shell` or `browser.Browser`), and
/// `tests/test_browser_verbs.py` fails when this list lacks one of them (`observe`, `look` and `measure` were the ones a hand list missed: they open
/// a session for `--url`/`--repo`). `mcp` is the one extra: the server's tool calls open sessions through a dispatch the graph cannot follow.
pub const BROWSER_VERBS: &[&str] =
    &["doctor", "cut", "shoot", "prove", "sweep", "verify", "session open", "record", "learn", "baseline", "observe", "look", "measure", "flow", "mcp"];

/// The first option string of every flag the parser at `path` has (`-h` excluded), the spelling [`Parsed::flags`] uses: what a native entry's flag set has to cover to answer the parser whole.
#[must_use]
pub fn parser_flags(path: &str) -> Vec<&'static str> {
    PARSERS
        .iter()
        .find(|p| p.path == path)
        .map(|p| p.args.iter().filter(|a| !matches!(a.action, crate::model::Action::Help | crate::model::Action::Version)).filter_map(|a| a.strings.first().copied()).collect())
        .unwrap_or_default()
}

impl Route {
    /// Does this entry answer EVERY invocation of its parser natively because it names no flag set at all (`flags: None`) and runs something for a clean parse?
    #[must_use]
    pub fn is_whole(&self) -> bool {
        let Route::Native { flags: None, handler } = self else { return false };
        #[cfg(any(test, feature = "conformance"))]
        if matches!(handler, Handler::ForcedFailure) {
            return false;
        }
        !matches!(handler, Handler::Usage)
    }

    /// Does this entry, as the entry of the parser at `path`, answer EVERY invocation of it natively: it runs something for a clean parse (not a usage-only entry, not a forced failure) and
    /// its flag set, when it names one, covers every flag the parser has? An entry that lists its flags (`doctor`, `shoot`, `session open`) is whole exactly when the list is the parser's own.
    #[must_use]
    pub fn answers_every_invocation_of(&self, path: &str) -> bool {
        let Route::Native { flags, handler } = self else { return false };
        #[cfg(any(test, feature = "conformance"))]
        if matches!(handler, Handler::ForcedFailure) {
            return false;
        }
        if matches!(handler, Handler::Usage) {
            return false;
        }
        flags.as_ref().is_none_or(|native| parser_flags(path).iter().all(|f| native.iter().any(|n| n == f)))
    }
}

impl Table {
    /// Which browser discovery every native browser verb and `doctor` speak for. [`Mode::Installed`] only when EVERY verb of
    /// [`BROWSER_VERBS`] is answered whole by Rust (for every flag its parser has); one still on Python (or native for part of its flags) keeps all of them on
    /// [`Mode::PythonParity`], because that verb uses `iris/paths.py` and never sees the installed build. The shipped table answers all of them since P8-48c stage 4.
    #[must_use]
    pub fn browser_discovery(&self) -> iris_browser::discover::Mode {
        use iris_browser::discover::Mode;
        if BROWSER_VERBS.iter().all(|path| self.get(path).is_some_and(|route| route.answers_every_invocation_of(path))) { Mode::Installed } else { Mode::PythonParity }
    }

    /// The shipped table.
    #[must_use]
    pub fn shipped() -> Table {
        Table { routes: SHIPPED.iter().map(|&(path, who)| (path, shipped_route(who))).collect() }
    }

    /// Set the route of `path`. `false` when no parser has that path: the entry is not added, so a misspelt name leaves
    /// the verb where it was (on Python), which the harness reads off the stamp.
    pub fn set(&mut self, path: &str, route: Route) -> bool {
        match self.routes.iter_mut().find(|(p, _)| *p == path) {
            Some(slot) => {
                slot.1 = route;
                true
            }
            None => false,
        }
    }

    #[must_use]
    pub fn get(&self, path: &str) -> Option<&Route> {
        self.routes.iter().find(|(p, _)| *p == path).map(|(_, r)| r)
    }

    /// Every path the table has an entry for, in table order.
    pub fn paths(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.routes.iter().map(|(p, _)| *p)
    }
}

fn shipped_route(who: &str) -> Route {
    match who {
        "python" => Route::Python,
        // the first verb ported (P8-21): native for `--json` and for no flag. P8-48 stage 3 adds `--media`, an EXPLICIT list and not `None` on purpose: a flag added to `doctor` later is outside the list and is the Python's until it is listed here. Since P8-48c stage 4 the list COUNTS
        // toward the browser-discovery switch (`Table::browser_discovery` asks `answers_every_invocation_of`), because it holds the parser's whole flag set
        "doctor" => Route::Native { flags: Some(vec!["--json".to_string(), "--media".to_string()]), handler: Handler::Doctor },
        // P8-22: the four verbs that need no browser. Each is native for the flags it answers; one flag outside the set sends the
        // whole invocation to Python (none exists today for these, so the set is the verb's whole flag list)
        "profiles" => Route::Native { flags: Some(vec!["--json".to_string(), "--repo".to_string()]), handler: Handler::Profiles },
        "sessions" => Route::Native { flags: Some(vec!["--json".to_string()]), handler: Handler::Sessions },
        "ports" => Route::Native { flags: Some(vec!["--json".to_string()]), handler: Handler::Ports },
        // `flow validate` ignores `--session`, `--route` and `--outside-root` (they are for save and run), so the whole flag list is native
        "flow" => Route::Native { flags: None, handler: Handler::FlowValidate },
        // P8-30, the flip: the default path of `shoot` is complete (the preflight, the settle watch, the readiness wait, the frame survey, the closed roots,
        // the dialog, canvas and hover arms, `--bounce`, the out-path door). No flag of `shoot` is left to the Python: `--keyboard` is native since P8-36 (`--device` and `--widths` since P8-33, `--repeat`, `--film`
        // and `--recurrence` since P8-31, `--stay` since P8-32). An `https` target is native since P8-32 (the TLS
        // preflight, `iris_ritual::tls`; decision C-34's scheme route is gone).
        "shoot" => Route::Native { flags: Some(crate::shoot::NATIVE_FLAGS.iter().map(ToString::to_string).collect()), handler: Handler::Shoot },
        // P8-32: `serve` and `down` are whole. `serve` resolves the profile (a file, a shipped one, a sandbox copy) and supervises the server tree; `down` is
        // teardown-only and runs the session reaper first. No flag is left to the Python: both take only `--json` (and `--sessions`).
        // P8-32, slice C: `verify` is native, and whole since P8-48c stage 1: `--keyboard` joined at P8-36, `--after` and the sign-in at P8-39, `--device` and `--widths` last. No flag and no name
        // is handed to the Python from argv.
        "verify" => Route::Native { flags: None, handler: Handler::Verify },
        "serve" => Route::Native { flags: None, handler: Handler::Serve },
        // P8-41: `prove` is whole. Its flags are the nine the handler reads, and every target is answered natively ([`crate::prove_cli::decide`]): a sandbox since P8-48c stage 3, an empty one since stage 4.
        "prove" => Route::Native { flags: None, handler: Handler::Prove },
        // P8-42: `sweep` is whole: every route of a profile in one browser, then its states, and the cross-route arm. A sandbox copy is pinned natively since P8-48c stage 3.
        "sweep" => Route::Native { flags: None, handler: Handler::Sweep },
        // P8-43: `learn` is whole: the crawl, the samples, the budget check and `--write`. A remote-host url is pinned natively since P8-48c stage 3.
        "learn" => Route::Native { flags: None, handler: Handler::Learn },
        // P8-44, whole since P8-45 stage 4: `record` answers every invocation natively (the refusals, a rehearsal, a take with every key drawn); the argv-level hand-offs are in `record_cli::decide`
        "record" => Route::Native { flags: None, handler: Handler::Record },
        // P8-47 stage 2: `cut` is whole: every answer before a browser is native, the passes of an mp4, a `--gif` and an mp4 with `--audio` (normalised since P8-48 stage 4) are native ([`crate::cut_cli::decide`]).
        "cut" => Route::Native { flags: None, handler: Handler::Cut },
        // P8-48 stage 2: `media remux` is whole: the capability and input refusals, the run under the cap, the film claimed with a write that never replaces (D-20) and its sidecar
        "media-remux" => Route::Native { flags: None, handler: Handler::MediaRemux },
        // P8-33: `snap` and `baseline` are whole. Neither names a flag the Rust does not read; `baseline` pins a sandbox name and a remote-host url natively since P8-39.
        "snap" => Route::Native { flags: None, handler: Handler::Snap },
        "baseline" => Route::Native { flags: None, handler: Handler::Baseline },
        // P8-35: `observe` names no flag the Rust does not read, and every target is answered natively ([`crate::observe_cli::decide`]; an empty one since P8-48c stage 4).
        "observe" => Route::Native { flags: None, handler: Handler::Observe },
        "measure" => Route::Native { flags: None, handler: Handler::Measure },
        "look" => Route::Native { flags: None, handler: Handler::Look },
        // P8-36: `act` answers the registry's refusal (no session is live in a CLI process, T-25); `--steps` answers the refusal too (verb `steps`); an empty `--session` is `no-such-session` since P8-48c stage 4 ([`crate::act_cli::decide`])
        "act" => Route::Native { flags: None, handler: Handler::Act },
        // P8-37: the seven verbs that drive a held session answer the registry's refusal, whole (no flag is left to the Python)
        "held" => Route::Native { flags: None, handler: Handler::Held },
        "down" => Route::Native { flags: None, handler: Handler::Down },
        // P8-34: the group verbs answer their own usage (the reaper is native, so the work `cli.main` does before the group's usage prints is done here), and the three
        // `session` verbs are native for the flags their handlers read. `usage` is a native entry with nothing to run for a clean parse: a group has no clean parse
        "usage" => Route::Native { flags: None, handler: Handler::Usage },
        "session-open" => Route::Native { flags: Some(crate::session_cli::OPEN_FLAGS.iter().map(ToString::to_string).collect()), handler: Handler::SessionOpen },
        "session-close" => Route::Native { flags: None, handler: Handler::SessionClose },
        "session-list" => Route::Native { flags: None, handler: Handler::SessionList },
        // P8-46, the D-16 switch: `iris mcp` is the Rust server, whole (every tool native, a one-shot verb no row ported handed to a child Python and stamped `python`).
        // A clean parse never reaches [`decide`] for it: `crate::mcp::intercept` serves before the table is read for an answer, and only for this entry
        "mcp" => Route::Native { flags: None, handler: Handler::Mcp },
        other => panic!("the shipped table says {other:?}, which is not a route"),
    }
}

/// What the front answers, with the bytes it writes and the exit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

/// Why an invocation went to Python. Only the stamp (`python`) is ever written; this is for tests and for a reader. **Every reason is a TABLE ENTRY** (P8-48c stage 4): nothing in the front
/// computes a hand-over from argv or the environment any more, so the shipped table (which has no `python` entry and no usage-only one but the group parsers, which never parse clean) can
/// never produce one, and only a conformance build's row-scoped table (`IRIS_ROUTE_TABLE`) can.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// The entry for the deepest parser is Python (or the table has none).
    TableSaysPython,
    /// The argv uses this flag, which is outside the entry's native set: the whole invocation goes to Python.
    FlagOutsideNativeSet(&'static str),
    /// The entry is native but names a usage-only handler (or `mcp`, which serves before this is asked): nothing native runs for a clean parse.
    NothingNativeToRun,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Python(Why),
    Native(Answer),
}

/// The state word of an argument that is not UTF-8 and reaches a verb's own work (SPEC D-21b, an addition under C-13). The frozen Python carries such an argument as surrogate
/// escapes (`os.fsdecode`) and the verb goes on to use it (`shoot` dials a url made of it, `--out` opens the file it names); this build reads text only, so it says so by name
/// and exits 1, never guessing at a lossy spelling. A usage error and `-h` never get here: those are answered exactly (see [`read_argv`]).
pub const NON_UTF8_STATE: &str = "refused:argument-not-utf8";

/// The text a stream written with `errors="backslashreplace"` carries for `s`, a string that may hold stand-ins ([`iris_verdict::standin`]): a lone surrogate is written as the
/// six characters `\udcff` (what the Python's stderr does with one), a doubled marker is the one real U+10FFFF, and every other character is itself in UTF-8.
fn backslashreplaced(s: &str) -> String {
    use iris_verdict::standin::{self, Unit};
    if !standin::has_marker(s) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for unit in standin::units(s) {
        match unit {
            Unit::Char(c) => out.push(c),
            Unit::Surrogate(cp) => out.push_str(&format!("\\u{cp:04x}")),
        }
    }
    out
}

/// What argparse prints for a usage error (the usage block of `prog`, then `prog: error: message`) and exits 2. UTF-8 whatever the message holds (the frozen CLI's stderr is
/// UTF-8 on every locale iris runs in: C and POSIX are coerced to it, `PYTHONUTF8`, and the harness's `C.UTF-8`), and a lone surrogate of a decoded argv ([`parse_decoded`]) is
/// written as the Python's `backslashreplace` writes it.
fn usage_error(prog: &str, message: &str, standin: bool) -> Answer {
    let stderr = parse_failure_text(prog, message);
    Answer { stdout: String::new(), stderr: if standin { backslashreplaced(&stderr) } else { stderr }, code: 2 }
}

/// The text argparse writes for a usage error (the usage block, then `prog: error: message`), for a caller that has no locale to worry about (the MCP server captures it
/// into a buffer, so a message outside ASCII is as good as any).
#[must_use]
pub fn parse_failure_text(prog: &str, message: &str) -> String {
    let usage = PARSERS.iter().find(|p| p.prog == prog).map_or("", |p| p.usage);
    format!("{usage}{prog}: error: {message}\n")
}

/// What `-h` and `--help` of the parser at `path` print: the frozen CLI's `format_help()` at the pinned 80 columns, on stdout, exit 0. `parse_args` exits inside the parse, so nothing
/// runs and nothing is reaped first.
fn help_answer(path: &str) -> Answer {
    let help = PARSERS.iter().find(|p| p.path == path).map_or("", |p| p.help);
    Answer { stdout: help.to_string(), stderr: String::new(), code: 0 }
}

/// What `iris --version` prints: the program name and the crate's version, the way argparse's `version` action prints `%(prog)s <version>`. (The build has no git step, so no commit is named.)
fn version_answer() -> Answer {
    Answer { stdout: format!("iris {}\n", env!("CARGO_PKG_VERSION")), stderr: String::new(), code: 0 }
}

fn group_usage(prog: &str) -> Answer {
    let usage = PARSERS.iter().find(|p| p.prog == prog).map_or("", |p| p.usage);
    Answer { stdout: usage.to_string(), stderr: String::new(), code: 2 }
}

/// The process's arguments as the parser reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argv {
    pub text: Vec<String>,
    /// The 1-based position of the first argument that is not valid UTF-8 (`None`: every argument is text, and `text` is the argv AS THE OS GAVE IT).
    pub first_not_utf8: Option<usize>,
}

/// Read the argv: as the OS gave it when every argument is UTF-8 (a url that is dialled, a path that is opened and a reason that is computed all see the characters the caller
/// typed; only where the text is PRINTED the way the Python prints it is it encoded, by [`iris_session::pyprint::encode_real`] at that site: a real U+10FFFF is written doubled
/// there, so a caller's two real characters are never read as a lone surrogate, P8-35 round 1). When ANY argument is not UTF-8 every argument is read as the Python reads it,
/// `os.fsdecode` ([`iris_session::pyprint::fsdecode`]: a byte that is not UTF-8 is the stand-in of the lone surrogate U+DC80 to U+DCFF, a real U+10FFFF is doubled), and the parse
/// is [`parse_decoded`], so a usage error or help names the argument as the Python names it. Such an argv never reaches a verb's work: [`decide`] refuses it ([`NON_UTF8_STATE`]).
#[must_use]
pub fn read_argv(args: &[OsString]) -> Argv {
    match args.iter().position(|a| a.to_str().is_none()) {
        None => Argv { text: args.iter().map(|a| a.to_string_lossy().into_owned()).collect(), first_not_utf8: None },
        Some(i) => Argv { text: args.iter().map(|a| iris_session::pyprint::fsdecode(a)).collect(), first_not_utf8: Some(i + 1) },
    }
}

/// The parse of `argv`: [`argparse::parse_decoded`] when an argument is not UTF-8 (its messages spell a stand-in as the Python spells the surrogate), else [`argparse::parse`].
#[must_use]
pub fn parse_argv(argv: &Argv) -> Parsed {
    if argv.first_not_utf8.is_some() { argparse::parse_decoded(&argv.text) } else { argparse::parse(&argv.text) }
}

/// The answer for an argument that is not UTF-8 reaching a verb's work (D-21b): stdout empty, one line on stderr naming the state and the position (never the bytes), exit 1.
fn refuse_non_utf8(position: usize) -> Answer {
    Answer {
        stdout: String::new(),
        stderr: format!("iris: {NON_UTF8_STATE}: argument {position} is not valid UTF-8, and iris reads its arguments as text\n"),
        code: 1,
    }
}

/// Does this verb read the profiles directory, `sandboxes.json` or the flows under the configuration location, with no refusal of its own when that location cannot be
/// named? (`verify`, `profiles`, `sessions`, `doctor`, `serve`, `flow validate` and the MCP flow tools refuse by name; these are the ones that used to fall back to the
/// empty string, or, for `down`, to "no profile of that name".) `shoot` is here too (P8-43 round 2): `pin_of_url` and the run read `sandboxes.json` and the profile
/// files, and a remote-host url or a file's `allow_hosts` read from `/profiles` is a verdict that the Python, which names the path, does not give. `down` reads them
/// only when it names a repo (`servers.stop`).
fn reads_profiles_dir(handler: Handler, parsed: &Parsed) -> bool {
    match handler {
        Handler::Prove | Handler::Sweep | Handler::Learn | Handler::Record | Handler::Baseline | Handler::Observe | Handler::Measure | Handler::Look | Handler::SessionOpen | Handler::Shoot => true,
        Handler::Down => parsed.value("repo").is_some(),
        _ => false,
    }
}

/// The refusal for a configuration location that cannot be named as text (D-21b, P8-48c stage 4): one line on stderr, nothing on stdout, exit 1, the same words `verify`, `profiles`,
/// `serve` and `doctor` give. The frozen Python carries such a path (surrogate escapes), so this is stricter than it and is an intended difference; the alternative, the empty string, made the
/// profiles directory `/profiles`.
#[must_use]
pub fn no_config_location(why: &dyn std::fmt::Debug) -> Answer {
    Answer { stdout: String::new(), stderr: format!("iris: no configuration location ({why:?})\n"), code: 1 }
}

/// The answer for a positional the grammar REQUIRES and a clean parse that reached a handler did not leave (`serve` with no repo, `cut` with no take). The parser refuses those before
/// any handler runs, so this is unreachable by construction; it is here so that "unreachable" is an answer and not a hand-over to the Python. Exit 70, nothing on stdout, never a pass.
#[must_use]
pub fn parse_left_none(path: &str, what: &str) -> Answer {
    Answer { stdout: String::new(), stderr: format!("iris: internal error: the parse of `iris {path}` reached its handler without {what}, which the grammar requires\n"), code: 70 }
}

/// `Some(refusal)` when the verb needs the configuration location and `env` cannot name it, so [`decide_in`] refuses before anything is opened, reaped or started. A location that cannot
/// be named must never become the empty string (`/profiles`, a directory of the box root).
fn config_guard(handler: Handler, parsed: &Parsed, env: &dyn iris_state::dirs::Env) -> Option<Answer> {
    if !reads_profiles_dir(handler, parsed) {
        return None;
    }
    iris_state::dirs::config_dir(iris_state::dirs::Platform::current(), env).err().map(|e| no_config_location(&e))
}

/// The refusal the MCP server answers when a tool's verb reads the configuration location and it cannot be named (D-21b): an `OSError` tool error that says what cannot be named, as the flow
/// tools say (`mcp::acting::flow_roots`), where the CLI prints the same words on stderr ([`no_config_location`]). `iris_open` is the one tool that HOLDS the session it opens, so it could never go to
/// a child Python (T-25); since P8-48c stage 4 no tool goes to one for this, and the other nine verbs of [`config_guard`] answer the same way, never a decode error over an empty stdout. The
/// frozen Python names such a path through surrogate escapes; this is stricter, never acting where the Python would not.
#[must_use]
pub fn without_config_location(parsed: &Parsed, table: &Table, env: &dyn iris_state::dirs::Env) -> Option<String> {
    let Some(Route::Native { handler, .. }) = table.get(parsed.path) else { return None };
    if !reads_profiles_dir(*handler, parsed) {
        return None;
    }
    iris_state::dirs::config_dir(iris_state::dirs::Platform::current(), env).err().map(|e| format!("iris: no configuration location ({e:?})"))
}

/// Decide who answers `args` (argv without the program name), from the argv and the table alone. A group verb with no sub-verb reaps (`session.reap_expired`)
/// before it prints its usage, as `cli.main` does.
#[must_use]
pub fn decide(args: &[OsString], table: &Table) -> Decision {
    decide_with(args, table, &crate::verbs::reap)
}

/// [`decide`] with the reaper it runs for a group verb's usage, so a unit test counts it instead of reaping the registry of the box it runs on.
#[must_use]
pub fn decide_with(args: &[OsString], table: &Table, reap: &dyn Fn()) -> Decision {
    decide_in(args, table, reap, &iris_state::dirs::ProcessEnv)
}

/// What an argv comes to BEFORE anything runs: who answers it, decided from the argv, the environment and the table alone. The pure half of [`decide`] (P8-48c stage 4): nothing is opened, reaped,
/// started or dialled to produce one, so a test can walk every recorded argv through it and name each that would reach the Python. **A [`Resolution::Python`] is produced in this one function,
/// from the table's own entries (a `python` entry, a flag outside an entry's list, a usage-only or `mcp` entry) and from nothing else**: no handler returns one any more.
#[derive(Debug)]
pub enum Resolution {
    /// The table says the Python answers.
    Python(Why),
    /// The front answers without running a verb: help, a usage error, a refusal of the argv or of the environment.
    Answered(Answer),
    /// A group verb with no sub-verb: its usage, after the reaper when `reap` (the root's usage comes before the reaper).
    Group { prog: &'static str, reap: bool },
    /// A clean parse of a native entry: this handler runs the verb.
    Run { handler: Handler, parsed: Parsed },
}

/// [`Resolution`] of `args` against `table` in the environment `env`.
#[must_use]
pub fn resolve_in(args: &[OsString], table: &Table, env: &dyn iris_state::dirs::Env) -> Resolution {
    let argv = read_argv(args);
    let parsed = parse_argv(&argv);
    let (flags, handler) = match table.get(parsed.path) {
        Some(Route::Native { flags, handler }) => (flags, *handler),
        Some(Route::Python) | None => return Resolution::Python(Why::TableSaysPython),
    };
    if let Some(native) = flags {
        if let Some(outside) = parsed.flags.iter().find(|f| !native.iter().any(|n| n == **f)) {
            return Resolution::Python(Why::FlagOutsideNativeSet(outside));
        }
    }
    let standin = argv.first_not_utf8.is_some();
    match parsed.kind {
        // `-h` and `--help` (any abbreviation of it): the frozen CLI's own text, exit 0, before anything runs and with no reap (`parse_args` exits inside the parse)
        Kind::Help => Resolution::Answered(help_answer(parsed.path)),
        // `--version`: the crate's version, exit 0, before anything runs and with no reap, as `-h` does
        Kind::Version => Resolution::Answered(version_answer()),
        Kind::Error { prog, message } => Resolution::Answered(usage_error(prog, &message, standin)),
        // the root with no verb prints its usage BEFORE `cli.main` reaps; a group verb (`session`, `media`, `tab`) is a verb whose handler prints the usage, so
        // `cli.main` reaps first and a session past its deadline is closed by `iris session` with nothing else. The reaper is native since P8-34, so the front
        // does that work itself and then answers
        Kind::GroupUsage { prog } => Resolution::Group { prog, reap: !parsed.path.is_empty() },
        // an argument that is not UTF-8 reaching a verb's own work (D-21b): refused by name before anything is opened, reaped or started. A usage-only entry (a row-scoped table) still
        // hands a clean parse to the Python with the bytes untouched, as it does for every verb
        Kind::Ok if standin && !matches!(handler, Handler::Usage | Handler::Mcp) => Resolution::Answered(refuse_non_utf8(argv.first_not_utf8.unwrap_or(0))),
        // a usage-only or `mcp` ENTRY of the table has nothing native to run for a clean parse: the only way out of a clean parse to the Python
        Kind::Ok if matches!(handler, Handler::Usage | Handler::Mcp) => Resolution::Python(Why::NothingNativeToRun),
        // a configuration location that cannot be named is refused by name (D-21b), BEFORE anything is opened or reaped: the Python carries the path through, and the front's fallback was `/profiles`
        Kind::Ok => match config_guard(handler, &parsed, env) {
            Some(refusal) => Resolution::Answered(refusal),
            None => Resolution::Run { handler, parsed },
        },
    }
}

/// [`resolve_in`] over this process's own environment.
#[must_use]
pub fn resolve(args: &[OsString], table: &Table) -> Resolution {
    resolve_in(args, table, &iris_state::dirs::ProcessEnv)
}

/// [`decide_with`] against an environment it is given (the one place a unit test can say what `XDG_CONFIG_HOME` is without setting a variable of the test process).
fn decide_in(args: &[OsString], table: &Table, reap: &dyn Fn(), env: &dyn iris_state::dirs::Env) -> Decision {
    match resolve_in(args, table, env) {
        Resolution::Python(why) => Decision::Python(why),
        Resolution::Answered(answer) => Decision::Native(answer),
        Resolution::Group { prog, reap: reaps } => {
            if reaps {
                reap();
            }
            Decision::Native(group_usage(prog))
        }
        Resolution::Run { handler, parsed } => Decision::Native(run_handler(handler, &parsed, table)),
    }
}

/// Run the verb of a clean parse of a native entry. EVERY arm returns an [`Answer`] (P8-48c stage 4): there is no way out of here to the Python, and the compiler holds it.
fn run_handler(handler: Handler, parsed: &Parsed, table: &Table) -> Answer {
    let discovery = table.browser_discovery();
    match handler {
        // a usage-only or `mcp` entry is resolved before this is called ([`resolve_in`]); a handler that reached here anyway is a bug, and an answer that is never a pass
        Handler::Usage | Handler::Mcp => parse_left_none(parsed.path, "a native verb to run"),
        // `--media` LAUNCHES a browser, so it is the media front's (`media_cli`) and never `doctor`'s: `doctor.rs` is what the MCP server runs and names no media crate (P8-48 stage 3)
        Handler::Doctor if parsed.flags.contains(&"--media") => crate::media_cli::doctor(parsed, discovery),
        Handler::Doctor => crate::doctor::answer(parsed.flags.contains(&"--json"), discovery),
        Handler::Shoot => crate::shoot::answer(parsed, discovery),
        Handler::Verify => crate::verify_cli::decide(parsed, discovery),
        Handler::Prove => crate::prove_cli::decide(parsed, discovery),
        Handler::Sweep => crate::sweep_cli::decide(parsed, discovery),
        Handler::Learn => crate::learn_cli::decide(parsed, discovery),
        Handler::Record => crate::record_cli::decide(parsed, discovery),
        Handler::Cut => crate::cut_cli::decide(parsed, discovery),
        Handler::MediaRemux => crate::media_cli::decide(parsed),
        Handler::Snap => crate::snap_cli::answer(parsed),
        Handler::Baseline => crate::baseline_cli::decide(parsed, discovery),
        Handler::Observe => crate::observe_cli::decide(parsed, discovery),
        Handler::Measure => crate::measure_cli::decide(parsed, discovery),
        Handler::Look => crate::look_cli::decide(parsed, discovery),
        Handler::Act => crate::act_cli::decide(parsed),
        Handler::Held => crate::held_cli::decide(parsed),
        Handler::Serve => match parsed.value("repo") {
            Some(repo) => crate::serve::serve(repo, parsed.flags.contains(&"--json")),
            None => parse_left_none(parsed.path, "repo"),
        },
        Handler::SessionOpen => crate::session_cli::decide_open(parsed, discovery),
        Handler::SessionClose => crate::session_cli::close(parsed, discovery),
        Handler::SessionList => crate::session_cli::list(parsed),
        Handler::Down => crate::serve::down(parsed.value("repo"), parsed.flags.contains(&"--sessions"), parsed.flags.contains(&"--json")),
        Handler::Profiles => crate::verbs::profiles(parsed.value("--repo"), parsed.flags.contains(&"--json")),
        Handler::Sessions => crate::verbs::sessions(parsed.flags.contains(&"--json")),
        Handler::Ports => match parsed.value("port") {
            Some(port) => crate::verbs::ports(port, parsed.flags.contains(&"--json")),
            None => parse_left_none(parsed.path, "port"),
        },
        Handler::FlowValidate => match (parsed.value("action"), parsed.value("path")) {
            (Some("validate"), Some(path)) => crate::verbs::flow_validate(&crate::types::typed(path), parsed.flags.contains(&"--json")),
            // P8-39: `save` and `run` need a session and none is live in a CLI process (T-25): the registry's refusal, native
            (Some("save" | "run"), Some(_)) => crate::flow_cli::answer(parsed),
            // `action` has the choices validate, save and run, and `path` is required: the parse leaves one of the two above
            _ => parse_left_none(parsed.path, "an action and a path"),
        },
        #[cfg(any(test, feature = "conformance"))]
        Handler::ForcedFailure => Answer { stdout: String::new(), stderr: "iris: a native entry forced to fail (conformance build)\n".to_string(), code: 70 },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// `decision` is the frozen CLI's help text of the parser at `path`, answered natively: stdout is exactly that text, exit 0, nothing on stderr (P8-48c stage 2).
    fn assert_help(decision: Decision, path: &str, what: &str) {
        let want = PARSERS.iter().find(|p| p.path == path).unwrap_or_else(|| panic!("{path:?} is no parser")).help;
        assert!(want.starts_with("usage: iris"), "{what}: the text is a help text: {want:?}");
        assert_eq!(decision, Decision::Native(Answer { stdout: want.to_string(), stderr: String::new(), code: 0 }), "{what}");
    }

    fn native(flags: Option<&[&str]>, handler: Handler) -> Route {
        Route::Native { flags: flags.map(|f| f.iter().map(|s| s.to_string()).collect()), handler }
    }

    /// An environment whose `XDG_CONFIG_HOME` is SET to bytes that are not UTF-8 (a unit test cannot set one on its own process).
    struct NonUtf8Config;
    impl iris_state::dirs::Env for NonUtf8Config {
        fn get(&self, name: &str) -> Option<String> {
            (name == "HOME").then(|| "/home/u".to_string())
        }
        fn not_unicode(&self, name: &str) -> bool {
            name == "XDG_CONFIG_HOME"
        }
    }

    /// One argv per verb the guard covers, each a clean parse of the shipped table (the test checks that, so a typo cannot pass by being a usage error).
    const GUARDED: [(&str, &[&str], Handler); 10] = [
        ("prove", &["prove", "--url", "http://127.0.0.1:9/"], Handler::Prove),
        ("sweep", &["sweep", "app"], Handler::Sweep),
        ("learn", &["learn", "http://127.0.0.1:9/"], Handler::Learn),
        ("baseline", &["baseline", "--url", "http://127.0.0.1:9/", "compare", "b"], Handler::Baseline),
        ("observe", &["observe", "--url", "http://127.0.0.1:9/"], Handler::Observe),
        ("measure", &["measure", "--url", "http://127.0.0.1:9/"], Handler::Measure),
        ("look", &["look", "--url", "http://127.0.0.1:9/"], Handler::Look),
        ("session open", &["session", "open", "--url", "http://127.0.0.1:9/"], Handler::SessionOpen),
        ("shoot", &["shoot", "http://127.0.0.1:9/"], Handler::Shoot),
        ("down REPO", &["down", "app"], Handler::Down),
    ];

    #[test]
    fn a_config_location_that_cannot_be_named_is_refused_by_name_for_every_guarded_verb_before_anything_is_reaped_or_opened() {
        let table = Table::shipped();
        let reaps = std::cell::Cell::new(0);
        let reap = || reaps.set(reaps.get() + 1);
        for (verb, argv, handler) in GUARDED {
            let args = os(argv);
            let text: Vec<String> = argv.iter().map(ToString::to_string).collect();
            let parsed = argparse::parse(&text);
            assert_eq!(parsed.kind, Kind::Ok, "{verb}: the argv is a clean parse");
            assert!(matches!(table.get(parsed.path), Some(Route::Native { handler: h, .. }) if *h == handler), "{verb}: the shipped table answers it natively");
            // the routing itself: `decide_in` against an environment whose XDG_CONFIG_HOME is bytes (D-21b, P8-48c stage 4: a named refusal, never the Python)
            match decide_in(&args, &table, &reap, &NonUtf8Config) {
                Decision::Native(a) => {
                    assert_eq!((a.code, a.stdout.as_str()), (1, ""), "{verb}");
                    assert_eq!(a.stderr, "iris: no configuration location (NotUnicode(\"XDG_CONFIG_HOME\"))\n", "{verb}");
                }
                other => panic!("{verb}: {other:?}"),
            }
        }
        assert_eq!(reaps.get(), 0, "the guard decides before the reaper, the registry and the browser");
    }

    #[test]
    fn the_guard_is_the_verbs_that_read_the_profiles_directory_and_only_when_the_location_cannot_be_named() {
        let ok: std::collections::HashMap<String, String> = [("HOME".to_string(), "/home/u".to_string())].into_iter().collect();
        for (verb, argv, handler) in GUARDED {
            let text: Vec<String> = argv.iter().map(ToString::to_string).collect();
            let parsed = argparse::parse(&text);
            assert_eq!(config_guard(handler, &parsed, &NonUtf8Config).map(|a| a.code), Some(1), "{verb}");
            assert_eq!(config_guard(handler, &parsed, &ok), None, "{verb}: a location that resolves is not the guard's");
        }
        // `down` with no repo reads no profile (`down`, `down --sessions`); the verbs that refuse by name on their own keep doing that
        let bare = argparse::parse(&["down".to_string(), "--sessions".to_string()]);
        assert_eq!(config_guard(Handler::Down, &bare, &NonUtf8Config), None, "down with no repo");
        for handler in [Handler::Verify, Handler::Profiles, Handler::Sessions, Handler::Doctor, Handler::Serve, Handler::FlowValidate, Handler::Usage] {
            assert_eq!(config_guard(handler, &bare, &NonUtf8Config), None, "{handler:?}");
        }
    }

    #[test]
    fn the_mcp_server_names_the_location_it_cannot_name_for_every_verb_that_reads_it() {
        let parse = |argv: &[&str]| argparse::parse(&argv.iter().map(ToString::to_string).collect::<Vec<_>>());
        let ok: std::collections::HashMap<String, String> = [("HOME".to_string(), "/home/u".to_string())].into_iter().collect();
        let open = parse(&["session", "open", "--keep-open", "--json", "--url", "http://127.0.0.1:9/"]);
        let table = Table::shipped();
        let said = without_config_location(&open, &table, &NonUtf8Config).expect("an unnameable location is a refusal");
        assert!(said.starts_with("iris: no configuration location (") && said.contains("XDG_CONFIG_HOME"), "{said}");
        assert_eq!(without_config_location(&open, &table, &ok), None, "a location that resolves is not refused");
        assert_eq!(without_config_location(&parse(&["session", "list"]), &table, &NonUtf8Config), None, "a verb that reads no configuration");
        // the nine other verbs of the guard answer the same way over MCP, so no tool answers a decode error over an empty stdout
        for (verb, argv, _) in GUARDED {
            let parsed = parse(argv);
            assert!(without_config_location(&parsed, &table, &NonUtf8Config).is_some(), "{verb}");
        }
    }

    #[test]
    fn table_names_are_the_grammars() {
        let mut shipped: Vec<&str> = Table::shipped().paths().collect();
        let mut grammar: Vec<&str> = PARSERS.iter().map(|p| p.path).collect();
        shipped.sort_unstable();
        grammar.sort_unstable();
        assert_eq!(shipped, grammar, "the shipped table must have exactly one entry for each parser of the grammar");
    }

    #[test]
    fn the_shipped_table_names_the_native_entry_of_every_parser() {
        let t = Table::shipped();
        let native = |flags: Option<&[&str]>, handler| Some(Route::Native { flags: flags.map(|f| f.iter().map(|s| s.to_string()).collect()), handler });
        for p in PARSERS {
            let want = match p.path {
                "doctor" => native(Some(&["--json", "--media"]), Handler::Doctor),
                "profiles" => native(Some(&["--json", "--repo"]), Handler::Profiles),
                "sessions" => native(Some(&["--json"]), Handler::Sessions),
                "ports" => native(Some(&["--json"]), Handler::Ports),
                "flow" => native(None, Handler::FlowValidate),
                // P8-32: whole, with no flag left to the Python
                "serve" => native(None, Handler::Serve),
                "down" => native(None, Handler::Down),
                "snap" => native(None, Handler::Snap),
                "baseline" => native(None, Handler::Baseline),
                // P8-35: whole, and every target is answered natively since P8-48c stage 4
                "observe" => native(None, Handler::Observe),
                "measure" => native(None, Handler::Measure),
                "look" => native(None, Handler::Look),
                "act" => native(None, Handler::Act),
                "pause" | "check" | "wait" | "tabs" | "tab switch" | "tab close" | "downloads" | "upload" => native(None, Handler::Held),
                "prove" => native(None, Handler::Prove),
                "sweep" => native(None, Handler::Sweep),
                "learn" => native(None, Handler::Learn),
                "record" => native(None, Handler::Record),
                // P8-47 stage 2: whole; a request that passes every check before a browser goes to the Python until the Chrome pass lands
                "cut" => native(None, Handler::Cut),
                // P8-48 stage 2: whole
                "media remux" => native(None, Handler::MediaRemux),
                "shoot" => Some(Route::Native { flags: Some(crate::shoot::NATIVE_FLAGS.iter().map(ToString::to_string).collect()), handler: Handler::Shoot }),
                // P8-48c stage 1: whole (`--device` and `--widths` were the last two flags handed to the Python)
                "verify" => native(None, Handler::Verify),
                // P8-34: the three group verbs answer their own usage (the reaper is native), and the three `session` verbs are native for what their handlers read
                "session" | "media" | "tab" => native(None, Handler::Usage),
                "session open" => Some(Route::Native { flags: Some(crate::session_cli::OPEN_FLAGS.iter().map(ToString::to_string).collect()), handler: Handler::SessionOpen }),
                "session close" => native(None, Handler::SessionClose),
                "session list" => native(None, Handler::SessionList),
                // P8-46 (D-16): the server is the Rust one, whole; it was the one line that stayed on Python until the live take was native
                "mcp" => native(None, Handler::Mcp),
                // P8-48c stage 2: the root answers no verb, an unknown verb and `-h` itself; it was the last entry on the Python
                "" => native(None, Handler::Usage),
                other => panic!("{other:?} is a parser this test does not know the entry of"),
            };
            assert_eq!(t.get(p.path).cloned(), want, "{:?}", p.path);
        }
    }

    #[test]
    fn serve_and_down_are_whole_native_entries_that_answer_their_own_usage_errors_and_help() {
        // P8-32: the verbs are native for every flag they have, so no invocation of either goes to the Python but `-h`. Only the argv that fail to
        // parse are decided here: a clean parse of `serve` or `down` RUNS the verb, and a unit test must not start or stop anything.
        let t = Table::shipped();
        for path in ["serve", "down"] {
            let route = t.get(path).unwrap();
            assert!(route.is_whole(), "{path} answers every invocation natively");
            assert!(matches!(route, Route::Native { flags: None, .. }), "{path} names no flag the Python keeps");
        }
        for argv in [&["serve"][..], &["serve", "x", "--bogus"], &["serve", "a", "b"], &["down", "--bogus"], &["down", "a", "b"], &["serve", "--json"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        for verb in ["serve", "down"] {
            assert_help(decide(&os(&[verb, "--help"]), &t), verb, verb);
        }
        // a usage-only table (a row-scoped front) still hands a clean parse to the Python, as it does for every verb
        let mut usage = Table::shipped();
        usage.set("serve", native(None, Handler::Usage));
        assert_eq!(decide(&os(&["serve", "demo"]), &usage), Decision::Python(Why::NothingNativeToRun));
    }

    #[test]
    fn verify_is_a_whole_native_entry_and_hands_no_flag_to_python_since_p8_48c() {
        let t = Table::shipped();
        let route = t.get("verify").expect("verify has an entry");
        assert!(matches!(route, Route::Native { flags: None, handler: Handler::Verify }), "verify names no flag the Python keeps: {route:?}");
        assert!(route.is_whole(), "an entry that names no flag is whole");
        // no flag of the parser is left to the Python, the last two (`--device` and `--widths`, P8-48c) included. A clean parse RUNS the verb (a preflight dials the profile's port, and a
        // closed loopback port takes seconds on this box), so a unit test decides only the argv a refusal answers before anything is dialled; the entry above is what says the rest
        for flag in [&["--device", "nokia"][..], &["--widths", "wide"], &["--device", "iphone-se", "--widths", "390,1280"], &["--device", "iphone-se", "--dpr", "2"], &["--widths", " , "]] {
            let mut full = vec!["verify", "demo", "#app/overview"];
            full.extend_from_slice(flag);
            assert!(matches!(decide(&os(&full), &t), Decision::Native(_)), "{flag:?} is answered here");
        }
        // an argparse refusal is the front's: a missing route, a bad `--dpr`, an unknown flag
        for argv in [&["verify", "demo"][..], &["verify"], &["verify", "demo", "/", "--dpr", "0"], &["verify", "demo", "/", "--bogus"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        assert_help(decide(&os(&["verify", "--help"]), &t), "verify", "verify --help");
        // P8-39: a name that signs in is answered here like every other (the sign-in and `--after` are native), the refusals of a hostile or undeclared sandbox name included
        for argv in [&["verify", "remote-demo", "/app/"][..], &["verify", "remote-demo", "/app/", "--json", "--settle", "3"], &["verify", "remote-demo@p5", "/app/", "--json"], &["verify", "remote-demo", "/", "--after", "answers"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(_)), "{argv:?}");
        }
        // a row-scoped table that keeps `verify` on the Python (every earlier row's replay) is untouched
        let mut python = Table::shipped();
        python.set("verify", Route::Python);
        assert_eq!(decide(&os(&["verify", "demo", "/"]), &python), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn flow_save_and_flow_run_answer_the_registrys_refusal_natively_and_validate_is_native_too() {
        let t = Table::shipped();
        for action in ["save", "run"] {
            assert!(matches!(decide(&os(&["flow", action, "x.json", "--session", "s1"]), &t), Decision::Native(Answer { code: 1, .. })), "{action}");
        }
        // an argparse refusal under `flow` is the parser's, whichever action: the front answers it (exit 2)
        assert!(matches!(decide(&os(&["flow", "bogus", "x.json"]), &t), Decision::Native(Answer { code: 2, .. })));
        assert!(matches!(decide(&os(&["flow", "validate"]), &t), Decision::Native(Answer { code: 2, .. })));
    }

    #[test]
    fn the_four_verbs_answer_their_own_usage_errors_and_help() {
        let t = Table::shipped();
        for argv in [&["profiles", "--bogus"][..], &["sessions", "x"], &["ports", "nan"], &["ports"], &["ports", "1", "2"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        for verb in ["profiles", "sessions", "ports", "flow"] {
            assert_help(decide(&os(&[verb, "--help"]), &t), verb, verb);
        }
    }

    #[test]
    fn doctor_lists_media_explicitly_so_the_entry_is_never_whole_and_a_table_without_the_flag_hands_it_to_the_python() {
        // P8-48 stage 3: `--media` is native in the shipped table, as one of two LISTED flags (never `flags: None`, so `is_whole` stays false and this row moves no discovery switch);
        // a table that lists only `--json` (the row-scoped shape the harness builds) still hands the flag to the Python by name. A clean `doctor --media` RUNS (a browser launch), so a unit test
        // reads the entry and the hand-over and never decides it on the shipped table.
        let t = Table::shipped();
        assert!(matches!(t.get("doctor"), Some(Route::Native { flags: Some(f), handler: Handler::Doctor }) if f == &["--json".to_string(), "--media".to_string()]));
        let mut json_only = Table::shipped();
        assert!(json_only.set("doctor", native(Some(&["--json"]), Handler::Doctor)));
        assert_eq!(decide(&os(&["doctor", "--media", "--json"]), &json_only), Decision::Python(Why::FlagOutsideNativeSet("--media")));
        assert_eq!(decide(&os(&["doctor", "--media"]), &json_only), Decision::Python(Why::FlagOutsideNativeSet("--media")));
    }

    #[test]
    fn a_misspelt_entry_is_not_added() {
        let mut t = Table::shipped();
        assert!(!t.set("shoots", native(None, Handler::Usage)));
        assert!(t.set("shoot", native(None, Handler::Usage)));
        assert_eq!(t.paths().count(), PARSERS.len());
    }

    #[test]
    fn the_verbs_that_drive_a_held_session_answer_the_registrys_refusal_and_their_own_help() {
        // P8-37: from a shell no session is live (T-25), so each of the seven answers the registry's refusal whole; `-h` is the front's own text (P8-48c stage 2), and a batch (`act --steps`) answers the registry's refusal too (`tests/held_native.rs` replays it against the frozen Python)
        let t = Table::shipped();
        for path in ["pause", "check", "wait", "tabs", "tab switch", "tab close", "downloads", "upload"] {
            assert!(matches!(t.get(path), Some(Route::Native { flags: None, handler: Handler::Held })), "{path} is native for every flag");
        }
        // (a clean parse RUNS the verb, which reaps and reads the box's registry, so a unit test does not make one: `tests/held_native.rs` runs the front in a private root)
        for verb in [&["check"][..], &["wait"], &["pause"], &["tabs"], &["downloads"], &["upload"], &["tab", "switch"], &["tab", "close"]] {
            let mut full = verb.to_vec();
            full.push("--help");
            assert_help(decide(&os(&full), &t), &verb.join(" "), &format!("{full:?}"));
        }
        // a parse error is answered natively, as the Python's argparse answers it (exit 2)
        assert!(matches!(decide(&os(&["check", "--session", "s1"]), &t), Decision::Native(Answer { code: 2, .. })));
        assert!(matches!(decide(&os(&["tab", "switch", "--session", "s1"]), &t), Decision::Native(Answer { code: 2, .. })));
        // the root entry (no verb, an unknown verb) is the front's too since P8-48c stage 2: a usage error, exit 2, nothing handed over
        assert!(matches!(decide(&os(&["bogus"]), &t), Decision::Native(Answer { code: 2, .. })));
    }

    #[test]
    fn the_shipped_table_has_no_python_route() {
        // P8-48c stage 2, the Done-when of the row's table half: the root entry was the last line on the frozen Python, so the table the release build ships names a native entry for EVERY parser
        // (`-h` is the front's from this stage, so no invocation is handed over by its table line). A `python` entry exists only in a conformance build's row-scoped table (`IRIS_ROUTE_TABLE`)
        let t = Table::shipped();
        for p in PARSERS {
            assert!(matches!(t.get(p.path), Some(Route::Native { .. })), "{:?} has a native entry in the shipped table, not {:?}", p.path, t.get(p.path));
        }
        assert!(SHIPPED.iter().all(|(_, who)| *who != "python"), "no line of the written-out table says python");
        assert_eq!(t.paths().count(), PARSERS.len());
    }

    #[test]
    fn a_table_that_names_python_for_every_parser_hands_every_argv_to_it_help_and_the_root_included() {
        // the explicit `python` entry of a conformance build's table (`*=python`, the transparency half of the stamp check): `-h` goes whole to the Python like any other argv, with the
        // arguments untouched (a non-UTF-8 one included), because the TABLE says so and for no other reason
        use std::os::unix::ffi::OsStringExt;
        let mut t = Table::shipped();
        for p in PARSERS {
            t.set(p.path, Route::Python);
        }
        let mut cases = vec![os(&[]), os(&["bogus"]), os(&["-h"]), os(&["media", "remux", "a.mp4", "o.mp4", "--help"]), os(&["caf\u{e9}"])];
        cases.push(vec![OsString::from_vec(vec![b'f', 0xff])]);
        for argv in cases {
            assert_eq!(decide(&argv, &t), Decision::Python(Why::TableSaysPython), "{argv:?}");
        }
    }

    #[test]
    fn media_remux_is_a_whole_native_entry_that_answers_its_usage_errors_and_help() {
        // P8-48 stage 2: every answer of `iris media remux` is native, so no flag is left to the Python; only the parse failures are decided here (a clean parse RUNS the verb, and a unit
        // test must not probe the box's PATH for an ffmpeg or write beside the box's artifacts: `tests/media_native.rs` runs the front in a private root)
        let t = Table::shipped();
        assert!(matches!(t.get("media remux"), Some(Route::Native { flags: None, handler: Handler::MediaRemux })));
        assert!(t.get("media remux").is_some_and(Route::is_whole));
        for (argv, prog, why) in [
            (&["media", "remux"][..], "iris media remux", "the following arguments are required: source, out"),
            (&["media", "remux", "a.mp4"][..], "iris media remux", "the following arguments are required: out"),
            // argparse reports an argument no parser took from the ROOT parser, after the sub-parser has parsed what it could
            (&["media", "remux", "a.mp4", "o.mp4", "extra"][..], "iris", "unrecognized arguments: extra"),
            (&["media", "remux", "a.mp4", "o.mp4", "--aspect", "x"][..], "iris", "unrecognized arguments: --aspect x"),
        ] {
            match decide(&os(argv), &t) {
                Decision::Native(a) => {
                    assert_eq!((a.code, a.stdout.as_str()), (2, ""), "{argv:?}");
                    assert!(a.stderr.starts_with(if prog == "iris" { "usage: iris [-h]" } else { "usage: iris media remux [-h] [--outside-root] [--json] source out\n" }), "{argv:?}: {}", a.stderr);
                    assert!(a.stderr.ends_with(&format!("{prog}: error: {why}\n")), "{argv:?}: {}", a.stderr);
                }
                other => panic!("{argv:?} is a usage error answered natively, not {other:?}"),
            }
        }
        assert_help(decide(&os(&["media", "remux", "a.mp4", "o.mp4", "--help"]), &t), "media remux", "media remux --help");
        // a usage-only row-scoped table still hands a clean parse to the Python, as it does for every verb
        let mut usage = Table::shipped();
        usage.set("media remux", native(None, Handler::Usage));
        assert_eq!(decide(&os(&["media", "remux", "a.mp4", "o.mp4"]), &usage), Decision::Python(Why::NothingNativeToRun));
    }

    #[test]
    fn cut_is_a_whole_native_entry_that_answers_its_usage_errors_and_help() {
        // P8-47 stage 2: `cut` answers every refusal before a browser natively and hands a passing request to the Python from argv and files ([`crate::cut_cli::decide`]); the router keeps the entry honest
        let t = Table::shipped();
        assert!(matches!(t.get("cut"), Some(Route::Native { flags: None, handler: Handler::Cut })));
        assert!(t.get("cut").is_some_and(Route::is_whole));
        // a parse error is answered natively, as the Python's argparse answers it (exit 2), with the program name `iris cut`
        for (argv, why) in [
            (&["cut"][..], "the following arguments are required: take, --aspect, --out"),
            (&["cut", "t.mp4", "--out", "o.mp4"][..], "the following arguments are required: --aspect"),
            (&["cut", "t.mp4", "--aspect", "4:3", "--out", "o.mp4"][..], "argument --aspect: invalid choice: '4:3' (choose from '16:9', '9:16', '1:1')"),
            (&["cut", "t.mp4", "--aspect", "1:1", "--out", "o.mp4", "--gif-fps", "ten"][..], "argument --gif-fps: invalid int value: 'ten'"),
            (&["cut", "t.mp4", "--aspect", "1:1", "--out", "o.mp4", "--audio-offset-ms", "soon"][..], "argument --audio-offset-ms: invalid float value: 'soon'"),
            (&["cut", "t.mp4", "--aspect", "1:1", "--out", "o.mp4", "--cursor-style", "star"][..], "argument --cursor-style: invalid choice: 'star' (choose from 'ring', 'arrow', 'dot')"),
        ] {
            match decide(&os(argv), &t) {
                Decision::Native(a) => {
                    assert_eq!((a.code, a.stdout.as_str()), (2, ""), "{argv:?}");
                    assert!(a.stderr.starts_with("usage: iris cut [-h] --aspect {16:9,9:16,1:1} --out OUT"), "{}", a.stderr);
                    assert!(a.stderr.ends_with(&format!("iris cut: error: {why}\n")), "{}", a.stderr);
                }
                other => panic!("{argv:?}: {other:?}"),
            }
        }
        // `-h` is the frozen CLI's help text, answered here (P8-48c stage 2)
        assert_help(decide(&os(&["cut", "--help"]), &t), "cut", "cut --help");
        // a clean parse RUNS the verb (it reaps and reads the box's files), so the answers of a real request are `tests/cut_native.rs`'s, run in a private root against the frozen Python
        // and the cut is a browser verb: it is on `BROWSER_VERBS`, and a table with it whole and the rest still on the Python keeps the Python's discovery (the shipped table has no verb on the
        // Python since P8-48c stage 4, so the rest is put there here, as a row-scoped table would)
        assert!(BROWSER_VERBS.contains(&"cut"));
        let mut only_cut = Table::shipped();
        for path in BROWSER_VERBS.iter().filter(|path| **path != "cut") {
            assert!(only_cut.set(path, Route::Python), "{path}");
        }
        assert_eq!(only_cut.browser_discovery(), iris_browser::discover::Mode::PythonParity);
        assert_eq!(t.browser_discovery(), iris_browser::discover::Mode::Installed, "the shipped table answers every browser verb whole");
    }

    #[test]
    fn cut_hands_nothing_over_for_audio_normalize_since_p8_48_stage_4() {
        // P8-47 handed `--audio FILE --audio-normalize` to the frozen Python from argv (`cut._prepare_audio` normalises through `iris/ffmpeg.py`); P8-48 stage 4 answers it natively
        // (`front::prepare_audio`, over the media crate's `ffmpeg` adapter), so the router has no hand-over left for the flag: the entry is whole and the grammar knows the flag. A clean parse RUNS the
        // verb (it reaps and reads the box's files), so the answers of real requests are `tests/cut_native.rs`'s, which holds the flag against the frozen `bin/iris`; here an argv with a required
        // argument missing is the native usage error (exit 2) it would be for any other cut, which a flag the grammar did not know would not be.
        let t = Table::shipped();
        assert!(t.get("cut").is_some_and(Route::is_whole));
        for extra in [&["--audio", "a.wav", "--audio-normalize"][..], &["--audio-normalize", "--audio", "a.wav", "--json"], &["--audio", "a.wav", "--audio-offset-ms", "40", "--audio-normalize", "--zoom-fit"]] {
            let mut argv = vec!["cut", "t.mp4", "--aspect", "1:1"];
            argv.extend_from_slice(extra);
            match decide(&os(&argv), &t) {
                Decision::Native(a) => {
                    assert_eq!((a.code, a.stdout.as_str()), (2, ""), "{argv:?}");
                    assert!(a.stderr.ends_with("iris cut: error: the following arguments are required: --out\n"), "{}", a.stderr);
                }
                other => panic!("{argv:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_native_entry_answers_its_usage_errors_with_exit_2() {
        let mut t = Table::shipped();
        t.set("ports", native(None, Handler::Usage));
        match decide(&os(&["ports", "nan", "--json"]), &t) {
            Decision::Native(a) => {
                assert_eq!(a.code, 2);
                assert_eq!(a.stdout, "");
                assert!(a.stderr.starts_with("usage: iris ports [-h] [--json] port\n"), "{}", a.stderr);
                assert!(a.stderr.ends_with("iris ports: error: argument port: invalid int value: 'nan'\n"), "{}", a.stderr);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn no_verb_at_all_answers_on_stdout_with_exit_2() {
        let mut t = Table::shipped();
        t.set("", native(None, Handler::Usage));
        match decide(&os(&[]), &t) {
            Decision::Native(a) => {
                assert_eq!((a.code, a.stderr.as_str()), (2, ""));
                assert!(a.stdout.starts_with("usage: iris [-h] [--version]\n"), "{}", a.stdout);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_group_with_no_sub_verb_reaps_and_then_answers_its_usage_itself() {
        // `cli.main` calls `session.reap_expired()` between parsing and running a verb, and `session`, `media` and `tab` are verbs whose handler only prints the usage: the Python
        // closes an expired session first. Since P8-34 the reaper is native, so the front does that work (counted here, never run on the box's own registry) and then answers
        let mut t = Table::shipped();
        for p in PARSERS {
            t.set(p.path, native(None, Handler::Usage));
        }
        for group in ["media", "session", "tab"] {
            let reaped = std::cell::Cell::new(0);
            let counting = || reaped.set(reaped.get() + 1);
            match decide_with(&os(&[group]), &t, &counting) {
                Decision::Native(a) => {
                    assert_eq!(a.code, 2, "{group}");
                    assert!(a.stdout.starts_with(&format!("usage: iris {group} [-h]")), "{group}: {}", a.stdout);
                }
                other => panic!("{group}: {other:?}"),
            }
            assert_eq!(reaped.get(), 1, "{group} reaps once, before the usage");
        }
        // the root with no verb prints its usage BEFORE `cli.main` reaps: no reap
        let reaped = std::cell::Cell::new(0);
        let counting = || reaped.set(reaped.get() + 1);
        assert!(matches!(decide_with(&os(&[]), &t, &counting), Decision::Native(Answer { code: 2, .. })));
        assert_eq!(reaped.get(), 0);
        // an argparse refusal under the same groups is raised inside `parse_args`, before any work: still the front's, and no reap
        for argv in [&["session", "nope"][..], &["tab", "nope"], &["media", "--bogus"]] {
            assert!(matches!(decide_with(&os(argv), &t, &counting), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        assert_eq!(reaped.get(), 0, "a parse refusal costs nothing");
        // a table that leaves a group on the Python still hands it over whole
        let python = Table::shipped();
        let mut python = python;
        python.set("session", Route::Python);
        assert_eq!(decide_with(&os(&["session"]), &python, &counting), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn a_session_open_that_asks_for_a_sign_in_is_answered_here_and_a_bare_url_refuses_before_any_browser() {
        // P8-39: `--login` is native. A `--login` with no `--repo` is `refused:no-profile` before a browser exists, so these three run through `decide` without opening anything
        // (the target is `localhost:1`, which would refuse at once anyway); `--repo` forms are the contract cases `bt-x2-session-open-login-needs-a-*`, stamped `rust`
        let t = Table::shipped();
        for argv in [
            &["session", "open", "--url", "http://localhost:1/", "--login", "--hold", "--json"][..],
            &["session", "open", "--url", "http://localhost:1/", "--login"],
            &["session", "open", "--url", "http://localhost:1/", "--login", "--keep-open"],
        ] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        // a copy of a profile that signs in, and the shared remote host's own name: pinned runs and refusals the sign-in's row owns
        // an empty target is "not given" since P8-48c stage 4 (`unknown repo None`), answered here; the case `st-p848c-odd-session-open-empty-url` replays it
        // `--keep-tabs` and `--allow-downloads` are P8-37's and native since it (the opener tracks tabs and makes the downloads directory before the first navigation): they are in the
        // set the native open honours, and the two a later row owns are not. (Not run through `decide`: a native clean parse opens a real session.)
        for flag in ["--keep-tabs", "--allow-downloads", "--allow-uploads"] {
            assert!(crate::session_cli::OPEN_FLAGS.contains(&flag), "{flag}");
        }
        assert!(crate::session_cli::OPEN_FLAGS.contains(&"--login"), "--login is native since P8-39");
        // the three verbs are native entries, and `session open` is not whole (a flag stays on the Python), so the browser discovery stays the Python's until P8-39
        for path in ["session open", "session close", "session list"] {
            assert!(matches!(t.get(path), Some(Route::Native { .. })), "{path}");
        }
        assert!(!t.get("session open").unwrap().is_whole());
        // a table that keeps `session open` on the Python (every earlier row's replay) is untouched
        let mut python = Table::shipped();
        python.set("session open", Route::Python);
        assert_eq!(decide(&os(&["session", "open", "--url", "http://localhost:1/"]), &python), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn the_root_entry_answers_no_verb_an_unknown_verb_and_help() {
        // the SHIPPED root is `usage` since P8-48c stage 2 (no table is built here)
        let t = Table::shipped();
        assert!(matches!(t.get(""), Some(Route::Native { flags: None, handler: Handler::Usage })));
        match decide(&os(&[]), &t) {
            Decision::Native(a) => assert_eq!((a.code, a.stderr.as_str(), a.stdout.as_str()), (2, "", PARSERS[0].usage), "no verb: the root's usage on stdout"),
            other => panic!("{other:?}"),
        }
        match decide(&os(&["bogus"]), &t) {
            Decision::Native(a) => {
                assert_eq!((a.code, a.stdout.as_str()), (2, ""));
                assert!(a.stderr.starts_with(PARSERS[0].usage) && a.stderr.contains("iris: error: argument cmd: invalid choice: 'bogus' (choose from 'doctor', 'media'"), "{}", a.stderr);
            }
            other => panic!("{other:?}"),
        }
        for argv in [&["-h"][..], &["--help"], &["--he"], &["-h", "shoot"], &["--help", "--bogus"]] {
            assert_help(decide(&os(argv), &t), "", &format!("{argv:?}: the root's help, `-h` anywhere before the verb's own parse"));
        }
        // a verb under the root that is itself on Python still goes to Python (an entry set so on purpose: every verb of the shipped table is native)
        let mut t = Table::shipped();
        t.set("media remux", Route::Python);
        assert!(matches!(decide(&os(&["media", "remux", "x"]), &t), Decision::Python(Why::TableSaysPython)));
        assert!(matches!(decide(&os(&["media", "remux", "x", "-h"]), &t), Decision::Python(Why::TableSaysPython)), "the verb's own `-h` follows its entry");
    }

    #[test]
    fn one_flag_outside_the_native_set_sends_the_whole_invocation_to_python() {
        let mut t = Table::shipped();
        t.set("shoot", native(Some(&["--json"]), Handler::Usage));
        // every flag inside the set: native
        assert!(matches!(decide(&os(&["shoot", "u", "--json", "--after", "x"]), &t), Decision::Native(_)));
        // one flag outside it, in an invocation that would otherwise be a native usage error: Python, whole
        assert_eq!(decide(&os(&["shoot", "u", "--json", "--dpr", "0"]), &t), Decision::Python(Why::FlagOutsideNativeSet("--dpr")));
    }

    #[test]
    fn help_is_answered_by_a_usage_only_entry_and_a_clean_parse_is_not() {
        let mut t = Table::shipped();
        t.set("shoot", native(None, Handler::Usage));
        assert_help(decide(&os(&["shoot", "--help"]), &t), "shoot", "shoot --help");
        assert_eq!(decide(&os(&["shoot", "u"]), &t), Decision::Python(Why::NothingNativeToRun));
    }

    #[test]
    fn a_native_entry_forced_to_fail_answers_its_failure_and_names_no_python() {
        let mut t = Table::shipped();
        t.set("shoot", native(None, Handler::ForcedFailure));
        match decide(&os(&["shoot", "u"]), &t) {
            Decision::Native(a) => assert_eq!(a.code, 70),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn argv_holding_the_stand_in_marker_reaches_every_use_as_the_os_gave_it() {
        let args = os(&["shoot", "http://x/a\u{10FFFF}", "--out", "a\u{10FFFF}.png", "--style", "\u{10FFFF}\u{F0000}"]);
        let argv = read_argv(&args);
        assert_eq!(argv.first_not_utf8, None);
        let text = argv.text;
        assert_eq!(text[1], "http://x/a\u{10FFFF}", "a url that is dialled sees one character, not two");
        assert_eq!(text[3], "a\u{10FFFF}.png", "a path that is opened is the file the caller named");
        assert_eq!(text[5], "\u{10FFFF}\u{F0000}", "raw: the caller's two real characters, encoded only where they are printed");
        assert_eq!(text[0], "shoot");
    }

    fn not_utf8(bytes: &[u8]) -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(bytes.to_vec())
    }

    #[test]
    fn an_argument_that_is_not_utf8_is_read_as_the_python_reads_it_and_a_usage_error_names_it_exactly() {
        // P8-48c stage 2: `os.fsdecode` before the parse (a byte that is not UTF-8 is the surrogate U+DC00 + byte), so a usage error is the Python's, whatever the table
        let t = Table::shipped();
        let argv = read_argv(&[OsString::from("shoot"), not_utf8(b"f\xff"), OsString::from("\u{10FFFF}")]);
        assert_eq!(argv.first_not_utf8, Some(2), "1-based, the first one");
        let mut standin = String::new();
        iris_verdict::standin::push(&mut standin, 0xDCFF);
        assert_eq!(argv.text, vec!["shoot".to_string(), format!("f{standin}"), "\u{10FFFF}\u{10FFFF}".to_string()], "every argument decoded, a real U+10FFFF doubled");
        // an unknown verb: repr spells the surrogate, and the choices are the grammar's
        match decide(&[not_utf8(b"f\xff")], &t) {
            Decision::Native(a) => {
                assert_eq!((a.code, a.stdout.as_str()), (2, ""));
                assert!(a.stderr.starts_with(PARSERS[0].usage), "{}", a.stderr);
                assert!(a.stderr.contains("iris: error: argument cmd: invalid choice: 'f\\udcff' (choose from 'doctor'"), "{}", a.stderr);
                assert!(a.stderr.is_ascii(), "{}", a.stderr);
            }
            other => panic!("{other:?}"),
        }
        // a bad int: `repr` again
        match decide(&[OsString::from("ports"), not_utf8(b"\xff")], &t) {
            Decision::Native(a) => assert!(a.stderr.ends_with("iris ports: error: argument port: invalid int value: '\\udcff'\n"), "{}", a.stderr),
            other => panic!("{other:?}"),
        }
        // an unrecognized argument is raw text: stderr's `backslashreplace` writes the surrogate as the six characters, and the real characters beside it as they are
        match decide(&[OsString::from("ports"), OsString::from("1"), not_utf8(b"x\xfe\xff"), OsString::from("caf\u{e9}")], &t) {
            Decision::Native(a) => assert!(a.stderr.ends_with("iris: error: unrecognized arguments: x\\udcfe\\udcff caf\u{e9}\n"), "{}", a.stderr),
            other => panic!("{other:?}"),
        }
        // `-h` wins over a later bad argument, as it does in argparse, and prints no argument at all
        assert_help(decide(&[OsString::from("shoot"), OsString::from("-h"), not_utf8(b"\xff")], &t), "shoot", "shoot -h \\xff");
        // a table that keeps the verb on Python hands the bytes over untouched
        let mut python = Table::shipped();
        python.set("ports", Route::Python);
        assert_eq!(decide(&[OsString::from("ports"), not_utf8(b"\xff")], &python), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn an_argument_that_is_not_utf8_and_reaches_a_verbs_work_is_refused_by_name_and_opens_nothing() {
        // D-21b: a clean parse with a byte that is not UTF-8 in it is `refused:argument-not-utf8` (exit 1, stderr only, the position and never the bytes), decided before the reaper,
        // the registry and the browser (a unit test must not start one: a clean parse of `profiles` reads the box's profile files, of `shoot` it launches a browser)
        let t = Table::shipped();
        for argv in [vec![OsString::from("profiles"), OsString::from("--json"), OsString::from("--repo"), not_utf8(b"\xff")], vec![OsString::from("shoot"), not_utf8(b"http://x/\xff")]] {
            let reaped = std::cell::Cell::new(0);
            match decide_with(&argv, &t, &|| reaped.set(1)) {
                Decision::Native(a) => {
                    assert!(a.stdout.is_empty(), "{argv:?}");
                    assert_eq!(a.code, 1, "{argv:?}");
                    assert!(a.stderr.starts_with("iris: refused:argument-not-utf8: argument "), "{}", a.stderr);
                    assert!(a.stderr.is_ascii() && a.stderr.ends_with("reads its arguments as text\n"), "{}", a.stderr);
                }
                other => panic!("{argv:?}: {other:?}"),
            }
            assert_eq!(reaped.get(), 0);
        }
        let first = decide(&[OsString::from("shoot"), OsString::from("u"), OsString::from("--out"), not_utf8(b"\xff"), OsString::from("--ready-text"), not_utf8(b"\xfe")], &t);
        assert!(matches!(&first, Decision::Native(a) if a.stderr.contains("argument 4 is not valid UTF-8")), "{first:?}");
        assert_eq!(NON_UTF8_STATE, "refused:argument-not-utf8");
    }

    #[test]
    fn a_message_with_a_character_outside_ascii_is_answered_in_utf8() {
        // P8-48c stage 2: the Python's stderr is UTF-8 on every locale iris runs in, so a non-ASCII refusal is the front's too (it used to go to the Python)
        let t = Table::shipped();
        match decide(&os(&["caf\u{e9}"]), &t) {
            Decision::Native(a) => {
                assert_eq!((a.code, a.stdout.as_str()), (2, ""));
                assert!(a.stderr.contains("iris: error: argument cmd: invalid choice: 'caf\u{e9}' (choose from"), "{}", a.stderr);
                assert!(a.stderr.starts_with(PARSERS[0].usage));
            }
            other => panic!("{other:?}"),
        }
        // `repr` keeps a printable character and escapes one that is not, as the Python's does
        match decide(&os(&["ports", "\u{4e2d}\u{200b}"]), &t) {
            Decision::Native(a) => assert!(a.stderr.ends_with("invalid int value: '\u{4e2d}\\u200b'\n"), "{}", a.stderr),
            other => panic!("{other:?}"),
        }
    }

    fn whole(handler: Handler) -> Route {
        Route::Native { flags: None, handler }
    }

    #[test]
    fn the_shipped_table_moves_doctor_and_every_browser_verb_to_the_installed_build_together() {
        // P8-21 and P8-27: doctor and the verbs switch to the installed build TOGETHER, and only when no browser verb is still the Python for ANY flag (it uses `iris/paths.py`, which never sees the
        // installed build: a doctor that counted the install would say `ready` about a browser that verb refuses). P8-48c stage 4 is the row where none is: `flow` is whole (`validate`, `save` and `run`
        // are all native) and the three entries that LIST their flags (`doctor`, `shoot`, `session open`) list exactly the flags their parsers have. Every verb of `BROWSER_VERBS` is in the grammar,
        // so a misspelling here cannot hide a verb from the rule.
        use iris_browser::discover::Mode;
        let t = Table::shipped();
        assert_eq!(t.browser_discovery(), Mode::Installed);
        for path in BROWSER_VERBS {
            assert!(PARSERS.iter().any(|p| p.path == *path), "{path} is not a parser of the grammar");
            assert!(t.get(path).is_some_and(|r| r.answers_every_invocation_of(path)), "{path} answers every invocation natively");
        }
        // the three that list their flags are whole because the list IS the parser's: a flag added to a parser and not to the list would send the table back to the Python's discovery
        for path in ["doctor", "shoot", "session open"] {
            assert!(!t.get(path).unwrap().is_whole(), "{path} lists its flags and is never `flags: None`");
            let Some(Route::Native { flags: Some(listed), .. }) = t.get(path) else { panic!("{path} lists its flags") };
            let mut have: Vec<&str> = listed.iter().map(String::as_str).collect();
            let mut want = parser_flags(path);
            have.sort_unstable();
            want.sort_unstable();
            assert_eq!(have, want, "{path}: the native flag list is the parser's whole flag set");
        }
    }

    #[test]
    fn the_discovery_switches_only_when_no_browser_verb_is_left_on_the_python_or_native_for_part() {
        use iris_browser::discover::Mode;
        let mut t = Table::shipped();
        for path in BROWSER_VERBS {
            assert!(t.set(path, whole(Handler::Shoot)), "{path}");
        }
        assert_eq!(t.browser_discovery(), Mode::Installed, "every browser verb is answered whole by Rust");
        for path in BROWSER_VERBS {
            let mut one = t.clone();
            one.set(path, Route::Python);
            assert_eq!(one.browser_discovery(), Mode::PythonParity, "{path} on the Python keeps everything on the Python's discovery");
            one.set(path, Route::Native { flags: Some(vec!["--json".to_string()]), handler: Handler::Shoot });
            // a list is part of the flags only where the parser has a flag outside it: `mcp` has none, so any list covers its parser
            let partial = parser_flags(path).iter().any(|f| *f != "--json");
            assert_eq!(one.browser_discovery(), if partial { Mode::PythonParity } else { Mode::Installed }, "{path} native for part of its flags is not whole (the parser's flags: {:?})", parser_flags(path));
            one.set(path, whole(Handler::Usage));
            assert_eq!(one.browser_discovery(), Mode::PythonParity, "{path}: a usage-only entry answers nothing natively");
        }
    }

    #[test]
    fn a_row_scoped_entry_on_the_python_keeps_every_verb_and_doctor_on_the_pythons_discovery() {
        use iris_browser::discover::Mode;
        for path in BROWSER_VERBS {
            let mut t = Table::shipped();
            t.set(path, Route::Python);
            assert_eq!(t.browser_discovery(), Mode::PythonParity, "{path}: a BROWSER_VERBS entry that is not whole keeps every verb on the Python's discovery, doctor included");
        }
        // a flag the parser has and the entry does not list is the same: `doctor` that lists `--json` alone leaves `--media` to the Python
        let mut t = Table::shipped();
        t.set("doctor", native(Some(&["--json"]), Handler::Doctor));
        assert_eq!(t.browser_discovery(), Mode::PythonParity);
    }

    #[test]
    fn shoot_goes_whole_to_python_for_a_flag_outside_its_native_set_and_answers_its_own_usage_errors() {
        // THE SHIPPED TABLE (P8-30, the flip), not a row-scoped one
        let t = Table::shipped();
        // `--out` and `--outside-root` are native since P8-30, WITH the out-path door that writes the capture and names it: a call that names either
        // is answered here (it was exit 0 with no file while the door was missing, which is why they were off the list)
        assert!(crate::shoot::NATIVE_FLAGS.contains(&"--out") && crate::shoot::NATIVE_FLAGS.contains(&"--outside-root"));
        // P8-33: the device and the widths are native, with the device's three commands read back before the first navigation and one cold run per width
        assert!(crate::shoot::NATIVE_FLAGS.contains(&"--device") && crate::shoot::NATIVE_FLAGS.contains(&"--widths"), "--device and --widths are native since P8-33");
        for argv in [&["shoot", "http://127.0.0.1:9/", "--device", "iphone-se"][..], &["shoot", "http://127.0.0.1:9/", "--widths", "390,1440"], &["shoot", "http://127.0.0.1:9/", "--device", "nokia"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(_)), "{argv:?} is answered here, a refusal included");
        }
        // P8-36: the keyboard walk is native (the Tab press is the act's `tap_key`), so the last flag the rows so far left to the Python is answered here, a refusal included
        assert!(crate::shoot::NATIVE_FLAGS.contains(&"--keyboard"), "--keyboard is native since P8-36");
        assert!(matches!(decide(&os(&["shoot", "http://127.0.0.1:9/", "--keyboard"]), &t), Decision::Native(_)));
        // P8-39: a verify's `--after` is native too
        assert!(matches!(decide(&os(&["verify", "demo", "/", "--after", "answers"]), &t), Decision::Native(_)));
        // P8-48c: a verify's `--device` and `--widths` are native too (the last two flags handed to the Python)
        assert!(matches!(decide(&os(&["verify", "demo", "/", "--device", "nokia"]), &t), Decision::Native(_)));
        // P8-31: the film, the recurrence check and the repeat are native (a native decision RUNS the verb, so the table is read rather than a browser started)
        let Some(Route::Native { flags: Some(native), .. }) = t.get("shoot") else { panic!("shoot is native in the shipped table") };
        for flag in ["--recurrence", "--film", "--film-seconds", "--repeat"] {
            assert!(native.iter().any(|n| n == flag), "{flag} is native since P8-31");
        }
        assert!(crate::shoot::NATIVE_FLAGS.contains(&"--bounce"), "the bounce is native since P8-30");
        // P8-32: `--stay` and the `unverified:moved` arm are native (a shoot's own flag, and a profile's field for a verify)
        assert!(native.iter().any(|n| n == "--stay"), "--stay is native since P8-32");
        // P8-32: an `https` target is answered by Rust, in every spelling (the scheme route of C-34 is gone), and so is a target iris cannot PARSE the way
        // Python's `urlsplit` does (Chrome percent-encodes a `]` in the userinfo and would load `https://a]b@host/` over TLS where urlsplit raises: the
        // native preflight reports the same `ValueError` the Python's does, and dials nothing)
        for url in ["https://localhost:9/", "HTTPS://localhost:9/", "view-source:https://localhost:9/", "https://a]b@127.0.0.1:9/", "https://a[b@127.0.0.1:9/", "HTTPS://a]b@h/", "view-source:https://a]b@h/", "https://[::1/", "https://host]/", "https://[::1]/", "https://[::1]:9/x", "http://a]b@h/", " https://h/", "https:\th/"] {
            assert!(matches!(decide(&os(&["shoot", url]), &t), Decision::Native(_)), "{url:?}");
        }
        // ... and so is what parses and is not https, a `]` or an `https` elsewhere in the target notwithstanding
        for url in ["http://127.0.0.1:9/", "http://[::1]:9/", "http://a@h/", "http://127.0.0.1:9/a]b", "http://h/?q=https://x", "http://h/#https", "ftp://h/", "about:blank", "data:text/html,https://x", "view-source:http://h/"] {
            assert!(matches!(decide(&os(&["shoot", url]), &t), Decision::Native(_)), "{url:?}");
        }
        // an https target with `--keyboard` is answered here too
        assert!(matches!(decide(&os(&["shoot", "https://localhost:9/", "--keyboard"]), &t), Decision::Native(_)));
        assert!(matches!(decide(&os(&["shoot"]), &t), Decision::Native(Answer { code: 2, .. })), "a missing url is argparse's refusal, answered natively");
        assert!(matches!(decide(&os(&["shoot", "http://x/", "--dpr", "0"]), &t), Decision::Native(Answer { code: 2, .. })));
    }

    #[test]
    fn snap_and_baseline_are_whole_native_entries_and_nothing_is_the_pythons_from_argv() {
        // P8-33: neither verb names a flag the Rust does not read, so no flag sends a run to the Python
        let t = Table::shipped();
        for verb in ["snap", "baseline"] {
            assert!(matches!(t.get(verb), Some(Route::Native { flags: None, .. })), "{verb} is native for every flag");
        }
        // `snap` is session-only: the CLI's answer is the registry's refusal, and a usage error is the front's
        assert!(matches!(decide(&os(&["snap"]), &t), Decision::Native(Answer { code: 2, .. })), "--session is required");
        assert!(matches!(decide(&os(&["baseline", "record"]), &t), Decision::Native(Answer { code: 2, .. })), "a name is required");
        assert!(matches!(decide(&os(&["baseline", "frobnicate", "x", "--url", "u"]), &t), Decision::Native(Answer { code: 2, .. })), "an action is record or compare");
        // an empty target is answered here since P8-48c stage 4 (`unknown repo None`: a clean parse RUNS the verb, so `tests/no_python.rs` runs it in a private root); a sandbox copy and a remote-host url
        // are native since P8-39: their refusals are the contract cases `bt-sbx-*`
    }

    #[test]
    fn act_is_a_whole_native_entry_and_an_empty_session_is_answered_here() {
        // P8-36: from a shell no session is live in the process, so a single act answers the registry's refusal, and so does `--steps` (P8-37, verb `steps`); an empty `--session` is the same refusal
        // since P8-48c stage 4 (a clean parse reads the registry, so the cases `st-p848c-odd-*` replay it in a private root and nothing here runs it)
        let t = Table::shipped();
        assert!(matches!(t.get("act"), Some(Route::Native { flags: None, handler: Handler::Act })), "act is native for every flag");
        // a usage error is the front's: no `--session`, and a verb the parser does not know
        for argv in [&["act"][..], &["act", "--session", "s1", "--verb", "poke"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        // a table that still has the verb on Python hands even the plainest run over
        let mut python = Table::shipped();
        python.set("act", Route::Python);
        assert_eq!(decide(&os(&["act", "--session", "s1", "--verb", "click", "--ref", "e1"]), &python), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn observe_measure_and_look_are_whole_native_entries_and_hand_nothing_over_from_argv() {
        // P8-35: no flag of the three is outside the native set; since P8-48c stage 4 neither is any argv shape (an empty target, an integer past 64 bits, a `look` with no target and a `look --repo`
        // with no route are each answered here: a clean parse RUNS the verb, so `tests/no_python.rs` runs them in a private root and the cases `st-p848c-odd-*` replay them)
        let t = Table::shipped();
        for verb in ["observe", "measure", "look"] {
            assert!(matches!(t.get(verb), Some(Route::Native { flags: None, .. })), "{verb} is native for every flag");
        }
        // a usage error is the front's
        for argv in [&["observe"][..], &["measure"], &["observe", "--session", "a", "--url", "u"], &["look", "--grid", "x", "--url", "u"], &["observe", "--url", "u", "--budget", "x"]] {
            assert!(matches!(decide(&os(argv), &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
        // a table that still has the verb on Python hands even the plainest run over
        let mut python = Table::shipped();
        python.set("observe", Route::Python);
        assert_eq!(decide(&os(&["observe", "--url", "http://x/"]), &python), Decision::Python(Why::TableSaysPython));
    }

    #[test]
    fn record_is_a_whole_native_entry_and_answers_what_comes_before_a_take() {
        let t = Table::shipped();
        // whole since P8-45 stage 4: no flag and no screenplay key is the Python's (`film_take::not_plain` is gone), so a run that gets past the refusals is a take or a rehearsal HERE
        let route = t.get("record").expect("an entry");
        assert!(route.is_whole(), "record answers every invocation natively");
        assert!(matches!(route, Route::Native { flags: None, handler: Handler::Record }), "record names no flag the Python keeps");
        let says = |argv: &[&str]| match decide(&os(argv), &t) {
            Decision::Native(a) => Some((a.code, a.stdout)),
            Decision::Python(_) => None,
        };
        // a parse error is answered as argparse answers it
        assert_eq!(says(&["record"]).map(|a| a.0), Some(2));
        // the refusals that come before a take exists
        let (code, out) = says(&["record", "x.json", "--keep-tabs", "--json"]).expect("native");
        assert!(code == 1 && out.contains("\"state\": \"refused:keep-tabs\""), "{out}");
        let (code, out) = says(&["record", "x.json", "--route", "/a", "--json"]).expect("native");
        assert!(code == 1 && out.contains("there is no --repo to resolve it against"), "{out}");
        let (code, out) = says(&["record", "x.json", "--repo", "app", "--url", "http://127.0.0.1:9/", "--json"]).expect("native");
        assert!(code == 1 && out.contains("--repo and --url name two different things to film"), "{out}");
        // a LOCAL profile that says how to start its dev server (a profile FILE with a `start`) is native since P8-44 stage 4b: the start comes BEFORE the screenplay is judged, so a decide over one starts a
        // real server and is not made here (the conformance cases `st-cli-record-start-*` and `record_cli::tests` own it)
        // and one that starts nothing (a systemd user unit owns its server) is native, as a remote profile is
        assert!(says(&["record", "/nonexistent/x.json", "--repo", "demo", "--json"]).is_some());
        // a REMOTE profile has no server to start (P8-44 stage 5): its run is native and the screenplay is judged first, so a document that is not there is the refusal of `plan` and nothing is dialled
        let (code, out) = says(&["record", "/nonexistent/x.json", "--repo", "remote-demo", "--json"]).expect("native");
        assert!(code == 1 && out.contains("\"state\": \"refused:screenplay\""), "{out}");
        // a sandbox copy is resolved FIRST: one the box does not declare is the sandbox refusal (the Python's own words), one it does is a take, and the screenplay is judged before anything is dialled
        match says(&["record", "/nonexistent/x.json", "--repo", "remote-demo@one", "--json"]) {
            None => panic!("a sandbox copy is native since P8-44 stage 5"),
            Some((code, out)) => assert!(code == 1 && (out.contains("\"state\": \"refused:sandbox\"") || out.contains("\"state\": \"refused:screenplay\"")), "{out}"),
        }
    }
}
