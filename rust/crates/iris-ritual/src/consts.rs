//! THE ONE TABLE of every settle, stability, console, network and readiness window and budget (P8-28, SPEC C-11).
//!
//! C-11: the settle windows are UNCHANGED at parity. Each is a trade against never-a-false-green that only the owner makes, so this file is a
//! transcription of the frozen Python and nothing in it is tuned: `tests/settle_contract.rs` compares every entry of [`table`] with
//! `tests/data/settle-contract.json` (written from the live Python modules by `conformance/tools/settle_contract.py`), and
//! `tests/test_settle_contract.py` holds that file to the Python, so one changed value fails a test in whichever language moved it.
//!
//! The code reads these names and never a literal of its own. The table key is `<python module>.<python name>`.

/// A value as the Python holds it (an int and a float are different values: `2` is not `2.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Const {
    Int(i64),
    Float(f64),
    Str(&'static str),
    List(&'static [&'static str]),
}

// -- `iris/observe.py`: the sampler's windows --------------------------------------------------------------------------------------------

/// `observe.DEFAULT_SETTLE`: how long `observe` waits for the page to stop changing (seconds).
pub const OBSERVE_DEFAULT_SETTLE: f64 = 2.0;
/// `observe._SETTLE_INTERVAL`: the sampler's poll interval (seconds).
pub const SETTLE_INTERVAL: f64 = 0.15;
/// `observe._STABLE_WINDOW`: how long the page has to look identical before it counts as still (seconds).
pub const STABLE_WINDOW: f64 = 0.5;
/// `observe._MIN_STABLE_READS`: how many agreeing reads a window needs before it is evidence.
pub const MIN_STABLE_READS: i64 = 3;
/// `observe.MAX_SETTLE`: the longest budget iris honours (seconds).
pub const MAX_SETTLE: f64 = 60.0;
/// `observe._poll_gap`: the sleep before the next look is `SETTLE_INTERVAL * uniform(JITTER_LOW, JITTER_HIGH)`, never past the deadline.
pub const POLL_JITTER_LOW: f64 = 0.5;
pub const POLL_JITTER_HIGH: f64 = 2.0;

// -- `iris/ritual_capture.py`, `iris/ritual_canvas.py`, `iris/jsprelude.py`, `iris/cdpdom.py` -------------------------------------------------

/// The pass slice's floor in poll intervals: `max(_observe._window_for(budget), _observe._SETTLE_INTERVAL * 4)` in `ritual_capture.wait_for_capture` and
/// `rewatch_still`. The Python states it as a literal in both places and names it nowhere, so the contract file READS it from that source
/// (`conformance/tools/settle_contract.py`, `pass_budget_factor`) under the key `ritual_capture.PASS_BUDGET_INTERVALS`. It binds for any budget
/// under 2.4 s (`--settle 1`, `1.5`, `2`): how still a pass has to hold there is a C-11 window.
pub const PASS_BUDGET_INTERVALS: f64 = 4.0;

/// `ritual_capture._CONSOLE_SETTLE_SECONDS`: the sleep before a capture that was not asked to be watched.
pub const CONSOLE_SETTLE_SECONDS: f64 = 0.3;
/// `ritual_capture._AX_TIMEOUT`: the timeout of the settle watch's own calls (seconds).
pub const AX_TIMEOUT: f64 = 20.0;
/// `ritual_canvas._CANVAS_READ_CAP`: canvases the paint read looks at.
pub const CANVAS_READ_CAP: i64 = 8;
/// `jsprelude.WALK_LIMIT`: elements and text nodes one cross-root walk visits before it says so.
pub const WALK_LIMIT: i64 = 250_000;
/// `cdpdom.NODE_LIMIT`, `REDISCOVER_FLOOR`, `ROOT_LIMIT`, `DISCOVER_TIMEOUT`, `RESOLVE_TIMEOUT`, `_GIVE_UP_AFTER`, `GROUP`.
pub const NODE_LIMIT: i64 = 200_000;
pub const REDISCOVER_FLOOR: f64 = 0.5;
pub const ROOT_LIMIT: i64 = 1000;
pub const DISCOVER_TIMEOUT: f64 = 10.0;
pub const RESOLVE_TIMEOUT: f64 = 5.0;
pub const GIVE_UP_AFTER: i64 = 3;
pub const CLOSED_ROOTS_GROUP: &str = "iris-closed-roots";

// -- `iris/presence.py`: the readiness wait ----------------------------------------------------------------------------------------------

pub const READY_MAX_NAME: i64 = 200;
pub const READY_MAX_TEXT: i64 = 200;
pub const READY_MAX_NTH: i64 = 99;
/// `presence.DEFAULT_TIMEOUT` and `MAX_TIMEOUT`: the deadline of a wait (seconds), default and the most a caller may ask for.
pub const READY_DEFAULT_TIMEOUT: f64 = 5.0;
pub const READY_MAX_TIMEOUT: f64 = 30.0;
/// `presence.FIRST_POLL`, `MAX_POLL`, `BACKOFF`: the poll rhythm (seconds, seconds, factor).
pub const READY_FIRST_POLL: f64 = 0.1;
pub const READY_MAX_POLL: f64 = 0.5;
pub const READY_BACKOFF: f64 = 1.5;
pub const READY_MAX_RENDER_CHECKS: i64 = 64;
pub const READY_READ_TIMEOUT: f64 = 15.0;
pub const READY_POLL_TIMEOUT_FLOOR: f64 = 1.0;
pub const READY_POLL_TIMEOUT_CAP: f64 = 2.0;
pub const READY_REASON_LIMIT: i64 = 400;

// -- `iris/netwatch.py`: the network arm --------------------------------------------------------------------------------------------------

pub const NETWORK_POLICIES: &[&str] = &["local", "target", "open"];
pub const NETWORK_DEFAULT_POLICY: &str = "target";
pub const NETWORK_BAD_STATUS: i64 = 400;
pub const NETWORK_ABSENT_STATUS: i64 = 404;
pub const IRIS_BLOCK_REASON: &str = "inspector";
pub const NAME_NOT_RESOLVED: &str = "net::ERR_NAME_NOT_RESOLVED";
pub const BLACKHOLED_MAX: i64 = 20;
pub const BLACKHOLED_NAMED: i64 = 5;
pub const BLACKHOLE_HOST_LIMIT: i64 = 80;

// -- `iris/stability.py`, `iris/text.py` --------------------------------------------------------------------------------------------------

/// `stability.MAX_RUNS`: the most runs a `--repeat` does.
pub const STABILITY_MAX_RUNS: i64 = 50;
/// `text.CONSOLE_LIMIT` and `text.URL_LIMIT`: where a console message and a url are cut for printing.
pub const CONSOLE_LIMIT: i64 = 600;
pub const URL_LIMIT: i64 = 300;

/// Every entry, keyed `<python module>.<python name>`, in the Python file's own spelling.
#[must_use]
pub fn table() -> Vec<(&'static str, Const)> {
    use Const::{Float, Int, List, Str};
    vec![
        ("observe.DEFAULT_SETTLE", Float(OBSERVE_DEFAULT_SETTLE)),
        ("observe._SETTLE_INTERVAL", Float(SETTLE_INTERVAL)),
        ("observe._STABLE_WINDOW", Float(STABLE_WINDOW)),
        ("observe._MIN_STABLE_READS", Int(MIN_STABLE_READS)),
        ("observe.MAX_SETTLE", Float(MAX_SETTLE)),
        ("ritual_capture._CONSOLE_SETTLE_SECONDS", Float(CONSOLE_SETTLE_SECONDS)),
        ("ritual_capture._AX_TIMEOUT", Float(AX_TIMEOUT)),
        ("ritual_capture.PASS_BUDGET_INTERVALS", Float(PASS_BUDGET_INTERVALS)),
        ("ritual_canvas._CANVAS_READ_CAP", Int(CANVAS_READ_CAP)),
        ("jsprelude.WALK_LIMIT", Int(WALK_LIMIT)),
        ("cdpdom.NODE_LIMIT", Int(NODE_LIMIT)),
        ("cdpdom.REDISCOVER_FLOOR", Float(REDISCOVER_FLOOR)),
        ("cdpdom.ROOT_LIMIT", Int(ROOT_LIMIT)),
        ("cdpdom.DISCOVER_TIMEOUT", Float(DISCOVER_TIMEOUT)),
        ("cdpdom.RESOLVE_TIMEOUT", Float(RESOLVE_TIMEOUT)),
        ("cdpdom._GIVE_UP_AFTER", Int(GIVE_UP_AFTER)),
        ("cdpdom.GROUP", Str(CLOSED_ROOTS_GROUP)),
        ("presence.MAX_NAME", Int(READY_MAX_NAME)),
        ("presence.MAX_TEXT", Int(READY_MAX_TEXT)),
        ("presence.MAX_NTH", Int(READY_MAX_NTH)),
        ("presence.DEFAULT_TIMEOUT", Float(READY_DEFAULT_TIMEOUT)),
        ("presence.MAX_TIMEOUT", Float(READY_MAX_TIMEOUT)),
        ("presence.FIRST_POLL", Float(READY_FIRST_POLL)),
        ("presence.MAX_POLL", Float(READY_MAX_POLL)),
        ("presence.BACKOFF", Float(READY_BACKOFF)),
        ("presence.MAX_RENDER_CHECKS", Int(READY_MAX_RENDER_CHECKS)),
        ("presence.READ_TIMEOUT", Float(READY_READ_TIMEOUT)),
        ("presence.POLL_TIMEOUT_FLOOR", Float(READY_POLL_TIMEOUT_FLOOR)),
        ("presence.POLL_TIMEOUT_CAP", Float(READY_POLL_TIMEOUT_CAP)),
        ("presence.REASON_LIMIT", Int(READY_REASON_LIMIT)),
        ("netwatch.POLICIES", List(NETWORK_POLICIES)),
        ("netwatch.DEFAULT_POLICY", Str(NETWORK_DEFAULT_POLICY)),
        ("netwatch._BAD_STATUS", Int(NETWORK_BAD_STATUS)),
        ("netwatch._ABSENT_STATUS", Int(NETWORK_ABSENT_STATUS)),
        ("netwatch.IRIS_BLOCK_REASON", Str(IRIS_BLOCK_REASON)),
        ("netwatch.NAME_NOT_RESOLVED", Str(NAME_NOT_RESOLVED)),
        ("netwatch.BLACKHOLED_MAX", Int(BLACKHOLED_MAX)),
        ("netwatch.BLACKHOLED_NAMED", Int(BLACKHOLED_NAMED)),
        ("netwatch._HOST_LIMIT", Int(BLACKHOLE_HOST_LIMIT)),
        ("stability.MAX_RUNS", Int(STABILITY_MAX_RUNS)),
        ("text.CONSOLE_LIMIT", Int(CONSOLE_LIMIT)),
        ("text.URL_LIMIT", Int(URL_LIMIT)),
    ]
}
