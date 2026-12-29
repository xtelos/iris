//! Live sessions: what a process that HOLDS browsers owes them, and the lifecycle of one (`iris/session.py`, P8-34).
//!
//! **A SESSION CANNOT OUTLIVE THE PROCESS THAT OPENED IT (T-25).** `--remote-debugging-pipe` ties Chrome's life to its parent's descriptors: the browser is
//! gone the instant its opener exits, so a session is real only inside the process that holds its pipe. The persisted record is not a handle and not a way to
//! resurrect anything: it is CROSS-PROCESS VISIBILITY AND CONTROL (`session list` shows what the MCP server holds, `session close` ends one by identity, the TTL
//! ages out a session whose agent wandered off). Over MCP one long-lived process holds many; over the CLI each invocation is its own process, so
//! `session open` probes (opens, reports, closes) unless `--hold` keeps the process alive around it, and no other CLI process can drive a session: every verb
//! that needs the browser answers `refused:not-live-here` for one it does not hold.
//!
//! [`Host`] is that process's side: the live handles (`_LIVE`), the per-holder cap and its reservation, the record it writes at the open and the lease it takes
//! around a call, and the closes. It speaks the frozen Python's registry format (C-5): the record a Rust open writes is read, listed, expired and closed by a
//! Python process, and a Python record by this one, each leaving the other's LIVE session alone, because a record's holder says whose it is.
//!
//! The order of an open is the frozen Python's and it is a security property: every refusal that costs nothing comes before anything is spawned, recorded or
//! created, so a refusal leaves nothing behind. 1 the host list, 2 the upload root (the human's, judged hard: `refused:upload-root`, and over MCP `refused:upload-root-not-allowed`, P8-38) and the downloads and tabs combinations (argv-only
//! refusals; the features are P8-37's), 3 the owner tag, 4 the target policy, 5 the ttl, 6 the browser, 7 the reap and the cap, 8 the preflight, 9 the launch (the armed test clock
//! first: C-30), 10 the attach, the device, the navigation, 11 the artifact directory, the record, the handle.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use iris_browser::discover::{self, Discovery};
use iris_cdp::{Browser, CdpError, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_proc::slots::{self, NoSlot};
use iris_session::{hostlist, localprofiles, policy};
use iris_state::contain::{self, ArtifactsRoot, TempRoot};
use iris_state::dirs::{self, Env};
use iris_state::outpath::Door;
use iris_state::doors::{Answer, Doors, HandleDeadline, Handles};
use iris_state::identity::{LinuxProc, Procs};
use iris_state::registry::Fallback;
use iris_state::session::{holder_label, new_entry, self_holder, sid_is_valid, NewEntry, OWNER_MAX, SID_MAX};
use iris_state::signals::ProcSignals;
use iris_state::teardown::teardown;
use iris_state::testclock;
use iris_verdict::numeric::{self, is_finite_number};
use iris_verdict::{pystr, text, Value};

use crate::live_registry::Registry;
use crate::oneshot::{self, World, ATTACH_BUDGET, NAVIGATE_BUDGET};
use crate::plan::{self, Served};
use crate::result;
use crate::sandbox_pin::Check;
use crate::instance::{self, Instance, Leftover, Recorder};
use crate::{closed, downloads, downloads_fs, emulation, listing, moved, preflight, presence, ready, sandbox, uploads};

/// The holder kind of a CLI process (`procs._HOLDER_KIND`'s default) and of the MCP server (`cli.cmd_mcp`: `procs.declare_holder_kind("iris mcp")`). The words go into
/// every record's `holder.kind` and into `holder_label` (`iris mcp pid 4242`), so the server writes the Python's own string, with the space.
pub const HOLDER_CLI: &str = "cli";
pub const HOLDER_MCP: &str = "iris mcp";

/// `session.DEFAULT_TTL`: the idle TTL of the CLI. The MCP server's own default is shorter (180 s).
pub const DEFAULT_TTL: f64 = 600.0;
/// `session.TTL_MIN` and `TTL_MAX`: the bounds on a caller-chosen idle TTL, in seconds.
pub const TTL_MIN: f64 = 1.0;
pub const TTL_MAX: f64 = 3600.0;
/// `session.CLOSE_SETTLE`: how long a close waits for the browser's process group to wind down after the leader was closed.
pub const CLOSE_SETTLE: Duration = Duration::from_secs(3);
/// `session.IRIS_SESSION_CAP`, its default and its ceiling.
pub const SESSION_CAP_ENV: &str = "IRIS_SESSION_CAP";
pub const DEFAULT_SESSION_CAP: usize = 2;
pub const SESSION_CAP_MAX: usize = 16;
/// `session.CAP_NAMED_MAX`: how many open sessions a refusal names by row.
pub const CAP_NAMED_MAX: usize = 16;
/// `session.SKIPPED_MAX`: how many skipped rows one bulk close names. The COUNT is always complete.
pub const SKIPPED_MAX: usize = 20;
/// How long a close waits on the device clears (three commands).
const DEVICE_RESET_TIMEOUT: f64 = 2.0;

/// `session.RESULT_KEYS`: every key a session result carries, on EVERY path, in this order.
pub const RESULT_KEYS: [&str; 26] = [
    "state", "arm", "session", "url", "reason", "pid", "artifact_dir", "deadline", "holder", "login", "blackhole", "moved", "owner", "open_sessions", "busy",
    "slots_unavailable", "dialog_open", "allow_hosts", "resolver_rule", "isolation", "device", "keep_tabs", "downloads", "uploads", "allow_host_sources", "live_take",
];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn opt(x: Option<String>) -> Value {
    x.map_or(Value::Null, Value::Str)
}

fn pr(x: &str, limit: usize) -> String {
    text::printable(x, Some(limit)).into_string()
}

/// `session._res`: the one shape for every outcome, success and refusal alike. `arm` is stamped last.
#[must_use]
pub fn res(state: &str, sid: Option<&str>, url: Option<&str>, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", s(state));
    out.insert("session", sid.map_or(Value::Null, s));
    out.insert("url", url.map_or(Value::Null, s));
    out.insert("reason", s(reason));
    for (k, v) in extra {
        out.insert(k, v);
    }
    iris_verdict::arms::stamp(&mut out);
    out
}

/// A session id the way `open_session` builds it: `s` and the browser's pid.
#[must_use]
pub fn sid_of(pid: u32) -> String {
    format!("s{pid}")
}

/// `session.validate_sid`: `None` if `sid` is shaped like one iris mints, else the REASON it is not.
#[must_use]
pub fn validate_sid(sid: &str) -> Option<String> {
    if sid_is_valid(sid) {
        return None;
    }
    Some(format!(
        "session id must be the letter s and the browser's pid digits, like s12345, at most {SID_MAX} characters (got {})",
        pr(sid, 32)
    ))
}

/// `session.validate_owner`: `None` if `owner` is acceptable (a valid tag, or none for untagged), else the REASON it is not. The reason never carries the raw
/// value, only its length: it is printed, logged and shipped as JSON, and the value is exactly what the caller got wrong.
#[must_use]
pub fn validate_owner(owner: Option<&str>) -> Option<String> {
    let owner = owner?;
    if iris_state::session::owner_is_valid(owner) {
        return None;
    }
    let got = if owner.is_empty() {
        "an empty string".to_string()
    } else if owner.chars().count() > 100_000 {
        "a very long string".to_string()
    } else {
        format!("{} characters, at least one outside that set, a leading dash or dot, or past the limit", owner.chars().count())
    };
    Some(format!("owner must be 1 to {OWNER_MAX} characters from A-Z a-z 0-9 _ . - starting with a letter, digit or _ (got {got})"))
}

/// `session.session_cap`: `(cap, note)`, how many held sessions a process may have and what decided it. `IRIS_SESSION_CAP` must be a plain decimal whole number,
/// clamped to 1..=16; ANYTHING ELSE (empty, `inf`, `nan`, `-1`, `2.5`, `1e3`, a word) is not a number the caller chose and the answer is the default: a cap that
/// fails open on a malformed value is no cap, and `inf` parsing "fine" is how a clamp without a finiteness check sends infinity to "accept everything".
#[must_use]
pub fn session_cap(env: &dyn Env) -> (usize, String) {
    let Some(raw) = env.get(SESSION_CAP_ENV).filter(|r| !r.is_empty()) else { return (DEFAULT_SESSION_CAP, String::new()) };
    if !raw.chars().all(|c| c.is_ascii_digit()) {
        return (DEFAULT_SESSION_CAP, format!("{SESSION_CAP_ENV}={} is not a whole number, so the default {DEFAULT_SESSION_CAP} applies", pr(&raw, 16)));
    }
    let shown = pr(&raw, 16);
    let digits = raw.trim_start_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    // at most 6 significant digits are ever parsed: a longer one is far above the maximum and clamps like any other large one
    let n: usize = if digits.len() <= 6 { digits.parse().unwrap_or(SESSION_CAP_MAX + 1) } else { SESSION_CAP_MAX + 1 };
    if n < 1 {
        return (1, format!("{SESSION_CAP_ENV}={shown} is below 1, so 1 applies"));
    }
    if n > SESSION_CAP_MAX {
        return (SESSION_CAP_MAX, format!("{SESSION_CAP_ENV}={shown} is above {SESSION_CAP_MAX}, so {SESSION_CAP_MAX} applies"));
    }
    (n, String::new())
}

/// Python's `round(x)` to an int: half to even.
fn round_even(x: f64) -> i64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 && (r as i64) % 2 != 0 {
        return r as i64 - x.signum() as i64;
    }
    r as i64
}

/// `round(x, 1)` the way Python does it (the exact binary value, half to even).
fn round1(x: f64) -> f64 {
    format!("{x:.1}").parse().unwrap_or(x)
}

fn now_wall() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// What an open asks for. Every field is what `open_session` takes; the three features P8-37 and P8-38 own are carried so their refusals are the Python's.
#[derive(Clone, Debug, Default)]
pub struct OpenRequest {
    pub url: String,
    /// The idle TTL as the caller gave it (`None` is the CLI's default of 600 s). A non-finite one is the default, a finite one out of range is clamped, and
    /// either is said in the `opened` reason.
    pub ttl: Option<Value>,
    /// The LAUNCH ratio (a device's, or `--dpr`), as given: a signed whole number, because `measure --dpr` has no range.
    pub dpr: i64,
    /// The exact decimal text of a ratio past 64 bits, which the launch flag carries (P8-48c stage 4; `dpr` saturates). `None` for every ratio that fits.
    pub dpr_text: Option<String>,
    /// `--window`, already parsed, or the device's; `None` is the browser's own 1280 x 800.
    pub window: Option<(i64, i64)>,
    pub allow_all_hosts: bool,
    /// The caller's cooperation tag.
    pub owner: Option<String>,
    /// Whether the caller keeps the session past this call (`--hold`, `--keep-open`, the MCP server): counted against the cap. `false` is a probe that opens,
    /// looks and closes inside one call and takes a box-wide browser slot instead.
    pub held: bool,
    pub allow_schemes: Vec<String>,
    /// `--allow-host`, each as given; `None` when never given.
    pub allow_hosts: Option<Vec<String>>,
    pub allow_internal_hosts: bool,
    /// A device name from the closed table (`emulation::DEVICES`), already checked by the caller (`refused:device`).
    pub device: Option<String>,
    pub keep_tabs: bool,
    pub allow_downloads: bool,
    pub max_download_mb: Option<f64>,
    pub allow_uploads: Option<String>,
    pub max_upload_mb: Option<f64>,
    /// The MCP face's lever (`IRIS_UPLOAD_ROOTS`, read by the server and judged by `Judge::human_roots`): when `Some`, the named root must equal or lie inside one of these
    /// or the open is `refused:upload-root-not-allowed`. `None` on the CLI (a human at a shell names a root with the flag).
    pub upload_roots: Option<Vec<String>>,
    /// The caller has more to do before its open ANSWERS (a profile's sign-in) and will call [`Host::reveal`] when it has: until then no other call can drive the session, and a
    /// verb that names it is answered as one for an id nobody holds (`no-such-session`), which is what the frozen server's serial loop gives it (an open and the sign-in inside it
    /// are one call, so no other call can see the id before the open answers). A `close` of the session ends it.
    pub unrevealed: bool,
    /// Set when the target is an app profile's: the open launches that app ([`Host::open`]) and `url` is a route of its origin.
    pub app: Option<Box<AppOpen>>,
}

/// What an open of an app profile takes from the profile's file.
#[derive(Clone, Debug)]
pub struct AppOpen {
    pub spec: localprofiles::App,
    /// The profile's readiness condition for the route: a session is opened only once it is met, so a start-up screen is never driven as the app.
    pub ready: ready::Spec,
    /// The profile's `ready_timeout`: how long the window may take to appear, and how long the condition may.
    pub budget: f64,
    /// The profile's own `allow_hosts`.
    pub hosts: Vec<String>,
}

/// What a held app session carries beside a browser's.
pub struct AppHeld {
    pub origin: String,
}


/// What a session opened with `--allow-uploads DIR` holds (`Session.uploads`, P7-30): the realpath of the root the human named, the per-file cap and the clamp note. Fixed for the
/// session's life and never in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadConfig {
    pub root: String,
    pub max_mb: i64,
    pub max_bytes: i64,
    pub note: Option<String>,
}

/// The idle log of a session (`Session.log_step`).
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub n: usize,
    pub action: String,
    pub at: f64,
    pub url: Option<String>,
    /// The keywords of `Session.log_step(action, **fields)` (`state`, `reason`, `locator`, ...), in the order they were given: what `actions.ledger_verdict` reads and `flow.save` writes.
    pub fields: Vec<(String, Value)>,
}

impl Step {
    /// The inverse of [`Step::to_value`]: a row of [`crate::batch::Ledger`] (`{n, action, at, **fields}`) as the session's own step. `None` for a value that is not a row.
    #[must_use]
    pub fn from_value(row: &Value) -> Option<Step> {
        let Value::Dict(items) = row else { return None };
        let n = usize::try_from(row.get("n").and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None })?).ok()?;
        let action = row.get("action").and_then(Value::as_str)?.to_string();
        let at = match row.get("at") {
            Some(Value::Float(f)) => *f,
            Some(Value::Int(i)) => *i as f64,
            _ => 0.0,
        };
        let url = row.get("url").and_then(Value::as_str).map(str::to_string);
        let fields = items.iter().filter(|(k, _)| !matches!(k.as_str(), "n" | "action" | "at" | "url")).map(|(k, v)| (k.clone(), v.clone())).collect();
        Some(Step { n, action, at, url, fields })
    }

    /// The step as the Python holds it: `{n, action, at, [url], **fields}`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut items = vec![("n".to_string(), Value::Int(i64::try_from(self.n).unwrap_or(i64::MAX))), ("action".to_string(), Value::Str(self.action.clone())), ("at".to_string(), Value::Float(self.at))];
        if let Some(u) = &self.url {
            items.push(("url".to_string(), Value::Str(u.clone())));
        }
        for (k, v) in &self.fields {
            match items.iter_mut().find(|(key, _)| key == k) {
                Some(slot) => slot.1 = v.clone(),
                None => items.push((k.clone(), v.clone())),
            }
        }
        Value::Dict(items)
    }
}

/// The next [`Session::token`]: one per handle this process ever opens, never reused.
static NEXT_TOKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A live browser this process can still drive. Only ever reachable from the process that opened it.
pub struct Session {
    pub sid: String,
    /// The identity of THIS handle (P8-46): a live take is bound to the session OBJECT, never the id string, and a recycled id under a new handle is a new token.
    pub token: u64,
    live: Live,
    page: Page,
    /// D-14: the leaf check of a session opened on a sandbox. Every load of the sandbox's origin this process drives in the session goes through it ([`Session::navigate`]).
    check: Option<Check>,
    pub url: String,
    pub artifact_dir: String,
    pub ttl: f64,
    /// The deadline cell the host's entry for this session shares ([`Session::deadline`], [`Session::deadline_unsaved`]): always the number the record carries, never a second
    /// one computed here (two deadlines for one session is two answers to when it expires), and readable WITHOUT this session's lock, so a long call on one session never stops the
    /// reaper or another session's call from reading its deadline.
    timing: Arc<Mutex<Timing>>,
    pub blackhole: bool,
    pub allow_hosts: Vec<String>,
    pub file_hosts: Vec<String>,
    pub device: Option<String>,
    /// `keep_tabs` (P7-29): a popup the page opens stays open as a TAB. Reporting and the tab verbs read it; nothing decides on the record's copy.
    pub keep_tabs: bool,
    /// The downloads block of the opted-in session (`{allowed, dir, max_mb, max_files, total_max_mb}`), `None` for the denying default.
    pub downloads: Option<Value>,
    /// `uploads` (P7-30): `Some` for a session opened with `--allow-uploads DIR`. `None` is the default, and the `upload` verb then answers `refused:uploads-off`.
    pub uploads: Option<UploadConfig>,
    pub steps: Vec<Step>,
    /// Set for a session over an app iris launched.
    pub app: Option<AppHeld>,
}

/// What a launch holds, dropped in the order that is the teardown: the browser first (its process group ends), then the slot (the `flock` is released), then
/// the profile directory (removed, contained: it is a directory this process made), or the app's instance (every process of it ended and its folder
/// removed). An app's tree is recorded BEFORE its process goes.
struct Live {
    #[allow(dead_code)]
    record: Option<iris_proc::interrupt::Cleanup>,
    #[allow(dead_code)]
    recorder: Option<Recorder>,
    /// Shared so a live take's camera can hold a `Weak` of it (P8-46): the take's compositor outlives every call, and no call may keep Chrome alive after the session is closed.
    browser: Arc<Browser>,
    #[allow(dead_code)]
    slot: Option<slots::Slot>,
    home: Home,
}

/// Where a session's browser keeps what it writes.
enum Home {
    Profile(ProfileDir),
    App(Instance, Leftover),
}

impl Home {
    fn path(&self) -> &Path {
        match self {
            Home::Profile(p) => p.path(),
            Home::App(i, _) => i.root(),
        }
    }

    /// What could not be ended or removed, read after the session was dropped.
    fn leftover(&self) -> Option<Leftover> {
        match self {
            Home::Profile(_) => None,
            Home::App(_, l) => Some(l.clone()),
        }
    }
}

/// What one session's entry and its `Session` share: the deadline and whether the last touch could be written.
#[derive(Clone, Copy, Debug)]
struct Timing {
    deadline: f64,
    /// True while `deadline` holds a `touch` that could NOT be written to the record (the state directory was read-only or full): the record's deadline is
    /// then STALE, this process is the only one that knows the real one, and the reaper treats it as authoritative for this process's own handle.
    unsaved: bool,
}

/// One handle in the host's table (sessions as actors, P8-40): the session behind its OWN lock, and what everyone else needs to know of it without taking that lock.
///
/// The table's lock is held only to find, insert or remove an entry, never across a call; a call holds the SESSION's lock, so a long call on one session blocks only that session.
/// Everything the host reads about another session (its deadline, ttl, first step, pid, profile directory) is in here and immutable or behind the small timing lock.
struct Entry {
    /// `None` once a close has taken the session out (a call that raced the close finds nothing, as if it had come after).
    session: Mutex<Option<Session>>,
    /// [`Session::token`], readable without the session's lock: the live take's staleness check asks it while a call may hold the session.
    token: u64,
    timing: Arc<Mutex<Timing>>,
    ttl: f64,
    /// `Session.steps[0].at`, the open: the age of a session in the cap's refusal.
    opened_at: Option<f64>,
    profile: PathBuf,
}

impl Entry {
    fn timing(&self) -> Timing {
        *self.timing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_timing(&self, deadline: f64, unsaved: bool) {
        *self.timing.lock().unwrap_or_else(PoisonError::into_inner) = Timing { deadline, unsaved };
    }
}

impl Session {
    /// The idle deadline this session holds now (the record's, or the in-memory one while `deadline_unsaved`).
    #[must_use]
    pub fn deadline(&self) -> f64 {
        self.timing.lock().unwrap_or_else(PoisonError::into_inner).deadline
    }

    /// True while the deadline holds a touch that could not be written to the record.
    #[must_use]
    pub fn deadline_unsaved(&self) -> bool {
        self.timing.lock().unwrap_or_else(PoisonError::into_inner).unsaved
    }

    /// Why nothing of an app session's window may be read or driven now, or what it just tried: `None` for any other session, for an app whose window is
    /// under its origin with nothing cancelled since the last look, and while a dialog is open (no page call can run then).
    #[must_use]
    pub fn app_problem(&self) -> Option<String> {
        let origin = &self.app.as_ref()?.origin;
        let b = self.browser();
        if b.pending_dialog().is_some() {
            return None;
        }
        if !b.is_running() {
            return Some("refused:target: the app exited, so there is nothing to read; close this session".to_string());
        }
        let now = oneshot::top_url(b, &self.page);
        if !now.as_deref().is_some_and(|u| oneshot::under(origin, u)) {
            let shown = now.map_or_else(|| "a document iris cannot read".to_string(), |u| policy::redact(&u, 120));
            return Some(format!("refused:target: the window left the app's origin {origin} and shows {shown}, so iris reads and drives nothing there; close this session"));
        }
        // installed (and read) on every look, so a document loaded since the last one has it before the next input
        oneshot::guard(b, &self.page, origin).unwrap_or_else(Some).map(|why| format!("refused:target: {why}"))
    }

    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.live.browser
    }

    /// A weak handle on the session's browser, for a live take's camera: it never keeps Chrome alive past the session's close (a failed upgrade is a take with nothing to film).
    #[must_use]
    pub fn browser_weak(&self) -> std::sync::Weak<Browser> {
        Arc::downgrade(&self.live.browser)
    }

    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// `Page.navigate` in this session as a pinned run makes it (D-14): the document's certificate is read as it commits, and the second answer is the refusal sentence when it is not
    /// the sandbox's. A session that pins no sandbox navigates plainly.
    pub fn navigate(&self, url: &str, deadline: Deadline) -> (Result<iris_cdp::Navigated, CdpError>, Option<String>) {
        match &self.check {
            Some(check) => check.navigate(&self.live.browser, &self.page, url, deadline),
            None => (self.live.browser.navigate(&self.page, url, deadline), None),
        }
    }

    /// Does this session pin a sandbox (D-14): its loads are leaf-checked.
    #[must_use]
    pub fn pinned(&self) -> bool {
        self.check.is_some()
    }

    pub fn log_step(&mut self, action: &str, url: Option<&str>) {
        let n = self.steps.len() + 1;
        self.steps.push(Step { n, action: action.to_string(), at: now_wall(), url: url.map(str::to_string), fields: Vec::new() });
    }

    /// `Session.log_step(action, **fields)`: a step with its keywords (a `url` keyword is the step's own `url`).
    pub fn log_step_with(&mut self, action: &str, fields: Vec<(&str, Value)>) {
        let n = self.steps.len() + 1;
        let mut step = Step { n, action: action.to_string(), at: now_wall(), url: None, fields: Vec::new() };
        for (k, v) in fields {
            if k == "url" {
                step.url = v.as_str().map(str::to_string);
            } else {
                step.fields.push((k.to_string(), v));
            }
        }
        self.steps.push(step);
    }

    /// Every step as the Python's dicts, for `actions.ledger_verdict`.
    #[must_use]
    pub fn ledger(&self) -> Vec<Value> {
        self.steps.iter().map(Step::to_value).collect()
    }

    /// `hostlist.isolation(self.allow_hosts, self.blackhole)`: `default`, `widened`, `widened-to-internal` or `off`.
    #[must_use]
    pub fn isolation(&self) -> &'static str {
        hostlist::isolation(&self.allow_hosts, self.blackhole)
    }

    /// The browser, the page (to be REPLACED by a tab switch), the url and the step log of this session, borrowed together (`tabs.switch` rewrites the page and the url).
    pub fn parts_mut(&mut self) -> (&Browser, &mut Page, &mut String, &mut Vec<Step>) {
        (&self.live.browser, &mut self.page, &mut self.url, &mut self.steps)
    }
}

/// The path of the profile directory a session's browser was started with.
fn profile_of(sess: &Session) -> PathBuf {
    sess.live.home.path().to_path_buf()
}

/// The registries, the clock and the handles of one process. Build one per process (the MCP server) or per command (the CLI).
pub struct Host<'a> {
    world: World<'a>,
    holder_kind: String,
    sessions_file: String,
    servers_file: String,
    tmp: TempRoot,
    procs: LinuxProc,
    signals: ProcSignals,
    clock: Option<testclock::Clock>,
    live: Mutex<BTreeMap<String, Arc<Entry>>>,
    /// `_RESERVED`: the opens that passed the cap and have not been recorded yet, counted with the registry and the handles under `_CAP_LOCK`.
    reserved: Mutex<usize>,
    own_pid: u32,
    /// The checkout the front runs from (its `flows/` is one of iris's own locations an upload root must not hold), set by the front with [`Host::with_checkout`].
    checkout: Option<String>,
    /// What the process remembers was typed into a credential field of a session (the browser's own `_iris_typed_secrets`): the host cannot see it, the front that keeps
    /// the session's state can, so it hands the door a reader with [`Host::with_typed_secrets`]. `None` for a process that types nothing across calls (the CLI).
    typed_secrets: Option<TypedSecrets>,
    /// The sessions opened with [`OpenRequest::unrevealed`] and not yet [`Host::reveal`]ed: held, and drivable by nobody but the open that made them.
    unrevealed: Mutex<BTreeSet<String>>,
    /// The live take of this process (`live_take._TAKE`): one per server, bound to a session handle; `close` ends it through [`Registry::end_for`].
    takes: Registry,
}

/// A reader of the credential values typed into one session, by its id (empty for a session nothing was typed into, or one it does not know).
pub type TypedSecrets = fn(&str) -> Vec<String>;

/// One held open that passed the cap and has not been recorded yet: released exactly once, when its handle is in the table (it is counted there from then on)
/// or on ANY exit.
struct Reservation<'h, 'a> {
    host: &'h Host<'a>,
    live: bool,
}

impl Reservation<'_, '_> {
    fn release(&mut self) {
        if self.live {
            self.live = false;
            let mut n = self.host.reserved.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *n = n.saturating_sub(1);
        }
    }
}

impl Drop for Reservation<'_, '_> {
    fn drop(&mut self) {
        self.release();
    }
}

/// Why a host cannot be made: a state location iris cannot compute. The words the front prints.
pub type HostError = String;

impl<'a> Host<'a> {
    /// A host over this process's world. `holder_kind` is what this process IS ([`HOLDER_CLI`], or [`HOLDER_MCP`] for the server): it goes into every record it writes.
    ///
    /// # Errors
    /// No usable state location or temporary directory.
    pub fn new(world: World<'a>, holder_kind: &str) -> Result<Host<'a>, HostError> {
        let sessions_file = dirs::sessions_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
        let servers_file = dirs::servers_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
        let tmp_dir = dirs::temp_dir(world.env).map_err(|e| format!("iris: no usable temporary directory ({e:?})"))?;
        let tmp = TempRoot::new(&tmp_dir).ok_or_else(|| "iris: the temporary directory is not an absolute path".to_string())?;
        let clock = testclock::arm(world.env);
        Ok(Host {
            world,
            holder_kind: holder_kind.to_string(),
            sessions_file,
            servers_file,
            tmp,
            procs: LinuxProc::default(),
            signals: ProcSignals::new(),
            clock,
            live: Mutex::new(BTreeMap::new()),
            reserved: Mutex::new(0),
            own_pid: std::process::id(),
            checkout: None,
            typed_secrets: None,
            unrevealed: Mutex::new(BTreeSet::new()),
            takes: Registry::default(),
        })
    }

    /// Hand the host the reader of what was typed into a session's credential fields, so the one door that quotes the page's dialog message ([`Host::require_live`]) can
    /// scrub it, as the Python's door does from the browser's own memory.
    #[must_use]
    pub fn with_typed_secrets(mut self, reader: TypedSecrets) -> Host<'a> {
        self.typed_secrets = Some(reader);
        self
    }

    /// Name the checkout the process runs from, for the upload door's list of iris's own locations.
    #[must_use]
    pub fn with_checkout(mut self, checkout: Option<String>) -> Host<'a> {
        self.checkout = checkout;
        self
    }

    /// Speak for another pid: a test's stand-in for a peer process (the registry then judges what this host holds as a peer's).
    #[must_use]
    pub fn as_pid(mut self, pid: u32) -> Host<'a> {
        self.own_pid = pid;
        self
    }

    #[must_use]
    pub fn sessions_file(&self) -> &str {
        &self.sessions_file
    }

    /// One reading of the clock: the wall clock, or the test clock when it is armed (C-30). Every deadline is compared across processes.
    #[must_use]
    pub fn now(&self) -> f64 {
        match &self.clock {
            Some(c) => c.time(),
            None => now_wall(),
        }
    }

    /// Run `f` over the registries of this host.
    pub fn doors<R>(&self, f: impl FnOnce(&Doors<'_>) -> R) -> R {
        let now = || self.now();
        let doors = Doors::new(&self.sessions_file, &self.servers_file, self.tmp.clone(), &self.procs, &self.signals, &now).as_pid(self.own_pid);
        f(&doors)
    }

    /// The table of handles. HELD ONLY TO FIND, INSERT OR REMOVE an entry: never while a session's lock is taken or a browser is driven.
    fn handles(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<Entry>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unrevealed(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.unrevealed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Is `sid` a session opened with [`OpenRequest::unrevealed`] whose open has not answered yet? Such a refusal says nothing about the session's own state.
    #[must_use]
    pub fn is_unrevealed(&self, sid: &str) -> bool {
        self.unrevealed().contains(sid)
    }

    /// Let other calls drive a session opened with [`OpenRequest::unrevealed`]: its open is about to answer. Idempotent.
    pub fn reveal(&self, sid: &str) {
        self.unrevealed().remove(sid);
    }

    fn entry(&self, sid: &str) -> Option<Arc<Entry>> {
        self.handles().get(sid).cloned()
    }

    /// `session.live`: run `f` over the Session THIS process can still drive, or `None`. A session can be recorded (visible to `iris session list` anywhere on the
    /// box) and still be undrivable here, because the CDP pipe belongs to whoever opened it: `None` means "someone else's", not "gone".
    ///
    /// SESSIONS ARE ACTORS: `f` holds THIS session's lock for as long as it runs and nothing else of the host's, so a long call on one session never blocks another session's
    /// `with_session`, a `lease`, an `open`, a `list` or the reaper. For the same reason `f` must NEVER call a `Host` method that takes this session (`close`, `with_session`,
    /// `require_live`, `touch` of an expiring one): those wait for the lock `f` holds. The read-only ones (`lease`, `end_call`, `seconds_left`, `live_ids`, `list`) are safe.
    pub fn with_session<R>(&self, sid: &str, f: impl FnOnce(&mut Session) -> R) -> Option<R> {
        let entry = self.entry(sid)?;
        let mut guard = entry.session.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_mut().map(f)
    }

    /// [`Host::with_session`] that gives up when the session is busy in a call (`None` for a busy or an unknown session): the server's timer asks it for a session's steps, and a long call
    /// holds that session for as long as it likes, which must never stop the timer.
    pub fn try_with_session<R>(&self, sid: &str, f: impl FnOnce(&mut Session) -> R) -> Option<R> {
        let entry = self.entry(sid)?;
        let mut guard = match entry.session.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        guard.as_mut().map(f)
    }

    /// The ids of every handle this process holds.
    #[must_use]
    pub fn live_ids(&self) -> Vec<String> {
        self.handles().keys().cloned().collect()
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // the cap
    // ---------------------------------------------------------------------------------------------------------------------

    /// `session._held_here`: every session THIS process holds, as `(sid, record or None)`, from the registry and the handles.
    fn held_here(&self) -> Vec<(String, Option<Value>)> {
        let mut held: Vec<(String, Option<Value>)> = self.doors(|d| d.held_here()).into_iter().map(|(k, v)| (k, Some(v))).collect();
        for sid in self.handles().keys() {
            if !held.iter().any(|(k, _)| k == sid) {
                held.push((sid.clone(), None));
            }
        }
        held
    }

    fn age_of(&self, sid: &str, entry: Option<&Value>) -> Option<f64> {
        let opened = entry.and_then(|e| e.get("opened_at")).filter(|v| is_finite_number(v)).and_then(as_f64).or_else(|| self.entry(sid).and_then(|e| e.opened_at))?;
        Some(round1((self.now() - opened).max(0.0)))
    }

    /// `session._open_rows`: the refusal's rows `{session, owner, age}`, oldest first, escaped and bounded.
    fn open_rows(&self, held: &[(String, Option<Value>)]) -> Vec<(String, Value, Option<f64>)> {
        let mut rows: Vec<(String, Value, Option<f64>)> = held
            .iter()
            .map(|(sid, entry)| {
                let owner = entry.as_ref().map_or(Value::Null, |e| listing::owner_label(e.get("holder")));
                (pr(sid, SID_MAX), owner, self.age_of(sid, entry.as_ref()))
            })
            .collect();
        // oldest first: `-(age if age is not None else -1)`, stable
        rows.sort_by(|a, b| {
            let key = |r: &(String, Value, Option<f64>)| -(r.2.unwrap_or(-1.0));
            key(a).partial_cmp(&key(b)).unwrap_or(std::cmp::Ordering::Equal)
        });
        rows
    }

    fn say_rows(rows: &[(String, Value, Option<f64>)], total: usize) -> String {
        let mut parts: Vec<String> = rows
            .iter()
            .take(CAP_NAMED_MAX)
            .map(|(sid, owner, age)| {
                let who = match owner {
                    Value::Str(o) => format!("owner {o}"),
                    _ => "untagged".to_string(),
                };
                let age = age.map_or_else(|| "age unknown".to_string(), |a| format!("age {}s", round_even(a)));
                format!("{sid} ({who}, {age})")
            })
            .collect();
        if total > CAP_NAMED_MAX {
            parts.push(format!("and {} more", total - CAP_NAMED_MAX));
        }
        parts.join("; ")
    }

    /// `session._reserve_slot`: take a place under the cap, or the refusal that says why not. BEFORE any preflight, Browser or profile directory exists. Never
    /// evicts: the refusal names what is open and says how to make room, and nothing is closed. Counts AFTER the reap the caller just ran, so an expired session
    /// has already freed its place. A view iris cannot believe (a state file that exists and cannot be read) is a refusal in its own words, never "zero
    /// sessions".
    fn reserve(&self, url: &str, blackhole: bool) -> Result<Reservation<'_, 'a>, Value> {
        // COUNT AND CLAIM ARE ONE STEP: the check and the record have a browser spawn between them, so the reservation is counted under the one lock
        let mut reserved = self.reserved.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(fallback) = self.doors(|d| d.unreadable_view()) {
            let why = self.doors(|d| d.sessions().blocked_reason()).unwrap_or_else(|| format!("The file {} could not be read; run `iris doctor`.", self.sessions_file));
            let _ = fallback;
            return Err(res(
                "state-unreadable",
                None,
                Some(&iris_session::pyprint::encode_real(url)),
                &format!(
                    "iris cannot count the sessions this process holds against the cap ({SESSION_CAP_ENV}) over a session state file it cannot read, and will not guess, so nothing was opened. {why}"
                ),
                vec![("blackhole", Value::Bool(blackhole))],
            ));
        }
        let (cap, note) = session_cap(self.world.env);
        let held = self.held_here();
        let n = held.len() + *reserved;
        if n >= cap {
            let rows = self.open_rows(&held);
            let mut rows_text = Self::say_rows(&rows, held.len());
            if *reserved > 0 {
                if !rows_text.is_empty() {
                    rows_text.push_str("; ");
                }
                rows_text.push_str(&format!("{} more being opened right now", *reserved));
            }
            let reason = format!(
                "this process already holds {n} session(s), at the cap of {cap} ({SESSION_CAP_ENV}{}): {rows_text}. Close one with iris_close session=<sid>, or let its idle TTL lapse; iris never closes a session to make room, and a refusal is never a pass",
                if note.is_empty() { String::new() } else { format!("; {note}") }
            );
            let named: Vec<Value> = rows
                .into_iter()
                .take(CAP_NAMED_MAX)
                .map(|(sid, owner, age)| Value::Dict(vec![("session".to_string(), Value::Str(sid)), ("owner".to_string(), owner), ("age".to_string(), age.map_or(Value::Null, Value::Float))]))
                .collect();
            return Err(res("refused:session-cap", None, Some(&iris_session::pyprint::encode_real(url)), &reason, vec![("blackhole", Value::Bool(blackhole)), ("open_sessions", Value::List(named))]));
        }
        *reserved += 1;
        Ok(Reservation { host: self, live: true })
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // open
    // ---------------------------------------------------------------------------------------------------------------------

    /// `session.open_session`: open a session against a URL. Every outcome is a named state, and the answer is the one shape of [`RESULT_KEYS`].
    ///
    /// States: `refused:allow-host`, `refused:owner`, `refused:scheme`, `refused:no-browser`, `refused:session-cap`, `refused:busy`, `refused:slots-unavailable`,
    /// `refused:test-clock`, `state-unreadable`, `unreachable`, `open-failed`, `refused:no-document`, `refused:unconfirmable`, `refused:unrecordable`,
    /// `unverified:device`, `opened`.
    #[must_use]
    pub fn open(&self, req: &OpenRequest) -> Value {
        if let Some(app) = &req.app {
            return self.open_app(req, app);
        }
        let url = req.url.as_str();
        let blackhole = !req.allow_all_hosts;
        let config = dirs::config_dir(self.world.platform, self.world.env).unwrap_or_default();
        let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
        let limit = if req.allow_all_hosts { None } else { Some(hostlist::MAX_ENTRIES) };
        let (hosts, hosts_error) = match hostlist::check(&hosts_value, req.allow_internal_hosts, limit) {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e.0)),
        };
        // THE PART OF THE RULE A PROFILE FILE WIDENED: the session reports the union it was launched with, never the call's list alone
        let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
        let entries: Vec<Served> = plan::entries_for(&table, None);
        let file_hosts = plan::local_allow_hosts_for_url(url, &entries);
        let widened = hostlist::merge(&[&file_hosts, &hosts]);
        let finish = |state: &str, sid: Option<&str>, target: Option<&str>, reason: &str, mut extra: Vec<(&str, Value)>| -> Value {
            // Every outcome says which policy it was asked for, and an OPENED one says it in the sentence a caller quotes as well as in the key
            let reason = if state == "opened" { result::say_blackhole(&result::say_widened(reason, &hosts, blackhole, &file_hosts), blackhole) } else { reason.to_string() };
            if !extra.iter().any(|(k, _)| *k == "allow_hosts") {
                extra.push(("allow_hosts", Value::List(widened.iter().cloned().map(Value::Str).collect())));
            }
            if !extra.iter().any(|(k, _)| *k == "allow_host_sources") {
                let sources = hostlist::sources(&widened, &file_hosts, None);
                extra.push(("allow_host_sources", Value::Dict(sources.into_iter().map(|(h, w)| (h, s(w))).collect())));
            }
            if !extra.iter().any(|(k, _)| *k == "isolation") {
                extra.push(("isolation", s(hostlist::isolation(&widened, blackhole))));
            }
            extra.push(("blackhole", Value::Bool(blackhole)));
            // the target is the CALLER's text (argv, never encoded for its uses): it is encoded here, where it enters the printed document
            res(state, sid, target.map(iris_session::pyprint::encode_real).as_deref(), &reason, extra)
        };
        if let Some(why) = hosts_error {
            return finish(hostlist::STATE, None, Some(url), &why, vec![]);
        }
        // THE UPLOAD ROOT, judged FIRST like the host list (`session.open_session`): the root is the human's and hard, and a bad one is refused before anything is spawned
        let mut upload_cfg: Option<UploadConfig> = None;
        if let Some(raw) = &req.allow_uploads {
            let checkout = self.checkout.clone();
            let judge = uploads::Judge::new(self.world.env, self.world.platform, checkout);
            match uploads::session_root(&judge, raw, req.upload_roots.as_deref(), &mut || {}) {
                Err(uploads::RootRefusal::NotAllowed) => return finish(uploads::NOT_ALLOWED, None, Some(url), &uploads::not_allowed_reason(), vec![]),
                Err(uploads::RootRefusal::Bad(why)) => return finish(uploads::BAD_ROOT, None, Some(url), &why, vec![]),
                Ok(root) => {
                    let (mb, note) = uploads::cap_mb(req.max_upload_mb.map(Value::Float).as_ref());
                    upload_cfg = Some(UploadConfig { root, max_mb: mb, max_bytes: mb * uploads::MIB, note });
                }
            }
        } else if req.max_upload_mb.is_some() {
            return finish(
                uploads::BAD_ROOT,
                None,
                Some(url),
                "--max-upload-mb only means something with --allow-uploads DIR: the upload verb is off unless the session names the directory files may come from",
                vec![],
            );
        }
        if req.keep_tabs && req.device.is_some() {
            return finish(
                "refused:keep-tabs",
                None,
                Some(url),
                "keep_tabs cannot be combined with a device: the device override belongs to ONE page and a tab the page opened would not carry it, so a session that claims to be a phone would drive a desktop tab. Open the session without one of them",
                vec![],
            );
        }
        if req.max_download_mb.is_some() && !req.allow_downloads {
            return finish(
                "refused:downloads",
                None,
                Some(url),
                "--max-download-mb only means something with --allow-downloads: downloads are refused unless the session opts into saving them",
                vec![],
            );
        }
        if let Some(bad) = validate_owner(req.owner.as_deref()) {
            return finish("refused:owner", None, Some(url), &bad, vec![]);
        }
        // THE TARGET POLICY, the one door every session-backed verb goes through, before the cap, a preflight, a browser or a profile directory
        let allowed = policy::allowed_for(&req.allow_schemes, self.world.scheme_env.as_deref());
        if let Some(refusal) = policy::check_target(url, &allowed) {
            return finish(policy::STATE, None, Some(&refusal.url), &refusal.reason, vec![]);
        }
        // THE DOWNLOAD CAP, clamped like the ttl (`max_download_mb` is a whole number of MiB, default 25, 1 to 256): a value nobody can honour is bounded and SAID in the opened reason
        let download_cap: Option<(i64, Option<String>)> = if req.allow_downloads {
            Some(match req.max_download_mb {
                None => (iris_cdp::downloads::DEFAULT_MAX_MB, None),
                Some(mb) => match numeric::clamped(
                    "max_download_mb",
                    &Value::Float(mb),
                    numeric::Number::Int(iris_cdp::downloads::DEFAULT_MAX_MB),
                    numeric::Number::Int(iris_cdp::downloads::MIN_MB),
                    numeric::Number::Int(iris_cdp::downloads::MAX_MB),
                    numeric::Cast::Int,
                    true,
                ) {
                    Ok(c) => (
                        match c.value {
                            numeric::Number::Int(i) => i,
                            numeric::Number::Float(f) => f as i64,
                        },
                        c.note,
                    ),
                    Err(_) => (iris_cdp::downloads::DEFAULT_MAX_MB, None),
                },
            })
        } else {
            None
        };
        // BEFORE ANYTHING IS SPAWNED OR RECORDED: the one door both `--ttl` and the MCP `ttl` go through, so a value nobody can age never reaches a record
        let (ttl, ttl_note) = ttl_of(req);
        let exe = match discover::discover_with(self.world.discovery, self.world.chrome_override.as_deref(), self.world.env, self.world.target) {
            Discovery::Found { exec, .. } => PathBuf::from(exec),
            Discovery::OverrideMissing { value } => {
                return finish("refused:no-browser", None, Some(url), &format!("chrome-headless-shell not installed: {}={value}, and iris cannot see anything there", discover::IRIS_CHROME_ENV), vec![])
            }
            Discovery::InstalledRefused { reason } => return finish("refused:no-browser", None, Some(url), &format!("chrome-headless-shell not installed: {reason}"), vec![]),
            Discovery::Absent => return finish("refused:no-browser", None, Some(url), "chrome-headless-shell not installed; run: iris browser install", vec![]),
        };
        // On the way past, like every other entrypoint, and BEFORE the cap is counted so a session already past its deadline has freed its place
        let _ = self.reap_expired();
        let mut reservation = None;
        if req.held {
            match self.reserve(url, blackhole) {
                Ok(r) => reservation = Some(r),
                Err(refusal) => return refusal,
            }
        }
        let out = self.open_checked(req, &exe, ttl, ttl_note, download_cap, upload_cfg, &hosts, &file_hosts, &entries, &finish);
        if let Some(r) = reservation.as_mut() {
            r.release();
        }
        out
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn open_checked(
        &self,
        req: &OpenRequest,
        exe: &Path,
        ttl: f64,
        ttl_note: Option<String>,
        download_cap: Option<(i64, Option<String>)>,
        upload_cfg: Option<UploadConfig>,
        hosts: &[String],
        file_hosts: &[String],
        entries: &[Served],
        finish: &dyn Fn(&str, Option<&str>, Option<&str>, &str, Vec<(&str, Value)>) -> Value,
    ) -> Value {
        let url = req.url.as_str();
        let blackhole = !req.allow_all_hosts;
        let config = dirs::config_dir(self.world.platform, self.world.env).unwrap_or_default();
        let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
        // the preflight, asked BEFORE the browser is built: pointing a headless browser at a dead target hangs for 20 s and looks exactly like a broken binary
        let pf = match sandbox::preflight(url, preflight::TIMEOUT, None, &sandboxes_file) {
            Ok(p) => p,
            Err(e) => return finish("open-failed", None, Some(url), &format!("browser failed while opening the session: ValueError: {}", e.0), vec![]),
        };
        if !pf.ok {
            return finish("unreachable", None, Some(url), &pf.reason.unwrap_or_else(|| "target did not answer".to_string()), vec![]);
        }
        let plan = match sandbox::plan_run(url, blackhole, hosts, req.allow_internal_hosts, entries, None, &sandboxes_file) {
            Ok(p) => p,
            Err(what) => return finish("open-failed", None, Some(url), &format!("browser failed while opening the session: {what}"), vec![]),
        };
        // WHAT THIS BROWSER IS REPORTED TO HAVE BEEN LAUNCHED WITH: the file's part and the call's
        let allow_hosts = hostlist::merge(&[file_hosts, hosts]);
        let failed = |why: String| finish("open-failed", None, Some(url), &format!("browser failed while opening the session: {why}"), vec![]);
        // THE ARMED TEST CLOCK refuses FIRST (C-30): nothing is spawned, opened or created, before any existence check, slot or profile directory
        if testclock::arm(self.world.env).is_some() {
            return finish(testclock::REFUSED, None, Some(url), &testclock::refusal("start a browser"), vec![("busy", Value::Null), ("slots_unavailable", Value::Null)]);
        }
        if !exe.exists() {
            return failed(format!("chrome-headless-shell not found at {}", exe.display()));
        }
        // A HELD session takes no box-wide slot and never waits on one (the per-server cap and the idle TTL bound it); a probe is a one-shot and takes one
        let slot = if req.held || slots::disabled(&oneshot::SlotEnv(self.world.env)) {
            None
        } else {
            let sessions = &self.sessions_file;
            let dir = slots::slot_dir(Path::new(sessions));
            let (k, _) = slots::slot_count(&oneshot::SlotEnv(self.world.env), slots::default_slots());
            let (wait, _) = slots::slot_wait(&oneshot::SlotEnv(self.world.env));
            let acquired = if crate::seam::slots_held() { Err(NoSlot::Busy { slots: k, waited: Duration::ZERO, holders: Vec::new() }) } else { slots::acquire(&dir, k, Duration::from_secs_f64(wait)) };
            match acquired {
                Ok(slot) => Some(slot),
                Err(NoSlot::Busy { slots: n, waited, holders }) => {
                    let (info, message) = oneshot::busy_value(n, waited, wait, &holders);
                    return finish("refused:busy", None, Some(url), &message, vec![("busy", info)]);
                }
                Err(NoSlot::Unavailable { dir, reason, .. }) => {
                    let cause = text::printable(&reason, None).into_string();
                    let info = Value::Dict(vec![("dir".to_string(), s(&dir.to_string_lossy())), ("reason".to_string(), s(&reason))]);
                    return finish(
                        "refused:slots-unavailable",
                        None,
                        Some(url),
                        &format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {cause}. {}", oneshot::SLOTS_FIX),
                        vec![("slots_unavailable", info)],
                    );
                }
            }
        };
        let profile = match ProfileDir::create(Path::new(self.tmp.as_str())) {
            Ok(p) => p,
            Err(e) => return failed(format!("could not make a profile directory in {}: {e}", self.tmp.as_str())),
        };
        // a probe may have waited for its slot, and a held session for its preflight: what is about to run is judged again, now
        if let Err(why) = discover::recheck(self.world.discovery, self.world.chrome_override.as_deref(), self.world.env, self.world.target, exe) {
            return finish("refused:no-browser", None, Some(url), &why, vec![]);
        }
        let mut opts = LaunchOptions::new(exe, profile.path());
        let (w, h) = req.window.unwrap_or((1280, 800));
        opts.window = (u32::try_from(w).unwrap_or(u32::MAX), u32::try_from(h).unwrap_or(u32::MAX));
        // THE RATIO IS WHAT THE CALLER GAVE: `measure --dpr` is a bare `int` in the frozen CLI (no range), launches `--force-device-scale-factor=<n>` as given and reports the ratio
        // the browser then holds, so a 0 or a negative is passed through and not clamped to 1 (the other verbs refuse a ratio outside 1 to 4 before they get here)
        opts.dpr = req.dpr;
        opts.dpr_text = req.dpr_text.clone();
        opts.extra_args = plan.args.clone();
        // A HELD session HOLDS its dialogs: a confirm or a prompt waits for the caller's `dialog` verb and is never answered by iris. A probe has no verb to
        // answer with, so it dismisses
        opts.dialogs = if req.held { DialogPolicy::Hold } else { DialogPolicy::Dismiss };
        // D-14 (security audit F1 of P8-39): a session on a sandbox takes the same pin a verify does, the private certificate store and the leaf check on every document load
        let check = match crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref(), &mut opts) {
            Ok(c) => c,
            Err(why) => return finish("refused:sandbox", None, Some(url), &format!("sandbox profile refused: {why}; no session was opened"), vec![]),
        };
        let args = match opts.args() {
            Ok(a) => a,
            Err(e) => return failed(e.to_string()),
        };
        let browser = match Browser::open_pipe_env(exe, args, &opts.env, opts.dialogs, false) {
            Ok(b) => b,
            Err(e) => return failed(format!("failed to start {}: {e}", exe.display())),
        };
        let live = Live { record: None, recorder: None, browser: Arc::new(browser), slot, home: Home::Profile(profile) };
        {
            let mut st = live.browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(opts.dpr as f64);
            st.binary = Some(exe.to_string_lossy().into_owned());
            st.swiftshader = opts.swiftshader;
        }
        let b = &live.browser;
        let page = match b.attach_page(Deadline::after(ATTACH_BUDGET)) {
            Ok(p) => p,
            Err(e) => return failed(oneshot::failure_text(&e, ATTACH_BUDGET)),
        };
        // `Browser._events` keeps every event from the start (capped, the overflow counted), so a step's `console_errors` and downloads are read from a mark in it: the
        // evidence buffer is armed here, once, and a session that never armed it would read every step's console as clean
        b.evidence_arm();
        // downloads are DENIED and reported (a download is observed and never saved), and targets are discovered; both best effort, as the Python's
        let _ = b.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
        let discovering = b.discover_targets(&page.target_id, Deadline::after(ATTACH_BUDGET));
        if req.keep_tabs {
            // P7-29. The tracker needs Chrome's target discovery; a Chrome that refused it cannot keep tabs honestly (it could not even say a popup opened), so there is no session
            if !discovering {
                drop(live);
                return finish(
                    "refused:keep-tabs",
                    None,
                    Some(url),
                    "Chrome would not report the pages the browser opens (Target.setDiscoverTargets), so iris cannot keep tabs honestly; no session was opened",
                    vec![],
                );
            }
            b.enable_tabs(&page.target_id);
        }
        // THE DEVICE, applied BEFORE the first navigation and READ BACK before anything is recorded: a device that does not take is no session at all
        let mut device_block: Option<Value> = None;
        if let Some(name) = req.device.as_deref() {
            let Some(d) = emulation::device(name) else { return failed(format!("no such device {name}")) };
            let mut block = emulation::apply_device(b, &page, d, None);
            emulation::read_back_device(b, &page, &mut block, None);
            if block.get("read_back") != Some(&Value::Bool(true)) {
                let why = block.get("reason").map_or_else(|| "None".to_string(), |r| r.as_str().map_or_else(|| numeric::py_repr(r).unwrap_or_default(), str::to_string));
                let reason = format!("the device {name} was asked and NOT read back ({why}); no session was opened");
                drop(live);
                return finish("unverified:device", None, Some(url), &reason, vec![("device", block)]);
            }
            device_block = Some(block);
        }
        let mut dialog_open: Option<Value> = None;
        if let Some(c) = &check {
            if let Err(e) = c.arm_network(b, &page) {
                drop(live);
                return failed(oneshot::failure_text(&e, ATTACH_BUDGET));
            }
        }
        let (answer, refused_by_pin) = match &check {
            Some(c) => c.navigate(b, &page, url, Deadline::after(NAVIGATE_BUDGET)),
            None => (b.navigate(&page, url, Deadline::after(NAVIGATE_BUDGET)), None),
        };
        if let Some(why) = refused_by_pin {
            drop(live);
            return finish("refused:sandbox", None, Some(url), &format!("sandbox profile refused: {why}; no session was opened"), vec![]);
        }
        match answer {
            Ok(_) => {}
            Err(CdpError::DialogOpen { kind, message }) => {
                // A CONFIRM OR PROMPT ON LOAD, in a session that must not answer it: the page is alive and blocked on the caller's answer, so this is `opened` with
                // the dialog named, not a 30 s timeout and not `open-failed`
                dialog_open = Some(Value::Dict(vec![("type".to_string(), Value::Str(kind)), ("message".to_string(), Value::Str(message))]));
            }
            Err(e) => {
                drop(live.browser);
                return match oneshot::navigation_of(url, &e) {
                    // A SESSION ON A FILE IS A SESSION ON NOTHING: the tab is still `about:blank`, so every observe, act and check that followed would describe a
                    // blank page the caller believes is the url they named
                    Some(nav) => finish("refused:no-document", None, Some(url), &format!("{}; no session was opened", nav.reason), vec![]),
                    None => failed(oneshot::failure_text(&e, NAVIGATE_BUDGET)),
                };
            }
        }
        let sid = sid_of(live.browser.pid());
        let now = self.now();
        let artifacts = ArtifactsRoot::beside(&self.sessions_file);
        let artifact_dir = iris_os::path::join_relative(artifacts.as_str(), &sid);
        self.make_artifact_dir(&artifact_dir);
        // P7-29, THE OPT-IN. The directory is made (0700, inside this session's artifact directory, through the out-path door) BEFORE Chrome is told to write into it, and a session that
        // asked to save downloads and could not is no session: deny is the only other honest policy, and a caller who opted in must not be handed one that silently refuses.
        let mut dl_block: Option<Value> = None;
        if let Some((cap_mb, _)) = &download_cap {
            let door = iris_state::outpath::Door::new(self.world.env);
            let made = downloads_fs::ensure_downloads_dir(&door, &artifact_dir);
            let mut dl_why = made.clone().err();
            let mut no_modes = None;
            if let Ok(dir) = &made {
                // BEFORE Chrome is told to write there: a filesystem with no permission bits cannot make the saved file private or non-executable, so the opt-in is refused by name
                no_modes = downloads_fs::downloads_modes_refusal(dir, iris_os::files::MOUNT_TABLE);
                if no_modes.is_none() && !live.browser.allow_downloads(&artifact_dir, dir, cap_mb * iris_cdp::downloads::MIB, None, None, Deadline::after(ATTACH_BUDGET)) {
                    dl_why = Some("Chrome would not accept Browser.setDownloadBehavior allowAndName".to_string());
                }
            }
            if dl_why.is_some() || no_modes.is_some() {
                drop(live);
                self.undo_downloads_dir(&sid, &artifact_dir, &artifacts, None);
                let _ = contain::contain_artifact_dir(&sid, &artifact_dir, &artifacts).map(|t| contain::remove_empty_artifact_dir(&t));
                if let Some(why) = no_modes {
                    return finish(
                        "refused:downloads-root-no-modes",
                        None,
                        Some(url),
                        &format!("the session was asked to save downloads and iris will not: {}, so no session was opened", text::printable(&why, Some(400)).into_string()),
                        vec![],
                    );
                }
                let why = dl_why.unwrap_or_default();
                return finish(
                    "refused:downloads",
                    None,
                    Some(url),
                    &format!("the session was asked to save downloads and iris could not make it safe ({}), so no session was opened", text::printable(&why, Some(300)).into_string()),
                    vec![],
                );
            }
            dl_block = Some(Value::Dict(vec![
                ("allowed".to_string(), Value::Bool(true)),
                ("dir".to_string(), Value::Str(made.unwrap_or_default())),
                ("max_mb".to_string(), Value::Int(*cap_mb)),
                ("max_files".to_string(), Value::Int(i64::try_from(iris_cdp::downloads::MAX_FILES).unwrap_or(i64::MAX))),
                ("total_max_mb".to_string(), Value::Int(iris_cdp::downloads::TOTAL_MAX_BYTES / iris_cdp::downloads::MIB)),
            ]));
        }
        let profile_dir = live.home.path().to_string_lossy().into_owned();
        let device_name = req.device.as_deref().filter(|_| device_block.is_some());
        let mut entry = new_entry(
            &NewEntry {
                pid: live.browser.pid(),
                url,
                user_data_dir: &profile_dir,
                artifact_dir: &artifact_dir,
                opened_at: now,
                ttl,
                blackhole,
                owner: req.owner.as_deref(),
                allow_hosts: if blackhole { &allow_hosts } else { &[] },
                file_hosts: if blackhole { file_hosts } else { &[] },
                device: device_name,
                holder_kind: &self.holder_kind,
            },
            self.own_pid,
            &self.procs,
        );
        if req.keep_tabs {
            entry.insert("keep_tabs", Value::Bool(true)); // reporting only, like `blackhole`: nothing reads it back to decide
        }
        if let Some(block) = &dl_block {
            entry.insert("downloads", block.clone());
        }
        // A record that would not survive its own reaper must never be written: admission and retention cannot disagree
        if iris_state::session::confirmation(&entry, &self.tmp, &self.procs) != iris_state::session::Confirmation::Ours {
            let pid = live.browser.pid();
            let guids = live.browser.downloads(|t| t.unadopted());
            drop(live);
            self.undo_downloads_dir(&sid, &artifact_dir, &artifacts, Some(guids));
            let _ = contain::contain_artifact_dir(&sid, &artifact_dir, &artifacts).map(|t| contain::remove_empty_artifact_dir(&t));
            return finish(
                "refused:unconfirmable",
                None,
                Some(url),
                &format!("the browser started, but iris could not read back an identity for pid {pid} that its own reaper would accept, so nothing could ever confirm or kill it; iris closed it"),
                vec![],
            );
        }
        let deadline = entry.get("deadline").and_then(as_f64).unwrap_or(now + ttl);
        if !self.doors(|d| d.record(&sid, entry)) {
            // iris cannot account for this browser, so iris does not keep it
            let why = self.doors(|d| d.sessions().blocked_reason()).unwrap_or_else(|| self.sessions_file.clone());
            let guids = live.browser.downloads(|t| t.unadopted());
            drop(live);
            self.undo_downloads_dir(&sid, &artifact_dir, &artifacts, Some(guids));
            let _ = contain::contain_artifact_dir(&sid, &artifact_dir, &artifacts).map(|t| contain::remove_empty_artifact_dir(&t));
            return finish(
                "refused:unrecordable",
                None,
                Some(url),
                &format!("the session state file could not be written ({why}), so nothing could age this browser out or kill it; iris closed it rather than hold a process it cannot account for"),
                vec![],
            );
        }
        let mut sess = Session {
            sid: sid.clone(),
            token: NEXT_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            live,
            page,
            check,
            url: url.to_string(),
            artifact_dir: artifact_dir.clone(),
            ttl,
            timing: Arc::new(Mutex::new(Timing { deadline, unsaved: false })),
            blackhole,
            allow_hosts: if blackhole { allow_hosts.clone() } else { Vec::new() },
            file_hosts: if blackhole { file_hosts.to_vec() } else { Vec::new() },
            device: device_name.map(str::to_string),
            keep_tabs: req.keep_tabs,
            downloads: dl_block.clone(),
            uploads: upload_cfg.clone(),
            steps: Vec::new(),
            app: None,
        };
        sess.log_step("open", Some(url));
        // THE TARGET IS THE CALLER'S AND CAN HAVE COME FROM A PAGE'S LINK: the sentence prints the escaped, cut form. The `url` field and the log keep it whole.
        let mut reason = format!("opened a session on {}; idle TTL {}s", text::printable(&iris_session::pyprint::encode_real(&iris_verdict::userinfo::mask_url(url)), Some(text::URL_LIMIT)).into_string(), py_f0(ttl));
        if let Some(note) = &ttl_note {
            reason = format!("{reason} ({note})");
        }
        if req.keep_tabs {
            reason = format!(
                "{reason}; keep_tabs: a popup the page opens stays open as a TAB (at most {}, this page included; `tabs` lists them, `tab switch` drives one)",
                iris_cdp::popups::TAB_CAP
            );
        }
        if let (Some(block), Some((_, cap_note))) = (&dl_block, &download_cap) {
            let field = |k: &str| block.get(k).cloned().unwrap_or(Value::Null);
            let int = |v: Value| if let Value::Int(i) = v { i } else { 0 };
            reason = format!(
                "{reason}; downloads are SAVED (opted in) into {}, at most {} MiB each (enforced at every iris call and at the MCP server's idle tick, 5 s; NOT a hard limit between those), {} files, named by iris, mode 0600, never opened or run{}",
                field("dir").as_str().unwrap_or(""),
                int(field("max_mb")),
                int(field("max_files")),
                cap_note.as_ref().map_or_else(String::new, |n| format!(" ({n})")),
            );
        }
        let up_block = match &upload_cfg {
            None => Value::Dict(vec![("allowed".to_string(), Value::Bool(false))]),
            Some(cfg) => {
                reason = format!(
                    "{reason}; uploads are ON (opted in): `upload` may put a file from {} into a file input, at most {} MiB and {} files each time, and the PAGE can then read what it was given{}",
                    text::printable(&cfg.root, Some(200)).into_string(),
                    cfg.max_mb,
                    uploads::MAX_FILES,
                    cfg.note.as_ref().map_or_else(String::new, |n| format!(" ({n})")),
                );
                Value::Dict(vec![
                    ("allowed".to_string(), Value::Bool(true)),
                    ("root".to_string(), Value::Str(cfg.root.clone())),
                    ("max_mb".to_string(), Value::Int(cfg.max_mb)),
                    ("max_files".to_string(), Value::Int(i64::try_from(uploads::MAX_FILES).unwrap_or(8))),
                ])
            }
        };
        // WHERE THE DOCUMENT LANDED, said where a caller reads it: read after the record is made so a failed read costs nothing but the claim
        let mut moved_block = Value::Null;
        if dialog_open.is_none() {
            // With a dialog OPEN no page-level read can run (they block), so where the document landed is unknown, which is null, never "did not move"
            let ended = closed::probe_top(sess.browser(), sess.page(), "JSON.stringify(location.href)", 15.0).ok().and_then(|v| v.as_str().map(str::to_string)).and_then(|j| json_string(&j));
            if let Some(m) = ended.and_then(|e| moved::moved_between(url, &e)) {
                reason = format!("{reason} ({})", moved::moved_note_unjudged(&m));
                moved_block = Value::Dict(vec![("asked".to_string(), Value::Str(m.asked)), ("ended".to_string(), Value::Str(m.ended))]);
            }
        }
        if let Some(d) = &dialog_open {
            let kind = d.get("type").and_then(Value::as_str).unwrap_or("");
            let message = d.get("message").and_then(Value::as_str).unwrap_or("");
            reason = format!(
                "{reason}; the page raised a {kind} dialog ({}) while it loaded and it is OPEN: nothing else can run until you answer it with the `dialog` verb (accept or dismiss)",
                pystr::str_repr(message)
            );
        }
        let (log, _) = sess.browser().dialog_log();
        for seen in &log {
            if let Some(accepted) = seen.answered {
                reason = format!("{reason}; the page opened {}({}) on load and iris {} it", seen.kind, pystr::str_repr(&seen.message), if accepted { "accepted" } else { "dismissed" });
            }
        }
        let rule = plan.rule.clone();
        let pid = sess.browser().pid();
        self.publish(sess, req.unrevealed);
        finish(
            "opened",
            Some(&sid),
            Some(url),
            &reason,
            vec![
                ("moved", moved_block),
                ("pid", Value::Int(i64::from(pid))),
                ("artifact_dir", Value::Str(artifact_dir)),
                ("deadline", Value::Float(deadline)),
                ("owner", opt(req.owner.clone())),
                ("dialog_open", dialog_open.unwrap_or(Value::Null)),
                ("resolver_rule", opt(rule)),
                ("device", device_block.unwrap_or(Value::Null)),
                ("keep_tabs", Value::Bool(req.keep_tabs)),
                ("downloads", dl_block.unwrap_or_else(|| Value::Dict(vec![("allowed".to_string(), Value::Bool(false))]))),
                ("uploads", up_block),
            ],
        )
    }

    /// Put a recorded session in the table of handles.
    fn publish(&self, sess: Session, unrevealed: bool) {
        let sid = sess.sid.clone();
        let entry = Entry {
            token: sess.token,
            ttl: sess.ttl,
            timing: Arc::clone(&sess.timing),
            opened_at: sess.steps.first().map(|st| st.at),
            profile: profile_of(&sess),
            session: Mutex::new(Some(sess)),
        };
        if unrevealed {
            // BEFORE THE HANDLE IS PUBLISHED, so there is no instant at which another call can find the session and drive it
            self.unrevealed().insert(sid.clone());
        }
        self.handles().insert(sid, Arc::new(entry));
    }

    /// [`Host::open`] of an app profile: the app launched on the pipe into its own instance, its window taken to the route and waited on until the
    /// profile's readiness condition is met. Every refusal that costs nothing comes first, and every one after the launch leaves nothing running.
    fn open_app(&self, req: &OpenRequest, app: &AppOpen) -> Value {
        let url = req.url.as_str();
        let origin = app.spec.origin.as_str();
        let refused = |state: &str, reason: &str, extra: Vec<(&str, Value)>| res(state, None, Some(&iris_session::pyprint::encode_real(url)), reason, extra);
        let asked: Vec<&str> = [
            (req.device.is_some(), "a device"),
            (req.window.is_some(), "a window size"),
            (req.dpr != 1, "a pixel ratio"),
            (req.keep_tabs, "keep_tabs"),
            (req.allow_downloads || req.max_download_mb.is_some(), "downloads"),
            (req.allow_uploads.is_some() || req.max_upload_mb.is_some(), "uploads"),
            (req.allow_all_hosts, "allow_all_hosts"),
            (!req.allow_schemes.is_empty(), "allow_scheme"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        if !asked.is_empty() {
            return refused("refused:use", &format!("refused:use: {} cannot be asked of an app profile's session, so nothing was launched", asked.join(", ")), vec![]);
        }
        if !oneshot::under(origin, url) {
            return refused("refused:target", &format!("refused:target: the url is not under the app's origin {origin}"), vec![]);
        }
        let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
        let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
            Ok(h) => h,
            Err(e) => return refused(hostlist::STATE, &e.0, vec![]),
        };
        let widened = hostlist::merge(&[&app.hosts, &call_hosts]);
        if let Some(bad) = validate_owner(req.owner.as_deref()) {
            return refused("refused:owner", &bad, vec![]);
        }
        if testclock::arm(self.world.env).is_some() {
            return refused(testclock::REFUSED, &testclock::refusal("start the app"), vec![]);
        }
        if !Path::new(&app.spec.exec).is_file() {
            return refused("open-failed", &format!("the app's binary is not there: {}", app.spec.exec), vec![]);
        }
        let (ttl, ttl_note) = ttl_of(req);
        let _ = self.reap_expired();
        let _reservation = if req.held {
            match self.reserve(url, true) {
                Ok(r) => Some(r),
                Err(refusal) => return refusal,
            }
        } else {
            None
        };
        // a probe is a one-shot and takes a box-wide slot, as every probe does
        let slot = if req.held {
            None
        } else {
            match oneshot::acquire_slot(self.world.env, self.world.platform) {
                Ok(slot) => slot,
                Err(e) => return refused("refused:busy", &e.reason, vec![]),
            }
        };
        let rule = oneshot::resolver_rule(&widened);
        let leftover = Leftover::default();
        let dialogs = if req.held { DialogPolicy::Hold } else { DialogPolicy::Dismiss };
        let up = match oneshot::launch(&self.world, &app.spec, &rule, dialogs, app.budget, leftover.clone()) {
            Ok(up) => up,
            Err((arm, why)) => return refused(arm.unwrap_or("open-failed"), &why, vec![]),
        };
        let oneshot::AppUp { record, recorder, browser, instance, target } = up;
        let live = Live { record: Some(record), recorder: Some(recorder), browser: Arc::new(browser), slot, home: Home::App(instance, leftover) };
        let b = &live.browser;
        let failed = |why: String| refused("open-failed", &format!("the app could not be held: {why}"), vec![]);
        let page = match b.attach_target(&target, Deadline::after(ATTACH_BUDGET)) {
            Ok(p) => p,
            Err(e) => return failed(oneshot::failure_text(&e, ATTACH_BUDGET)),
        };
        b.evidence_arm();
        let _ = b.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
        let _ = b.discover_targets(&page.target_id, Deadline::after(ATTACH_BUDGET));
        let (width, height) = oneshot::APP_WINDOW;
        if let Err(e) = emulation::hold_size(b, &page, width, height, ATTACH_BUDGET.as_secs_f64()) {
            return failed(format!("its window could not be set to {width}x{height}: {e}"));
        }
        if let Err(why) = oneshot::guard_new_documents(b, &page, origin) {
            return failed(why);
        }
        if let Err(e) = b.navigate(&page, url, Deadline::after(NAVIGATE_BUDGET)) {
            return match oneshot::navigation_of(url, &e) {
                Some(nav) => refused("refused:no-document", &format!("{}; no session was opened", nav.reason), vec![]),
                None => failed(oneshot::failure_text(&e, NAVIGATE_BUDGET)),
            };
        }
        let clock = crate::settle::RealClock::new();
        let waited = ready::wait_within(&app.ready, Some(app.budget), app.budget, &clock, &mut |t| presence::read(b, &page, &app.ready, t));
        if iris_cdp::cancelled() {
            return failed("the call was cancelled while iris waited for the app to be ready".to_string());
        }
        if !waited.met {
            return failed(format!("the readiness condition {} was not met within {:.0}s ({}), and a start-up screen is never handed out as the app", ready::describe(&app.ready), app.budget, waited.reason));
        }
        let sid = sid_of(b.pid());
        let now = self.now();
        let artifacts = ArtifactsRoot::beside(&self.sessions_file);
        let artifact_dir = iris_os::path::join_relative(artifacts.as_str(), &sid);
        self.make_artifact_dir(&artifact_dir);
        let undo = || {
            let _ = contain::contain_artifact_dir(&sid, &artifact_dir, &artifacts).map(|t| contain::remove_empty_artifact_dir(&t));
        };
        let folder = live.home.path().to_string_lossy().into_owned();
        let entry = new_entry(
            &NewEntry {
                pid: b.pid(),
                url,
                user_data_dir: &folder,
                artifact_dir: &artifact_dir,
                opened_at: now,
                ttl,
                blackhole: true,
                owner: req.owner.as_deref(),
                allow_hosts: &widened,
                file_hosts: &app.hosts,
                device: None,
                holder_kind: &self.holder_kind,
            },
            self.own_pid,
            &self.procs,
        );
        if iris_state::session::confirmation(&entry, &self.tmp, &self.procs) != iris_state::session::Confirmation::Ours {
            let pid = b.pid();
            drop(live);
            undo();
            return refused("refused:unconfirmable", &format!("the app started, but iris could not read back an identity for pid {pid} that its own reaper would accept; iris closed it"), vec![]);
        }
        let deadline = entry.get("deadline").and_then(as_f64).unwrap_or(now + ttl);
        if !self.doors(|d| d.record(&sid, entry)) {
            let why = self.doors(|d| d.sessions().blocked_reason()).unwrap_or_else(|| self.sessions_file.clone());
            drop(live);
            undo();
            return refused("refused:unrecordable", &format!("the session state file could not be written ({why}), so nothing could age the app out; iris closed it"), vec![]);
        }
        let pid = b.pid();
        let mut sess = Session {
            sid: sid.clone(),
            token: NEXT_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            live,
            page,
            check: None,
            url: url.to_string(),
            artifact_dir: artifact_dir.clone(),
            ttl,
            timing: Arc::new(Mutex::new(Timing { deadline, unsaved: false })),
            blackhole: true,
            allow_hosts: widened.clone(),
            file_hosts: app.hosts.clone(),
            device: None,
            keep_tabs: false,
            downloads: None,
            uploads: None,
            steps: Vec::new(),
            app: Some(AppHeld { origin: origin.to_string() }),
        };
        sess.log_step("open", Some(url));
        // the guard goes in before any input, and a window already elsewhere is no session
        if let Some(why) = sess.app_problem() {
            drop(sess);
            self.doors(|d| d.forget(&sid));
            undo();
            return refused("refused:target", &why, vec![]);
        }
        let mut reason = format!("opened a session on the app at {}; idle TTL {}s", text::printable(&iris_session::pyprint::encode_real(url), Some(text::URL_LIMIT)).into_string(), py_f0(ttl));
        if let Some(note) = &ttl_note {
            reason = format!("{reason} ({note})");
        }
        let reason = result::say_blackhole(&result::say_widened(&reason, &call_hosts, true, &app.hosts), true);
        self.publish(sess, req.unrevealed);
        let sources = hostlist::sources(&widened, &app.hosts, None);
        res(
            "opened",
            Some(&sid),
            Some(&iris_session::pyprint::encode_real(url)),
            &reason,
            vec![
                ("pid", Value::Int(i64::from(pid))),
                ("artifact_dir", Value::Str(artifact_dir)),
                ("deadline", Value::Float(deadline)),
                ("owner", opt(req.owner.clone())),
                ("blackhole", Value::Bool(true)),
                ("isolation", s(hostlist::isolation(&widened, true))),
                ("allow_hosts", Value::List(widened.iter().cloned().map(Value::Str).collect())),
                ("allow_host_sources", Value::Dict(sources.into_iter().map(|(h, w)| (h, s(w))).collect())),
                ("resolver_rule", s(&rule)),
                ("keep_tabs", Value::Bool(false)),
                ("downloads", Value::Dict(vec![("allowed".to_string(), Value::Bool(false))])),
                ("uploads", Value::Dict(vec![("allowed".to_string(), Value::Bool(false))])),
            ],
        )
    }

    /// `session._undo_downloads_dir`: take back the `downloads/` directory an open made, so the artifact directory above it can be removed. An EMPTY `downloads/` makes the
    /// `rmdir` above it fail, and these failure paths write no record, so the reaper (which acts on records) would never collect it. Whatever Chrome had begun in it goes by the
    /// GUIDs the tracker was told about (`None`: Chrome's temp shape only). Never fails.
    fn undo_downloads_dir(&self, sid: &str, artifact_dir: &str, artifacts: &ArtifactsRoot, guids: Option<Vec<String>>) {
        if let Ok(token) = contain::contain_artifact_dir(sid, artifact_dir, artifacts) {
            let _ = downloads_fs::discard_unadopted(token.as_str(), guids.as_deref());
            let _ = downloads_fs::remove_empty_downloads_dir(token.as_str());
        }
    }

    /// `session._finish_downloads` and `_unadopted_of`: name the downloads that finished before the browser goes, so a file that completed after the last act is kept under its name
    /// rather than swept as a partial, and say what the session leaves unadopted (the exact GUIDs the reap that follows its close discards). Empty for a session that did not opt in.
    fn finish_downloads(&self, live: &Session) -> Vec<String> {
        let b = live.browser();
        if !b.downloads(|t| t.on) {
            return Vec::new();
        }
        let _ = downloads::refresh(b, &iris_state::outpath::Door::new(self.world.env), &[], b.pending_dialog().is_some());
        b.downloads(|t| t.unadopted())
    }

    /// `session._make_artifact_dir`: make a session's artifact directory, and the artifacts root above it, owner-only (0700). Never raises: artifacts are
    /// evidence, not lifecycle, and a directory iris cannot create must not cost the caller the session.
    fn make_artifact_dir(&self, artifact_dir: &str) {
        let root = iris_os::path::parent(artifact_dir);
        let door = iris_state::outpath::Door::new(self.world.env);
        if door.ensure_private_root(&root).is_none() {
            let _ = iris_os::files::dir_builder(0o700).recursive(true).create(artifact_dir);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // touch, the lease, require_live
    // ---------------------------------------------------------------------------------------------------------------------

    /// `session.touch`: push a session's idle deadline out. `None` means the record is gone or another process's reaper has claimed it, and a verb must not
    /// drive that browser. It is NOT said for a touch that could not be WRITTEN, nor for a fallback view with a live handle: the in-memory deadline moves instead
    /// (P6-15), and the handle is never dropped here.
    pub fn touch(&self, sid: &str, ttl: Option<f64>) -> Option<f64> {
        let handle_ttl = self.entry(sid).map(|h| h.ttl);
        let t = self.doors(|d| d.touch(sid, ttl, handle_ttl));
        if let Some(m) = t.handle {
            if let Some(h) = self.entry(sid) {
                h.set_timing(m.deadline, m.unsaved);
            }
        }
        t.deadline
    }

    /// `session.lease`: take the CALL LEASE on a session THIS process holds. `true` only when it landed. A `false` leaves the call to run unprotected.
    #[must_use]
    pub fn lease(&self, sid: &str) -> bool {
        if !self.handles().contains_key(sid) {
            return false;
        }
        self.doors(|d| d.lease(sid))
    }

    /// `session.end_call`: a call on `sid` is over, so drop its lease and start the idle window from NOW. Returns the new deadline.
    pub fn end_call(&self, sid: &str) -> Option<f64> {
        let holds = self.handles().contains_key(sid);
        let (deadline, moved) = self.doors(|d| d.end_call(sid, holds));
        if let Some(m) = moved {
            if let Some(h) = self.entry(sid) {
                h.set_timing(m.deadline, m.unsaved);
            }
        }
        deadline
    }

    /// `session.require_live`: the ONE door a session verb goes through before it drives a browser. `None` when `sid` may be driven now; otherwise
    /// `(state, reason)`, a refusal the verb renders in its own result shape. A stranded handle (the record is gone, or another process's reaper has claimed
    /// it) is closed here, through the one close path, before the refusal returns.
    ///
    /// THE DIALOG'S MESSAGE IS THE PAGE'S, and it is scrubbed here, at the one door, of what this process remembers was typed into a credential field of THIS session
    /// (`session.py`: `scrub_only(live(sid).browser, {"reason": message})`, before the `%r`): a page can build it from a credential typed earlier
    /// (`confirm('Use ' + document.title)`). The memory is the reader the front handed the host ([`Host::with_typed_secrets`]): the MCP server keeps a session's typed values
    /// between calls (`iris_act type`, the sign-in at open), so this door prints the refusal of EVERY verb while a dialog stands with them in it, and a process with no
    /// reader (a CLI one-shot types nothing across calls) has none to scrub.
    pub fn require_live(&self, sid: &str, dialog_ok: bool) -> Option<(String, String)> {
        let shown = pr(sid, SID_MAX + 8);
        if !self.handles().contains_key(sid) || self.unrevealed().contains(sid) {
            // AN ID NOT YET OPEN (the sign-in of the open that made it has not finished) is an id nobody holds, as it is for the frozen server
            return Some(("no-such-session".to_string(), format!("this process holds no live handle for a session {}", pystr::str_repr(&shown))));
        }
        if self.touch(sid, None).is_some() {
            // A PER-CALL VIEWPORT THAT COULD NOT BE CLEARED is taken out here, the first moment nothing blocks the browser, so the verb below sees the session as it was
            // the session's own lock, never the table's: the browser is driven here
            let held = self.with_session(sid, |h| {
                let _ = emulation::settle_viewport(h.browser(), h.page());
                if dialog_ok { None } else { h.browser().pending_dialog() }
            }).flatten();
            if let Some(d) = held {
                // read AFTER the session's own lock is released: the reader takes the front's lock on the session's state, and the verbs take the two in the other order
                let typed = self.typed_secrets.map(|read| read(sid)).unwrap_or_default();
                let message = crate::act::steps::scrub_text(&typed, &d.message);
                return Some((
                    "refused:dialog-open".to_string(),
                    format!(
                        "a {} dialog is open on session {shown} ({}), so iris dispatched nothing and made no CDP call: every page-level call blocks until it is answered. Answer it with the `dialog` verb (accept or dismiss)",
                        d.kind,
                        pystr::str_repr(&message)
                    ),
                ));
            }
            return None;
        }
        let _ = self.close(sid, "reap");
        Some((
            "no-such-session".to_string(),
            format!("session {shown} was reaped or closed (its idle TTL passed, or another process closed it), and iris closed this process's handle to it; open a new session"),
        ))
    }

    /// `session.seconds_left`: seconds until a session this process holds is due, or `None` if it is really gone. The hold loop's question.
    pub fn seconds_left(&self, sid: &str) -> Option<f64> {
        let handle = self.entry(sid).map(|h| h.timing().deadline);
        self.doors(|d| d.seconds_left(sid, handle))
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // close
    // ---------------------------------------------------------------------------------------------------------------------

    /// `session._reset_device`: take a session's device back out of its browser before the browser is closed. Never raises.
    fn reset_device(sess: &Session) {
        emulation::forget_viewport(sess.browser(), sess.page());
        let _ = emulation::clear_device(sess.browser(), sess.page(), Some(DEVICE_RESET_TIMEOUT));
    }

    /// `session._settled_survivor`: is anything of this session's group STILL running once it has had [`CLOSE_SETTLE`] to wind down? A bounded poll, not a
    /// sleep: a group that is already gone returns on the first read.
    fn settled_survivor(&self, entry: &Value) -> bool {
        let deadline = Instant::now() + CLOSE_SETTLE;
        let survives = || match entry.get("pgid").and_then(|g| iris_state::session::pid_of(Some(g))) {
            Some(group) => self.procs.group_alive(group),
            None => iris_state::session::pid_of(entry.get("pid")).is_some_and(|p| self.procs.is_alive(p)),
        };
        while survives() {
            if Instant::now() >= deadline {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// `session.close_session`: close one session. Reuses the teardown's states verbatim: `not-recorded`, `closed`, `terminated`, `killed`, `already-gone`,
    /// `identity-unconfirmed`, `pid-reused`. A session this process HOLDS is closed through its own Browser (which owns the process, so the exit is reaped);
    /// any other through the record, group and all. `cause` (`close`, `reap`, `eof`, `sigterm`, `sighup`) is what a live take says ended it (P8-46).
    ///
    /// A REFUSAL KEEPS ITS RECORD, and a record is forgotten only when its process is gone.
    #[must_use]
    pub fn close(&self, sid: &str, cause: &str) -> Value {
        // THE ENTRY OUT OF THE TABLE FIRST, then the session out of its entry: a call still running on it finishes (the lock waits for it) and a call that comes after finds nothing
        let held_handle = self.handles().remove(sid).and_then(|e| e.session.lock().unwrap_or_else(PoisonError::into_inner).take());
        // THE ONE HOOK FOR A LIVE TAKE (`session.close_session`): a take on this session handle is finished HERE, before its browser goes, and its finished log rides the result as `live_take`
        let ended = held_handle.as_ref().and_then(|s| self.takes.end_for(&s.sid, s.token, cause, &Door::new(self.world.env), &s.steps));
        let mut row = self.close_held(sid, held_handle);
        if let Some(block) = ended {
            row.insert("live_take", block);
        }
        row
    }

    /// The body of [`Host::close`] once the handle is out of the table.
    fn close_held(&self, sid: &str, held_handle: Option<Session>) -> Value {
        self.reveal(sid);
        let view = self.doors(|d| d.sessions().read());
        let listed = view.registry.listed();
        let record = listed.iter().find(|(k, _)| k == sid).map(|(_, v)| v.clone());
        let unreadable = matches!(view.fallback, Some(Fallback::Unreadable | Fallback::Corrupt | Fallback::UnsupportedVersion));
        let Some(live) = held_handle else {
            // no handle here: the door's own close (the record, by identity), shaped as every close is
            if record.is_none() && unreadable {
                let answer = self.doors(|d| d.unreadable_answer(Some(sid)));
                return self.row(&answer, sid, None);
            }
            let answer = self.doors(|d| d.close_session(sid));
            return self.row(&answer, sid, record.as_ref());
        };
        // `entry is None`: recorded once, reaped since (the browser died, or a reboot discarded the file). The handle is still ours to shut down, and saying
        // "not recorded" while holding a live browser would be the leak this module exists to prevent. An EXPLICIT close acts even on a fallback view
        // the record as the Python reads it: one whose process does not name its directory is HELD here and still the session this process opened (C-10: the
        // check is made at the signal, and a handle is closed through itself)
        let Some(entry) = record else {
            Self::reset_device(&live);
            let url = live.url.clone();
            let pid = live.browser().pid();
            let guids = self.finish_downloads(&live);
            let artifact_dir = live.artifact_dir.clone();
            let leftover = live.live.home.leftover();
            drop(live);
            self.undo_downloads_dir(sid, &artifact_dir, &ArtifactsRoot::beside(&self.sessions_file), Some(guids));
            if let Some(why) = leftover.and_then(|l| l.lock().unwrap_or_else(PoisonError::into_inner).take()) {
                return res("leaked-browser", Some(sid), Some(&url), &why, vec![]);
            }
            let reason = if view.persisted {
                "closed a live session that was no longer in the state file".to_string()
            } else {
                format!("closed a live session; the state file could not be read ({}), so its record could not be checked", view.fallback.map_or("", Fallback::word))
            };
            let _ = pid;
            let holder = holder_label(Some(&self_holder(&self.holder_kind, self.own_pid, &self.procs)));
            return res("closed", Some(sid), Some(&url), &reason, vec![("holder", Value::Str(holder))]);
        };
        let url = entry.get("url").cloned().unwrap_or(Value::Null);
        let holder = holder_label(entry.get("holder"));
        let owner = listing::owner_label(entry.get("holder"));
        Self::reset_device(&live);
        // what the session leaves unadopted is handed to the reap that follows (`_remember_unadopted`), which discards it by those exact names
        if live.browser().downloads(|t| t.on) {
            iris_state::partials::remember_unadopted(sid, self.finish_downloads(&live));
        }
        let leftover = live.live.home.leftover();
        drop(live);
        let mut state = "closed".to_string();
        let mut reason = "closed the session this process opened".to_string();
        let mut note: Option<String> = None;
        if self.settled_survivor(&entry) {
            // `Browser.close()` signalled the leader and something in Chrome's group outlived it AND outlived the settle: the group kill, and its named refusal.
            // A record this process HOLDS (its process does not name the directory, so it may be a stranger's: a record rewritten under this sid) is never
            // signalled, here as at every other door: the door's own refusal answers (`identity-unconfirmed`, the check's sentence), and the Python's teardown
            // makes the same check before it signals (`procs.Registry._kill`).
            let is_held = view.registry.held().iter().any(|(k, _)| k == sid);
            if is_held {
                let answer = self.doors(|d| d.close_session(sid));
                state = answer.state;
                note = answer.note;
                reason = answer.reason;
            } else {
                let outcome = self.doors(|d| teardown(&entry, &self.procs, &self.signals, d.waits));
                state = outcome.state.word().to_string();
                note = outcome.note.clone();
                reason = outcome.note.unwrap_or_else(|| format!("teardown reported {state}"));
            }
        }
        if let Some(why) = leftover.and_then(|l| l.lock().unwrap_or_else(PoisonError::into_inner).take()) {
            state = "leaked-browser".to_string();
            reason = why;
        }
        let mut row = res(&state, Some(sid), url.as_str(), &reason, vec![("holder", Value::Str(holder)), ("owner", owner)]);
        let _ = note;
        if matches!(state.as_str(), "closed" | "terminated" | "killed" | "already-gone") {
            // `_forget`: the writer's reap runs first, the process this closed no longer confirms, and the drop releases its profile directory and an empty
            // artifact directory through the containment tokens
            self.doors(|d| d.forget(sid));
        }
        iris_verdict::arms::stamp(&mut row);
        row
    }

    /// The row a door's answer is: the one shape of [`RESULT_KEYS`], with the `url` and the `owner` its record carried (read before the close, as the Python
    /// reads them off the record). A `not-recorded` or `state-unreadable` answer carries neither.
    fn row(&self, a: &Answer, sid: &str, record: Option<&Value>) -> Value {
        let (url, owner) = match (record, a.state.as_str()) {
            (Some(rec), st) if st != "not-recorded" && st != "state-unreadable" => (rec.get("url").cloned().unwrap_or(Value::Null), listing::owner_label(rec.get("holder"))),
            _ => (Value::Null, Value::Null),
        };
        let mut out = res(&a.state, Some(sid), None, &a.reason, vec![("holder", opt(a.holder.clone())), ("owner", owner)]);
        out.insert("url", url);
        iris_verdict::arms::stamp(&mut out);
        out
    }

    /// `session.close_scoped`: tear down recorded sessions and say what was left: `(rows, skipped)`. `skipped` is every session this process holds under
    /// ANOTHER owner that a scoped `all` left alone, as `{session, owner}` rows (escaped, uncut: the CLI cuts at [`SKIPPED_MAX`], so the count stays honest).
    /// Always empty for `everyone`, which takes everything and ignores the tag. An invalid `owner` is refused with one `refused:owner` row and nothing is closed.
    #[must_use]
    pub fn close_scoped(&self, everyone: bool, owner: Option<&str>) -> (Vec<Value>, Vec<Value>) {
        if let Some(bad) = validate_owner(owner) {
            return (vec![res("refused:owner", None, None, &bad, vec![])], Vec::new());
        }
        let rows = std::cell::RefCell::new(Vec::new());
        let scoped = self.doors(|d| {
            d.close_scoped(everyone, owner, &|sid| {
                let row = self.close(sid, "close");
                let answer = Answer {
                    state: row.get("state").and_then(Value::as_str).unwrap_or("").to_string(),
                    reason: String::new(),
                    note: None,
                    session: Some(sid.to_string()),
                    holder: None,
                };
                rows.borrow_mut().push(row);
                answer
            })
        });
        let mut rows = rows.into_inner();
        if rows.is_empty() {
            // the unreadable answer carries its own row
            rows = scoped.results.iter().map(|a| {
                let mut r = self.row(a, "", None);
                r.insert("session", Value::Null);
                r
            }).collect();
        }
        let skipped = scoped
            .skipped
            .iter()
            .map(|(sid, holder)| Value::Dict(vec![("session".to_string(), Value::Str(pr(sid, OWNER_MAX))), ("owner".to_string(), listing::owner_label(holder.as_ref()))]))
            .collect();
        (rows, skipped)
    }

    /// `session.close_own`: close every session THIS process holds, promptly. Never raises; returns the rows. What an `iris mcp` owes its sessions when it is
    /// told to stop: the browser dies with the pipe either way, but the record and the profile directory would outlive it until some later process's read
    /// dropped them. Only the handles, never the records of a dead holder: this is a shutdown path, not a sweep.
    pub fn close_own(&self, cause: &str) -> Vec<Value> {
        self.live_ids().iter().map(|sid| self.close(sid, cause)).collect()
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // the reaper
    // ---------------------------------------------------------------------------------------------------------------------

    /// `session.reap_expired`: close every session past its idle deadline. Called from every entrypoint and, for a long-lived process, from its idle tick.
    /// NEVER ACTS ON A FALLBACK VIEW, and never raises: a reaper that cannot run is a leaked browser, and one that raises is every iris command on the box.
    ///
    /// A claim is compare-and-act under one lock (`touch` refuses a claimed record), the kill is outside it, a record under a live CALL LEASE is not claimed,
    /// and a handle THIS process holds whose last touch could not be saved is REPAIRED, not claimed.
    pub fn reap_expired(&self) -> Vec<Value> {
        // an app a killed iris held has a detached service no record can reach
        instance::sweep_dead(Path::new(self.tmp.as_str()));
        let rows = std::cell::RefCell::new(Vec::new());
        let reaped = self.doors(|d| {
            d.reap_expired_with(self, &|sid| {
                let row = self.close(sid, "reap");
                let answer = Answer { state: row.get("state").and_then(Value::as_str).unwrap_or("").to_string(), reason: String::new(), note: None, session: Some(sid.to_string()), holder: None };
                rows.borrow_mut().push(row);
                answer
            })
        });
        for (sid, deadline) in &reaped.repaired {
            if let Some(h) = self.entry(sid) {
                let t = h.timing();
                if (t.deadline - *deadline).abs() < f64::EPSILON {
                    h.set_timing(t.deadline, false);
                }
            }
        }
        // `_reconcile_live`: another process closing a session (or the TTL reaper running in a CLI invocation) kills the browser but cannot reach the HOLDER's
        // memory, so the holder keeps a dead Session and never reaps its child. Gated on the view read AFTER the claim, because a claim is a writer
        let after = self.doors(|d| d.sessions().read());
        if after.persisted {
            let recorded: Vec<String> = after.registry.listed().into_iter().map(|(k, _)| k).collect();
            for sid in self.live_ids() {
                if !recorded.contains(&sid) {
                    let _ = self.close(&sid, "reap");
                }
            }
        }
        rows.into_inner()
    }

    /// `session.list_sessions`: every session iris currently stands behind, newest first, with `live_here` from this process's own handles.
    #[must_use]
    pub fn list(&self) -> Vec<Value> {
        let view = self.doors(|d| d.sessions().read());
        let now = self.now();
        let live = self.live_ids();
        listing::listing(&view.registry.listed(), now, &self.procs, self.own_pid, &|sid| live.iter().any(|l| l == sid))
    }

    /// The registry's view for a caller that needs the fallback: `(persisted, fallback word)`.
    #[must_use]
    pub fn view_state(&self) -> (bool, Option<&'static str>) {
        let v = self.doors(|d| d.sessions().read());
        (v.persisted, v.fallback.map(Fallback::word))
    }

    /// The live take of this process: the registry the two live-take tools and the close hook share.
    #[must_use]
    pub fn takes(&self) -> &Registry {
        &self.takes
    }

    /// The token of the live handle under `sid`, or `None` (`session.live` for the registry's staleness check).
    #[must_use]
    pub fn token_of(&self, sid: &str) -> Option<u64> {
        self.handles().get(sid).map(|e| e.token)
    }

    /// `sid in session.read()["sessions"]`: is this id in the registry's view (a live take's refusal says whether a session is recorded but another process's)?
    #[must_use]
    pub fn is_recorded(&self, sid: &str) -> bool {
        let v = self.doors(|d| d.sessions().read());
        v.registry.listed().iter().any(|(k, _)| k == sid)
    }

    /// The pid of this host (what a record's holder says when it is this process's).
    #[must_use]
    pub fn own_pid(&self) -> u32 {
        self.own_pid
    }

    /// The profile directory of a session this process holds (a test reads what the close should have removed).
    #[must_use]
    pub fn profile_dir_of(&self, sid: &str) -> Option<PathBuf> {
        self.entry(sid).map(|e| e.profile.clone())
    }
}

impl Handles for Host<'_> {
    fn deadline(&self, sid: &str) -> Option<HandleDeadline> {
        self.entry(sid).map(|h| {
            let t = h.timing();
            HandleDeadline { deadline: t.deadline, unsaved: t.unsaved }
        })
    }
}

/// The idle TTL an open asked for, held inside the bounds, and what to say when it was moved.
fn ttl_of(req: &OpenRequest) -> (f64, Option<String>) {
    let asked = req.ttl.clone().unwrap_or(Value::Float(DEFAULT_TTL));
    let clamp = numeric::clamped(
        "ttl",
        &asked,
        numeric::Number::Float(DEFAULT_TTL),
        numeric::Number::Int(TTL_MIN as i64),
        numeric::Number::Int(TTL_MAX as i64),
        numeric::Cast::Float,
        true,
    );
    match clamp {
        Ok(c) => (
            match c.value {
                numeric::Number::Float(f) => f,
                numeric::Number::Int(i) => i as f64,
            },
            c.note,
        ),
        Err(_) => (DEFAULT_TTL, None),
    }
}

/// `%.0f` of a float the way Python formats it (the exact binary value, half to even).
fn py_f0(x: f64) -> String {
    format!("{x:.0}")
}

fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// The string a `JSON.stringify(location.href)` probe returned: the probe hands back the JSON text of a string (quotes and all).
fn json_string(text: &str) -> Option<String> {
    match iris_state::json::loads_probe(text.as_bytes()) {
        Ok(Value::Str(s)) => Some(s),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cap(raw: Option<&str>) -> (usize, String) {
        let mut env = HashMap::new();
        if let Some(r) = raw {
            env.insert(SESSION_CAP_ENV.to_string(), r.to_string());
        }
        session_cap(&env)
    }

    #[test]
    fn the_holder_kinds_are_the_frozen_pythons_own_strings() {
        // the frozen source held `procs._HOLDER_KIND = "cli"` and the one `procs.declare_holder_kind("iris mcp")` call in `cli.py`; they are literals here now that the tree is retired
        assert_eq!(HOLDER_CLI, "cli");
        assert_eq!(HOLDER_MCP, "iris mcp");
    }

    #[test]
    fn the_cap_is_a_plain_decimal_clamped_to_one_to_sixteen_and_anything_else_is_the_default() {
        // a cap that fails open on a malformed value is no cap: `inf` must not read as "accept everything"
        assert_eq!(cap(None), (2, String::new()));
        assert_eq!(cap(Some("")), (2, String::new()));
        assert_eq!(cap(Some("5")), (5, String::new()));
        assert_eq!(cap(Some("0005")), (5, String::new()));
        assert_eq!(cap(Some("0")), (1, "IRIS_SESSION_CAP=0 is below 1, so 1 applies".to_string()));
        assert_eq!(cap(Some("17")), (16, "IRIS_SESSION_CAP=17 is above 16, so 16 applies".to_string()));
        assert_eq!(cap(Some("99999999999999999999")).0, 16, "a whole number too long to parse is far above the maximum and clamps like any large one");
        for bad in ["inf", "nan", "-1", "2.5", "1e3", "two", " 3", "3 ", "+3", "\u{663}"] {
            let (n, note) = cap(Some(bad));
            assert_eq!(n, 2, "{bad:?} is not a number the caller chose");
            assert!(note.contains("is not a whole number, so the default 2 applies"), "{bad:?}: {note}");
        }
    }

    #[test]
    fn python_rounds_half_to_even_and_the_cap_sentence_uses_it() {
        assert_eq!([0.5, 1.5, 2.5, 3.5, -0.5, 2.4, 2.6].map(round_even), [0, 2, 2, 4, 0, 2, 3]);
        assert_eq!(format!("{:.0}", 2.5_f64), "2", "`%.0f` of a ttl is half to even too");
        assert_eq!(format!("{:.0}", 600.0_f64), "600");
    }

    #[test]
    fn a_result_has_every_key_in_the_pythons_order_and_the_arm_is_the_state() {
        let r = res("refused:owner", None, Some("http://x/"), "no", vec![("blackhole", Value::Bool(true))]);
        let Value::Dict(items) = &r else { panic!() };
        assert_eq!(items.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), RESULT_KEYS.to_vec());
        assert_eq!(r.get("arm"), Some(&Value::Str("refused:owner".into())));
        assert_eq!(r.get("blackhole"), Some(&Value::Bool(true)));
        assert_eq!(r.get("pid"), Some(&Value::Null));
    }

    #[test]
    fn a_session_id_and_an_owner_tag_are_checked_by_shape_and_the_reason_never_carries_the_raw_value() {
        assert_eq!(validate_sid("s12345"), None);
        for bad in ["", "s", "12", "s1\n", "--everyone", "-x", "s123456789012345678901234", "S1"] {
            let why = validate_sid(bad).unwrap_or_else(|| panic!("{bad:?} is not a session id"));
            assert!(why.starts_with("session id must be the letter s and the browser's pid digits, like s12345, at most 24 characters (got "), "{why}");
        }
        assert_eq!(validate_owner(None), None);
        assert_eq!(validate_owner(Some("agent_1.a-b")), None);
        for (bad, got) in [("", "an empty string"), ("a b", "3 characters, at least one outside that set"), ("--everyone", "10 characters, at least one outside that set"), (".x", "2 characters")] {
            let why = validate_owner(Some(bad)).unwrap_or_else(|| panic!("{bad:?} is not a tag"));
            assert!(why.contains(got), "{bad:?}: {why}");
            assert!(!why.contains("everyone") || bad.is_empty(), "the raw value never rides the reason: {why}");
        }
        assert!(validate_owner(Some(&"x".repeat(65))).is_some() && validate_owner(Some(&"x".repeat(64))).is_none());
    }
}
