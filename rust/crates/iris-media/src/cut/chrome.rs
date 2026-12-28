//! The Chrome pass of `iris cut` (P8-47 stage 3): `_Scratch`, `_push_take`, `_pull_output` and `_chrome_pass` of the frozen `iris/cut.py`, and the cut's own browser.
//!
//! **The browser.** A fresh headless Chrome on the PIPE (no debugging port), in its own contained `iris-cut-` profile directory, holding a slot of the box-wide pool, the pid recorded at spawn and
//! `/proc/<pid>/exe` read back, and reaped before the pass reports. It loads ONE page, a `file:` page iris wrote into that profile directory (`scratch.html`): the take is handed to it as a
//! Blob, the planned crop is drawn on a canvas and the canvas is recorded. No page under test ever runs there, so the page-world door the evaluate goes through is a listed site
//! (`iris_cdp::worlds::MAIN_WORLD_SITES`, `eval`).
//!
//! **D-19: the pass is network-blackholed.** The frozen Python blackholes only its `--gif` pass; this browser is launched with `--host-resolver-rules=MAP * ~NOTFOUND` for EVERY pass, so a
//! request the scratch page makes to any host is never connected. No result key shows it (the sidecar's `browser` block has no `network`), so it is an intended difference
//! (`conformance/ALLOWED-DIFFERENCES.md`), and `rust/crates/iris/tests/cut_pass_real.rs` holds it: the rule is read back from the running process, and a request to a loopback listener is never accepted.
//!
//! **Teardown.** The browser is dropped first (its process group ends), then its slot, then its profile directory (removed, contained: a directory this process made), in that order, on every
//! path: a failure, a browser killed from outside, or an interrupt. `reaped` is read after the browser is gone.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iris_os::files;
use iris_cdp::{codec, Browser, CdpError, Deadline, DialogPolicy, LaunchOptions};
use iris_proc::profile::ProfileDir;
use iris_proc::slots::Slot;
use iris_ritual::oneshot::acquire_slot;
use iris_ritual::pagejs;
use iris_ritual::visual::{b64_decode, b64_encode};
use iris_state::dirs::{self, Env, Platform};
use iris_state::identity::{LinuxProc, Procs};
use iris_verdict::Value;

use super::args::run_config;
use super::audio::{self, AudioPass, RUN_JS_D12};
use super::plan::Plan;
use super::util::{printable, round_to};
use super::CutFailed;
use crate::pyos;

/// `tempfile.mkdtemp(prefix="iris-cut-")`: what the profile directory of a cut's own browser is called (written into the sidecar, `browser.profile_prefix`).
pub const PROFILE_PREFIX: &str = "iris-cut-";
/// The resolver rule of the blackhole (`cut.GIF_RESOLVER_RULE`): every host name is "not found", an IP literal included.
pub const BLACKHOLE_RULE: &str = "MAP * ~NOTFOUND";
/// `cut.MAX_OUTPUT_BYTES`.
pub const MAX_OUTPUT_BYTES: i64 = 512 * 1024 * 1024;
/// `cut.SLICE_BYTES`.
pub const SLICE_BYTES: usize = 512 * 1024;
/// `cut._SCRATCH_PAGE`.
pub const SCRATCH_PAGE: &str = "<!doctype html><title>iris cut</title><body></body>";

const PUSH_JS: &str = include_str!("../../../iris-js/assets/cut/PUSH_JS.js");
const PREPARE_JS: &str = include_str!("../../../iris-js/assets/cut/PREPARE_JS.js");
const RUN_JS: &str = include_str!("../../../iris-js/assets/cut/RUN_JS.js");
const SLICE_JS: &str = include_str!("../../../iris-js/assets/cut/SLICE_JS.js");
/// `String(location.protocol)` (`chrome_pass.1.js`) and `JSON.stringify(window.__iris_cut)` (`chrome_pass.2.js`).
const PROTOCOL_JS: &str = include_str!("../../../iris-js/assets/cut/chrome_pass.1.js");
const STATE_JS: &str = include_str!("../../../iris-js/assets/cut/chrome_pass.2.js");

/// What a pass can come to besides a film.
#[derive(Clone, Debug, PartialEq)]
pub enum PassError {
    /// `CutFailed`: a named state and its sentence (`run` answers `_result(state, reason)`).
    Failed(CutFailed),
    /// No browser was started: the pool gave no slot (`browser.SlotsRefused`: `refused:busy`, `refused:slots-unavailable`, `reason` is `str(exc)`), or the browser failed the check made once
    /// the slot was held (`refused:no-browser`).
    NotStarted { state: String, reason: String },
    /// `(BrowserError, OSError, ValueError, KeyError, TypeError)` out of the browser's own calls: the exception's class name, which `run` words as `the browser could not be driven (...)`, and
    /// `str(exc)` when the port knows it in the Python's own words (`None` where it does not carry one). `iris cut` prints the class alone, as the frozen Python does; `iris doctor --media`
    /// prints both (`(BrowserError: browser closed the pipe)`).
    Driven(String, Option<String>),
}

impl PassError {
    /// A driven failure that has a class and no message (the Python's `cut` prints the class alone).
    #[must_use]
    pub fn driven(class: &str) -> PassError {
        PassError::Driven(class.to_string(), None)
    }

    /// A driven failure with `str(exc)` in the Python's words.
    #[must_use]
    pub fn driven_saying(class: &str, message: &str) -> PassError {
        PassError::Driven(class.to_string(), Some(message.to_string()))
    }

    fn failed(state: &str, reason: &str) -> PassError {
        PassError::Failed(CutFailed { state: state.to_string(), reason: reason.to_string() })
    }

    /// `CutFailed(state, reason)` as a pass error (the GIF pass raises the same exception).
    #[must_use]
    pub fn failed_state(state: &str, reason: &str) -> PassError {
        PassError::failed(state, reason)
    }
}

/// The `BrowserError` family of a call that did not answer, by class name.
fn class_of_cdp(e: &CdpError) -> &'static str {
    match e {
        CdpError::Timeout { .. } | CdpError::NotReady { .. } => "CdpTimeout",
        CdpError::DialogOpen { .. } => "DialogOpen",
        CdpError::WorldUnavailable(_) => "WorldUnavailable",
        _ => "BrowserError",
    }
}

/// `str(exc)` of the exception the frozen `browser.py` raises for the same failure, as far as the CDP error says it: the words a caller that prints the message (`iris doctor --media`) must carry.
///
/// Equal to the Python's for a closed pipe, a failed write's wording and a call Chrome answered with an error (`<method> failed: {'code': N, 'message': '...'}`, the Python's dict repr);
/// a timeout carries the Python's template with THIS port's call id (each side counts the calls it made, so the number can differ). Failures only this port has (a refused call, a reply it
/// could not read) carry their own sentence.
#[must_use]
pub fn python_text_of_cdp(e: &CdpError) -> String {
    match e {
        CdpError::Closed(_) => "browser closed the pipe".to_string(),
        CdpError::WriteFailed(why) => format!("write to chrome failed (pipe closed, chrome dead?): {why}"),
        CdpError::Timeout { what, waited, .. } => timeout_text(what, waited.as_secs_f64()),
        CdpError::Remote { method, code, message } => format!("{method} failed: {{'code': {code}, 'message': {}}}", iris_verdict::pystr::str_repr(message)),
        other => other.to_string(),
    }
}

/// `CDP timeout after %.1fs waiting for id=%d`: the call's id out of this port's `what` (`<method> (id=N)`), or the whole `what` when it has none.
fn timeout_text(what: &str, waited: f64) -> String {
    let id = what.find("(id=").and_then(|at| what[at + 1..].strip_suffix(')').or_else(|| what[at + 1..].split(')').next()));
    format!("CDP timeout after {waited:.1}s waiting for {}", id.unwrap_or(what))
}

impl From<CdpError> for PassError {
    fn from(e: CdpError) -> PassError {
        PassError::driven_saying(class_of_cdp(&e), &python_text_of_cdp(&e))
    }
}

/// `type(exc).__name__` and `str(exc)` of the `OSError` an `open` or `mkdir` raised: `filename` is the path the call named (`[Errno 13] Permission denied: '/x'`).
fn io_class(e: &std::io::Error, filename: Option<&str>) -> PassError {
    PassError::driven_saying(pyos::class_of_error(e), &iris_state::outpath::os_error_text(e, filename))
}

/// `tempfile`'s `FileNotFoundError` words for a temporary directory that cannot be had (the Rust never guesses one, `TempDirError`).
fn temp_dir_words(e: dirs::TempDirError) -> String {
    match e {
        dirs::TempDirError::NotUnicode(name) => format!("the environment variable {name} is not UTF-8, so no temporary directory was chosen"),
        dirs::TempDirError::NoUsableCandidate => "[Errno 2] No usable temporary directory found".to_string(),
        dirs::TempDirError::NoRandom => "the random source could not be read".to_string(),
    }
}

/// What `browser.Browser.start` and `.attach` raise for a launch that failed, in the Python's words: a binary that is not there, a spawn that failed, a browser that never answered (it closed the
/// pipe, or the call timed out). `iris_cdp` words the last as `the browser started and did not answer: <CdpError>`; the CdpError's text is read back from it (its two openings are fixed by
/// `python_text_of_cdp`'s own test).
#[must_use]
pub fn launch_error(e: &iris_cdp::LaunchError, exe: &Path) -> PassError {
    use iris_cdp::LaunchError;
    match e {
        LaunchError::NoBrowser(p) => PassError::driven_saying("BrowserError", &format!("chrome-headless-shell not found at {}", p.display())),
        LaunchError::Spawn(why) => PassError::driven_saying("BrowserError", &format!("failed to start {}: {why}", exe.display())),
        LaunchError::NotUp(text) if text.starts_with("browser closed the pipe") => PassError::driven_saying("BrowserError", "browser closed the pipe"),
        LaunchError::NotUp(text) if text.starts_with("CDP timeout after ") => {
            let (head, tail) = text.split_once(" waiting for ").unwrap_or((text, ""));
            let waited = head.trim_start_matches("CDP timeout after ").trim_end_matches('s').parse::<f64>().unwrap_or(0.0);
            PassError::driven_saying("CdpTimeout", &timeout_text(tail, waited))
        }
        other => PassError::driven_saying("BrowserError", &other.to_string()),
    }
}

/// What a launch reads from outside itself, so a test gives it a private world.
pub struct World<'a> {
    pub env: &'a dyn Env,
    pub platform: Platform,
    /// The browser the discovery found and the probe ran: the one a cut launches.
    pub exe: &'a Path,
    /// Asked once the slot is held, right before the launch: is `exe` still what iris would run (`iris_browser::discover::recheck`)? An `Err` is the sentence, and nothing is run.
    pub recheck: &'a dyn Fn() -> Result<(), String>,
}

/// `pathlib.Path(page).as_uri()`.
#[must_use]
pub fn file_uri(path: &Path) -> String {
    format!("file://{}", iris_verdict::pystr::quote(&path.to_string_lossy(), "/"))
}

fn realpath(p: &str) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p))
}

/// What differs between the scratch browsers this module launches: the cut's (`iris-cut-`, its page, 30 s a call) and `iris doctor --media`'s (P8-48 stage 3: `iris-media-`, its own page, the bound the
/// check was given). Everything else (the pipe, the blackhole of D-19 and D-20, the slot, the identity read back, the teardown order) is shared and is not a parameter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScratchSpec<'a> {
    /// The profile directory's name prefix (`tempfile.mkdtemp(prefix=...)`).
    pub prefix: &'a str,
    /// The `scratch.html` the page is loaded from.
    pub page: &'a str,
    /// The bound of `Target.createTarget` and `Target.attachToTarget`, seconds.
    pub call_timeout_s: f64,
}

impl ScratchSpec<'static> {
    /// `iris cut`'s browser.
    pub const CUT: ScratchSpec<'static> = ScratchSpec { prefix: PROFILE_PREFIX, page: SCRATCH_PAGE, call_timeout_s: 30.0 };
}

/// The cut's own browser: launched, attached to nothing, and holding everything its teardown must undo. Fields drop in the order that is the teardown (the browser, then the slot, then the profile
/// directory).
pub struct ScratchBrowser {
    browser: Browser,
    _slot: Option<Slot>,
    profile: ProfileDir,
    page_uri: String,
    call_timeout_s: f64,
    pid: u32,
    exe_verified: bool,
}

impl ScratchBrowser {
    /// A fresh browser in a new `iris-cut-` profile directory (`browser.Browser(shell, ud, dpr=1)`, with the blackhole of D-19).
    ///
    /// # Errors
    /// [`PassError::NotStarted`] when the pool gives no slot; [`PassError::Driven`] for a directory that cannot be made or a browser that does not start.
    pub fn open(world: &World<'_>) -> Result<ScratchBrowser, PassError> {
        ScratchBrowser::open_with(world, &ScratchSpec::CUT)
    }

    /// [`ScratchBrowser::open`] for another scratch page and prefix (`iris doctor --media`, D-20: the same blackhole).
    ///
    /// # Errors
    /// [`PassError::NotStarted`] when the pool gives no slot; [`PassError::Driven`] for a directory that cannot be made or a browser that does not start.
    pub fn open_with(world: &World<'_>, spec: &ScratchSpec<'_>) -> Result<ScratchBrowser, PassError> {
        let tmp = dirs::temp_dir(world.env).map_err(|e| PassError::driven_saying("FileNotFoundError", &temp_dir_words(e)))?;
        let profile = ProfileDir::create_prefixed(Path::new(&tmp), spec.prefix).map_err(|e| io_class(&e, Some(&tmp)))?;
        let page = profile.path().join("scratch.html");
        std::fs::write(&page, spec.page).map_err(|e| io_class(&e, Some(&page.to_string_lossy())))?;
        let page_uri = file_uri(&page);
        let slot = acquire_slot(world.env, world.platform).map_err(|r| PassError::NotStarted { state: r.state, reason: r.reason })?;
        (world.recheck)().map_err(|reason| PassError::NotStarted { state: "refused:no-browser".to_string(), reason })?;
        let mut opts = LaunchOptions::new(world.exe, profile.path());
        opts.dpr = 1;
        opts.dialogs = DialogPolicy::Dismiss;
        opts.extra_args = vec![format!("--host-resolver-rules={BLACKHOLE_RULE}")];
        let browser = Browser::launch(&opts).map_err(|e| launch_error(&e, world.exe))?;
        let pid = browser.pid();
        // `/proc/<pid>/exe` read back: the process this pass drives is the binary that was discovered
        let exe_verified = LinuxProc::default().exe_of(pid).is_some_and(|e| realpath(&e) == realpath(&world.exe.to_string_lossy()));
        Ok(ScratchBrowser { browser, _slot: slot, profile, page_uri, call_timeout_s: spec.call_timeout_s, pid, exe_verified })
    }

    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The browser's start time as read when it was spawned: with [`ScratchBrowser::pid`] the identity a later read of its command line is checked against.
    #[must_use]
    pub fn starttime(&self) -> Option<u64> {
        self.browser.starttime()
    }

    #[must_use]
    pub fn exe_verified(&self) -> bool {
        self.exe_verified
    }

    /// The contained profile directory (for a test that counts what a pass leaves behind).
    #[must_use]
    pub fn profile_dir(&self) -> PathBuf {
        self.profile.path().to_path_buf()
    }

    /// The `file:` page the pass loads.
    #[must_use]
    pub fn page_uri(&self) -> &str {
        &self.page_uri
    }

    /// Open the scratch target on the `file:` page and attach to it.
    ///
    /// # Errors
    /// [`PassError::Driven`] for a browser that does not answer.
    pub fn open_scratch(&self) -> Result<ScratchTarget<'_>, PassError> {
        self.open_scratch_at(&self.page_uri)
    }

    /// [`ScratchBrowser::open_scratch`] on another url (a test that wants a page which never commits as a `file:` page).
    ///
    /// # Errors
    /// [`PassError::Driven`] for a browser that does not answer.
    pub fn open_scratch_at(&self, url: &str) -> Result<ScratchTarget<'_>, PassError> {
        let b = &self.browser;
        let call = self.call_timeout_s;
        let made = b.call(None, "Target.createTarget", codec::dict(vec![("url", Value::Str(url.to_string()))]), secs(call))?;
        let target_id = made.get("targetId").and_then(Value::as_str).ok_or_else(|| PassError::driven_saying("KeyError", "'targetId'"))?.to_string();
        let mut target = ScratchTarget { b, target_id, session: String::new() };
        // from here the target is closed when `target` drops, as the frozen `finally` closes it
        let attached = b.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(target.target_id.clone())), ("flatten", Value::Bool(true))]), secs(call))?;
        target.session = attached.get("sessionId").and_then(Value::as_str).ok_or_else(|| PassError::driven_saying("KeyError", "'sessionId'"))?.to_string();
        Ok(target)
    }

    /// The browser is gone (`not procs.is_alive(pid)`): ends it now, then reads. The slot and the profile directory go with `self`, after it.
    #[must_use]
    pub fn reaped(self) -> bool {
        let ScratchBrowser { browser, _slot, profile, pid, .. } = self;
        drop(browser);
        let gone = !LinuxProc::default().is_alive(pid);
        drop(_slot);
        drop(profile);
        gone
    }
}

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.05)))
}

/// `_Scratch`: the scratch target's one evaluate. Closed when it drops (`Target.closeTarget`, 5 s, never failing the pass).
pub struct ScratchTarget<'a> {
    b: &'a Browser,
    target_id: String,
    session: String,
}

impl ScratchTarget<'_> {
    /// A CDP command on the scratch target's own session (`b.call(method, params, session_id=sid, timeout=...)`): the GIF pass switches `Network` on for it.
    ///
    /// # Errors
    /// The browser's own error when it does not answer.
    pub fn call(&self, method: &str, params: Value, timeout: f64) -> Result<Value, PassError> {
        Ok(self.b.call(Some(&self.session), method, params, secs(timeout))?)
    }

    /// `_Scratch.eval(expression, await_promise, timeout, user_gesture)`: `returnByValue`, the exception's description in the words of a `CutFailed`.
    ///
    /// The frozen Python lists this as its SCRATCH site (`worlds.SCRATCH_SITES`, `iris/cut.py _Scratch.eval`): a `file:` page iris wrote into its own `iris-cut-*` profile directory, where no page
    /// under test ever runs, so there is no page to override a reading. The page-world door below is that site (`iris_cdp::worlds::MAIN_WORLD_SITES`, `eval`).
    ///
    /// # Errors
    /// A `CutFailed` when the page threw, or the browser's own error when it did not answer.
    pub fn eval(&self, expression: &str, await_promise: bool, timeout: f64, user_gesture: bool) -> Result<Value, PassError> {
        let mut params = vec![("expression", Value::Str(expression.to_string())), ("returnByValue", Value::Bool(true)), ("awaitPromise", Value::Bool(await_promise))];
        if user_gesture {
            // P7-44: Chrome muxes no audio from an evaluate that is not a user gesture
            params.push(("userGesture", Value::Bool(true)));
        }
        let got = self.b.page_world(Some(&self.session), "Runtime.evaluate", codec::dict(params), secs(timeout))?;
        if let Some(ex @ Value::Dict(_)) = got.get("exceptionDetails").filter(|v| !matches!(v, Value::Null)) {
            let description = ex.get("exception").and_then(|e| e.get("description")).and_then(Value::as_str).filter(|s| !s.is_empty());
            let what = description.or_else(|| ex.get("text").and_then(Value::as_str).filter(|s| !s.is_empty())).unwrap_or("an exception");
            return Err(PassError::failed("unverified:cut-failed", &format!("the scratch page threw ({})", printable(what, 200))));
        }
        Ok(got.get("result").and_then(|r| r.get("value")).cloned().unwrap_or(Value::Null))
    }
}

impl Drop for ScratchTarget<'_> {
    fn drop(&mut self) {
        let _ = self.b.call(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(self.target_id.clone()))]), secs(5.0));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `_push_take`: read the take ONCE, hashing as it goes, and hand its bytes to the page. The hash is checked against the one the sidecar was validated against, so a take swapped after
/// validation is caught.
///
/// # Errors
/// `refused:take-mismatch` when the take changed size or content since it was judged; the browser's error otherwise.
pub fn push_take(scratch: &ScratchTarget<'_>, take_path: &str, expected_sha: &str, expected_bytes: u64) -> Result<(), PassError> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut seen: u64 = 0;
    let mut file = files::open_read_no_follow_waiting(take_path).map_err(|e| io_class(&e, Some(take_path)))?;
    let size = file.metadata().map_err(|e| io_class(&e, None))?.len();
    if size != expected_bytes {
        return Err(PassError::failed("refused:take-mismatch", "the take changed size after it was checked"));
    }
    let mut block = vec![0u8; SLICE_BYTES];
    loop {
        let n = match file.read(&mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_class(&e, None)),
        };
        if n == 0 {
            break;
        }
        ctx.update(&block[..n]);
        seen += n as u64;
        scratch.eval(&pagejs::pct(PUSH_JS, &[pagejs::json_str(&b64_encode(&block[..n]))]), false, 60.0, false)?;
    }
    if hex(ctx.finish().as_ref()) != expected_sha || seen != expected_bytes {
        return Err(PassError::failed("refused:take-mismatch", "the take changed while it was being read"));
    }
    Ok(())
}

/// `_pull_output`: the recorder's bytes out of the page, one slice at a time.
///
/// # Errors
/// `unverified:cut-output` when the page produced nothing, too much, or a slice that is not bytes.
pub fn pull_output(scratch: &ScratchTarget<'_>, size: i64) -> Result<Vec<u8>, PassError> {
    if size <= 0 || size > MAX_OUTPUT_BYTES {
        return Err(PassError::failed("unverified:cut-output", &format!("the recorder produced {size} bytes")));
    }
    let size = size as usize;
    let mut data: Vec<u8> = Vec::with_capacity(size);
    let mut off = 0usize;
    while off < size {
        let chunk = scratch.eval(&pagejs::pct(SLICE_JS, &[off.to_string(), (off + SLICE_BYTES).min(size).to_string()]), true, 60.0, false)?;
        let Value::Str(text) = chunk else {
            return Err(PassError::failed("unverified:cut-output", "the page returned no bytes for a slice"));
        };
        let Some(bytes) = b64_decode(&text) else { return Err(PassError::driven("Error")) };
        data.extend_from_slice(&bytes);
        off += SLICE_BYTES;
    }
    if data.len() != size {
        return Err(PassError::failed("unverified:cut-output", &format!("pulled {} bytes of {size}", data.len())));
    }
    Ok(data)
}

/// What a pass reports: the fact dict `run` writes the sidecar from (`_chrome_pass`'s return).
#[derive(Debug)]
pub struct Facts {
    /// The cut's film; `None` when the browser decoded the take at a size the timeline does not describe (the pass stops there).
    pub bytes: Option<Vec<u8>>,
    pub mime_type: Value,
    pub presented_source_frames: i64,
    pub drawn_frames: i64,
    pub wall_seconds: f64,
    pub skipped_removed_frames: i64,
    pub seeks: i64,
    /// `state.marks` when it is a list, else null.
    pub marks: Value,
    pub ramp_presented: Value,
    pub rate_changes: Value,
    /// The page's reading of the take (`{width, height, duration, bytes, href}`).
    pub source_video: Value,
    pub pid: u32,
    pub exe_verified: bool,
    /// `not is_alive(pid)` once the browser is gone; `None` for the pass that stopped before a film.
    pub reaped: Option<bool>,
    /// `--audio`: the page's reading of the decode (`_push_audio`), `None` for a cut with no audio.
    pub audio_read: Option<Value>,
    /// `--audio`: the delay decided (`_calibrate`'s dict), `None` for a cut with no audio.
    pub audio_offset: Option<Value>,
    /// `state.audio_starts` when it is a list, else null.
    pub audio_starts: Value,
    /// `state.resync` when it is a list, else null (the page's raw rows, `target_spread_s` included).
    pub ramp_resync: Value,
}

/// Python's `int(x or 0)` over a page's JSON number.
pub(crate) fn int_or_zero(v: Option<&Value>) -> Result<i64, PassError> {
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Bool(b)) => Ok(i64::from(*b)),
        Some(Value::Int(i)) => Ok(*i),
        Some(Value::BigInt(_)) => Err(PassError::driven("OverflowError")),
        Some(Value::Float(f)) if f.is_nan() => Err(PassError::driven("ValueError")),
        Some(Value::Float(f)) if f.is_infinite() => Err(PassError::driven("OverflowError")),
        Some(Value::Float(f)) => Ok(f.trunc() as i64),
        Some(Value::Str(s)) if s.is_empty() => Ok(0),
        Some(Value::Str(s)) => s.trim().parse::<i64>().map_err(|_| PassError::driven("ValueError")),
        Some(Value::List(l)) if l.is_empty() => Ok(0),
        Some(Value::Dict(d)) if d.is_empty() => Ok(0),
        Some(_) => Err(PassError::driven("TypeError")),
    }
}

/// `a != b` of two page numbers the way Python compares them (`0 == 0.0`).
fn same_number(a: &Value, b: &Value) -> bool {
    match (super::util::fv(a), super::util::fv(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn parse_json(raw: &Value) -> Result<Value, ()> {
    match raw {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).map_err(|_| ()),
        _ => Err(()),
    }
}

/// `_chrome_pass(shell, take_path, take_sha, take_bytes, the_plan, progress, timeout)` without audio: run the plan in a fresh headless Chrome.
///
/// `limit` is the pass's wall bound in seconds: `None` is the frozen `the_plan.duration_s * 2.0 + 60.0` (a LOCAL of the Python's function, set by no flag); a conformance build can be handed
/// `cut.chrome_pass.limit=1` (the one `forced` seam of this row).
///
/// # Errors
/// [`PassError`]. Nothing is left behind on any path: no process, no profile directory, no scratch target.
pub fn chrome_pass(world: &World<'_>, take_path: &str, take_sha: &str, take_bytes: u64, the_plan: &Plan, progress: &mut dyn FnMut(f64, f64), limit: Option<f64>) -> Result<Facts, PassError> {
    chrome_pass_audio(world, take_path, take_sha, take_bytes, the_plan, progress, limit, None)
}

/// [`chrome_pass`] with the supplied audio (`--audio`, stage 5): the audio is pushed and decoded in the scratch page after the take is read and its size agrees with the timeline's, the decode is checked
/// against the file's own structure, the delay is calibrated (or the caller's), and the pass runs the D-12 page script (`cut/RUN_JS.d12.js`) under a user gesture.
///
/// # Errors
/// [`PassError`], as [`chrome_pass`]; the audio's own refusals are `refused:audio-too-long` (the browser tree held too much memory while it decoded: the processes are killed and the profile removed
/// like any other failed pass) and `refused:audio-format`.
#[allow(clippy::too_many_arguments)]
pub fn chrome_pass_audio(world: &World<'_>, take_path: &str, take_sha: &str, take_bytes: u64, the_plan: &Plan, progress: &mut dyn FnMut(f64, f64), limit: Option<f64>, supplied: Option<&AudioPass<'_>>) -> Result<Facts, PassError> {
    let limit = limit.unwrap_or_else(|| the_plan.duration_s * 2.0 + 60.0);
    let sb = ScratchBrowser::open(world)?;
    let (pid, exe_verified) = (sb.pid(), sb.exe_verified());
    let outcome = drive(&sb, world, take_path, take_sha, take_bytes, the_plan, progress, limit, supplied);
    // THE FACTS A READER CAN HOLD THE PASS TO: the browser is no longer alive once it is closed (the pid was recorded at spawn and `/proc/<pid>/exe` read back), and the profile directory
    // goes with the value
    let reaped = sb.reaped();
    let mut partial = outcome?;
    partial.pid = pid;
    partial.exe_verified = exe_verified;
    partial.reaped = if partial.bytes.is_some() { Some(reaped) } else { None };
    Ok(partial)
}

#[allow(clippy::too_many_arguments)]
fn drive(sb: &ScratchBrowser, world: &World<'_>, take_path: &str, take_sha: &str, take_bytes: u64, the_plan: &Plan, progress: &mut dyn FnMut(f64, f64), limit: f64, supplied: Option<&AudioPass<'_>>) -> Result<Facts, PassError> {
    let scratch = sb.open_scratch()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if matches!(scratch.eval(PROTOCOL_JS, false, 10.0, false)?, Value::Str(ref s) if s == "file:") {
            break;
        }
        if Instant::now() > deadline {
            return Err(PassError::failed("unverified:cut-failed", "the scratch page did not load as a file page"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    push_take(&scratch, take_path, take_sha, take_bytes)?;
    let raw = scratch.eval(PREPARE_JS, true, 60.0, false)?;
    let Ok(source_video) = parse_json(&raw) else {
        return Err(PassError::failed("unverified:cut-failed", "the scratch page returned no reading of the take"));
    };
    let href = match source_video.get("href") {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => iris_script::pyrepr::str_of(other),
    };
    if !href.starts_with("file:") {
        return Err(PassError::failed("unverified:cut-failed", "the reading did not come from the scratch page"));
    }
    let want = (Value::Int(the_plan.source_size.0), Value::Int(the_plan.source_size.1));
    if (source_video.get("width").cloned().unwrap_or(Value::Null), source_video.get("height").cloned().unwrap_or(Value::Null)) != want {
        return Ok(blank_facts(source_video));
    }
    let (mut audio_read, mut audio_offset) = (None, None);
    if let Some(a) = supplied {
        let got = audio::with_real_hooks(|hooks| audio::push_audio(&scratch, a.data, Some(sb.pid()), Some(&world.exe.to_string_lossy()), hooks))?;
        audio::check_decoded(a.duration_bound_s, a.channels, &got)?;
        audio_offset = Some(audio::calibrate(&scratch, the_plan, &source_video, a.override_s));
        audio_read = Some(got);
    }
    let audio_cfg = audio_offset.as_ref().map(|off| Value::dict(vec![("offset".to_string(), off.clone())]));
    let cfg = run_config(the_plan, audio_cfg.as_ref());
    let t0 = Instant::now();
    // D-12a: a cut that supplies audio runs the Rust-only page script (the audio's resync is the only thing that differs); every other cut runs the frozen script verbatim
    let script = if supplied.is_some() { RUN_JS_D12 } else { RUN_JS };
    if scratch.eval(&pagejs::pct(script, &[pagejs::dumps(&cfg)]), false, 30.0, supplied.is_some())? != Value::Str("started".to_string()) {
        return Err(PassError::failed("unverified:cut-failed", "the pass did not start"));
    }
    let mut last: Option<Value> = None;
    let state = loop {
        let raw = scratch.eval(STATE_JS, false, 30.0, false)?;
        let state = parse_json(&raw).map_err(|()| PassError::driven(if matches!(raw, Value::Str(_)) { "JSONDecodeError" } else { "TypeError" }))?;
        let media_time = state.get("mediaTime").cloned().unwrap_or(Value::Null);
        if last.as_ref().is_none_or(|l| !same_number(l, &media_time)) {
            last = Some(media_time.clone());
            let at = match &media_time {
                Value::Null => 0.0,
                other => super::util::fv(other).unwrap_or(0.0),
            };
            progress(at, the_plan.duration_s);
        }
        match state.get("state").and_then(Value::as_str) {
            Some("done") => break state,
            Some("failed") => {
                let error = state.get("error").map_or("None".to_string(), iris_script::pyrepr::str_of);
                return Err(PassError::failed("unverified:cut-failed", &format!("the page failed: {}", printable(&error, 200))));
            }
            _ => {}
        }
        if t0.elapsed().as_secs_f64() > limit {
            return Err(PassError::failed("unverified:cut-timeout", &format!("the pass did not finish within {} s (film {} s)", super::util::pct_f(limit, 0), super::util::pct_f(the_plan.duration_s, 1))));
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    let wall = t0.elapsed().as_secs_f64();
    let size = int_or_zero(state.get("size"))?;
    let data = pull_output(&scratch, size)?;
    let list_of = |key: &str| match state.get(key) {
        Some(v @ Value::List(_)) => v.clone(),
        _ => Value::Null,
    };
    Ok(Facts {
        bytes: Some(data),
        mime_type: state.get("mime").cloned().unwrap_or(Value::Null),
        presented_source_frames: int_or_zero(state.get("presented"))?,
        drawn_frames: int_or_zero(state.get("drawn"))?,
        wall_seconds: round_to(wall, 3),
        skipped_removed_frames: int_or_zero(state.get("skipped"))?,
        seeks: int_or_zero(state.get("seeks"))?,
        marks: list_of("marks"),
        ramp_presented: list_of("ramp_presented"),
        rate_changes: state.get("rate_changes").cloned().unwrap_or(Value::Null),
        source_video,
        pid: 0,
        exe_verified: false,
        reaped: None,
        audio_read,
        audio_offset,
        audio_starts: list_of("audio_starts"),
        ramp_resync: list_of("resync"),
    })
}

/// The facts of a pass that stopped at the page's reading of the take (the size it decoded is not the one the timeline describes): no film.
fn blank_facts(source_video: Value) -> Facts {
    Facts {
        bytes: None,
        mime_type: Value::Null,
        presented_source_frames: 0,
        drawn_frames: 0,
        wall_seconds: 0.0,
        skipped_removed_frames: 0,
        seeks: 0,
        marks: Value::Null,
        ramp_presented: Value::Null,
        rate_changes: Value::Null,
        source_video,
        pid: 0,
        exe_verified: false,
        reaped: None,
        audio_read: None,
        audio_offset: None,
        audio_starts: Value::Null,
        ramp_resync: Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_cdp::LaunchError;

    /// The words a driven failure carries are the frozen `browser.py`'s `str(exc)`; `launch_error` reads the CdpError's text back out of `LaunchError::NotUp`, so the two openings it keys on are pinned here.
    #[test]
    fn a_driven_failure_carries_the_pythons_message() {
        assert_eq!(python_text_of_cdp(&CdpError::Closed("the browser's end of the pipe is gone (it exited)".into())), "browser closed the pipe");
        assert_eq!(
            python_text_of_cdp(&CdpError::Remote { method: "Target.createTarget".into(), code: -32602, message: "Invalid parameters".into() }),
            "Target.createTarget failed: {'code': -32602, 'message': 'Invalid parameters'}"
        );
        let timeout = CdpError::Timeout { what: "Target.attachToTarget (id=7)".into(), waited: Duration::from_secs(30), malformed: 0, missed: 0 };
        assert_eq!(python_text_of_cdp(&timeout), "CDP timeout after 30.0s waiting for id=7");
        assert_eq!((class_of_cdp(&timeout), class_of_cdp(&CdpError::Closed(String::new()))), ("CdpTimeout", "BrowserError"));
        let driven = PassError::from(CdpError::Closed("x".into()));
        assert_eq!(driven, PassError::driven_saying("BrowserError", "browser closed the pipe"));
    }

    #[test]
    fn a_launch_that_failed_is_worded_as_browser_py_words_it() {
        let exe = Path::new("/opt/chrome");
        let closed = LaunchError::NotUp(CdpError::Closed("the browser's end of the pipe is gone (it exited)".into()).to_string());
        assert_eq!(launch_error(&closed, exe), PassError::driven_saying("BrowserError", "browser closed the pipe"));
        let slow = LaunchError::NotUp(CdpError::Timeout { what: "Browser.getVersion (id=1)".into(), waited: Duration::from_secs(20), malformed: 0, missed: 0 }.to_string());
        assert_eq!(launch_error(&slow, exe), PassError::driven_saying("CdpTimeout", "CDP timeout after 20.0s waiting for id=1"));
        assert_eq!(launch_error(&LaunchError::NoBrowser("/gone".into()), exe), PassError::driven_saying("BrowserError", "chrome-headless-shell not found at /gone"));
        assert_eq!(launch_error(&LaunchError::Spawn("denied".into()), exe), PassError::driven_saying("BrowserError", "failed to start /opt/chrome: denied"));
    }
}
